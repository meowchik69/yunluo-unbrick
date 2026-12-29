"""DA2 (stage 2 XML download agent) restore helpers.

Implements:
  * attaching to a running DA1 after BROM JUMP_DA;
  * DA2 UFS geometry fallback from the scatter file;
  * frame-level host<->DA XML logging;
  * a corrected streaming write-flash uploader (`upload_stream_noraw`) that
    avoids mtkclient's extra `raw=True` ack (which desynchronized DA2 after
    the first writeflash in the 04:46Z live run);
  * clearing `misc` head and flashing stock slot-A boot images.
"""
from __future__ import annotations

import hashlib
import logging
import struct
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from .common import ensure_mtkclient, sha256_file

MISC_PARTTYPE = "lu2"        # Storage.get_storage("lu2") -> XML "UFS-LUA2"
MISC_LU_OFFSET = 0x8000      # misc UFS-LUA2 byte offset (scatter pages 0x8 * 0x1000)
MISC_CLEAR_LEN = 0x1000      # covers BCB 0x0..0x800 and bootctrl 0x800..0x820

# Exactly the partitions overwritten with mainline images on 2026-12-13.
RESTORE_FILES_A = [
    ("boot_a", "boot.img"),
    ("vendor_boot_a", "vendor_boot.img"),
    ("dtbo_a", "dtbo.img"),
]
RESTORE_FILES_B = [
    ("boot_b", "boot.img"),
    ("vendor_boot_b", "vendor_boot.img"),
    ("dtbo_b", "dtbo.img"),
]

# Image set used by the stock Xiaomi flash scripts (without preloader/userdata).
FULL_STOCK_FILES = {
    "vbmeta.img", "vbmeta_system.img", "vbmeta_vendor.img",
    "spmfw.img", "pi_img.img", "dpm.img", "scp.img", "sspm.img",
    "mcupm.img", "gz.img", "lk.img", "dtbo.img", "tee.img", "logo.bin",
    "boot.img", "vendor_boot.img", "super.img", "cust.img", "rescue.img",
}
REGION_TO_PARTTYPE = {"UFS_LU0": "lu0", "UFS_LU1": "lu1", "UFS_LU2": "lu2"}


def parse_ufs_scatter(scatter_path: Path):
    root = ET.parse(str(scatter_path)).getroot()
    entries = []
    for st in root.findall("storage_type"):
        if st.attrib.get("name") != "UFS":
            continue
        for pi in st.findall("partition_index"):
            d = {c.tag: (c.text or "").strip() for c in pi}
            entries.append({
                "name": d.get("partition_name", ""),
                "file": d.get("file_name", "NONE"),
                "addr": int(d.get("physical_start_addr", "0"), 0),
                "size": int(d.get("partition_size", "0"), 0),
                "region": d.get("region", ""),
                "operation": d.get("operation_type", ""),
                "index": d.get("partition_index", ""),
            })
    return entries


def attach_running_da1(da_path: Path, log):
    """Attach to DA1 started by BROM JUMP_DA (no BROM handshake)."""
    ensure_mtkclient()
    from mtkclient.config.mtk_config import MtkConfig
    from mtkclient.Library.mtk_class import Mtk

    config = MtkConfig(loglevel=logging.INFO, gui=None, guiprogress=None)
    config.loader = str(da_path)
    config.stock = True
    config.preloader = None
    mtk = Mtk(config=config, loglevel=logging.INFO)
    mtk.port.cdc.portconfig = {0x0E8D: {0x0003: -1, 0x2000: -1}}
    log("[*] waiting for the DA1 USB device (no BROM handshake) ...")
    deadline = time.time() + 10.0
    found = False
    while time.time() < deadline:
        if mtk.port.wait_for_device(max_attempts=1, wait=False):
            found = True
            break
        time.sleep(0.2)
    if not found:
        raise RuntimeError("no 0e8d:0003/2000 USB device found")
    try:
        config.init_hwcode(0x1208)
    except Exception as exc:  # noqa: BLE001
        log(f"[!] init_hwcode warning: {exc}")
    dl = mtk.daloader
    dl.patch = False
    if dl.daconfig.setup() is None:
        raise RuntimeError("could not select DA entry from loader")
    dl.set_da()
    da = dl.da
    if type(da).__name__ != "DAXML":
        raise RuntimeError(f"expected DAXML transport, got {type(da).__name__}")
    cmd, res = da.get_command_result()
    log(f"[*] DA1 first message: cmd={cmd!r} result={res!r}")
    if cmd != "CMD:START":
        log("[!] did not see CMD:START; trying setup commands anyway")
    da.setup_env()
    da.setup_hw_init()
    da.setup_host_info()
    return mtk, dl, da


def fix_da2_storage(dl, mtk, fw_dir: Path, log):
    stor = dl.daconfig.storage
    if stor.flashtype == "ufs":
        return
    log(f"[!] GET-HW-INFO flashtype={stor.flashtype!r}, applying UFS geometry from scatter")
    ents = parse_ufs_scatter(fw_dir / "images" / "MT6789_Android_scatter.xml")
    max_end: dict[str, int] = {}
    for e in ents:
        max_end[e["region"]] = max(max_end.get(e["region"], 0), e["addr"] + e["size"])
    stor.flashtype = "ufs"
    stor.ufs.block_size = 0x1000
    if mtk is not None:
        mtk.config.pagesize = 0x1000
    dl.daconfig.pagesize = 0x1000
    stor.ufs.lu0_size = max_end.get("UFS_LU0", 0x100000)
    stor.ufs.lu1_size = max_end.get("UFS_LU1", 0x100000)
    stor.ufs.lu2_size = max_end.get("UFS_LU2", 0)
    stor.ufs.lu3_size = 0
    stor.set_flash_size()


class FrameLogger:
    """Wrap DAXML.usbwrite/usbread and log DT-framed host<->DA traffic."""

    def __init__(self, da, log, enabled=True):
        self.da = da
        self.log = log
        self.enabled = enabled
        self.orig_write = da.usbwrite
        self.orig_read = da.usbread
        da.usbwrite = self._write
        da.usbread = self._read

    @staticmethod
    def _preview(data: bytes, limit=180):
        if len(data) <= limit:
            try:
                if all(32 <= b < 127 or b in (9, 10, 13) for b in data):
                    return repr(data.decode("utf-8", "replace"))
            except Exception:
                pass
            return data.hex()
        head = data[:limit]
        txt = head.decode("utf-8", "replace")
        return f"{txt!r}... (+{len(data) - len(head)}B)"

    def _write(self, data):
        if isinstance(data, str):
            data = data.encode()
        data = bytes(data)
        if self.enabled:
            if len(data) == 12 and data[:4] == b"\xef\xee\xee\xfe":
                magic, dt, ln = struct.unpack_from("<III", data, 0)
                self.log(f"    TX-HDR dt={dt} len={ln:#x}")
            else:
                self.log(f"    TX-BODY len={len(data):#x} {self._preview(data)}")
        return self.orig_write(data)

    def _read(self, resplen=None, maxtimeout=100, w_max_packet_size=None):
        data = self.orig_read(resplen, maxtimeout, w_max_packet_size)
        if self.enabled:
            if not data:
                self.log(f"    RX-EMPTY resplen={resplen}")
            elif resplen is None:
                if len(data) >= 12 and data[:4] == b"\xef\xee\xee\xfe":
                    magic, dt, ln = struct.unpack_from("<III", data, 0)
                    self.log(f"    RX-HDR dt={dt} len={ln:#x}")
                else:
                    self.log(f"    RX-HDR-RAW len={len(data):#x} {data[:32].hex()}")
            else:
                self.log(f"    RX-BODY len={len(data):#x} {self._preview(data)}")
        return data


def upload_stream_noraw(da, result, source, fallback_length, log, display=True):
    """Streaming equivalent of DAXML.upload(raw=False).

    No extra `OK` ack is sent after the final chunk.  mtkclient's writeflash
    calls upload(raw=True), which sends that extra ack and leaves DA2 one
    frame ahead, desynchronizing the next command.
    """
    source_file = result.source_file
    packet_length = result.packet_length
    if ":" in source_file:
        tmp = source_file.split(":")[2]
        length = int(tmp[2:], 16)
    else:
        length = fallback_length
    log(f"    upload: length={length:#x} packet_length={packet_length:#x} src={source_file}")
    da.ack_value(length)
    resp = da.get_response()
    if resp != "OK":
        log(f"    upload: length ack rejected: {resp!r}")
        return False
    pos = 0
    bytestowrite = length
    last_decile = -1
    is_file = hasattr(source, "read")
    while bytestowrite > 0:
        da.ack_value(0)
        resp = da.get_response()
        if "OK" not in (resp or ""):
            log(f"    upload: chunk request rejected at {pos:#x}: {resp!r}")
            return False
        n = min(packet_length, bytestowrite)
        if is_file:
            chunk = source.read(n)
        else:
            chunk = bytes(source[pos:pos + n])
        if len(chunk) < n:
            chunk += b"\x00" * (n - len(chunk))
        da.xsend(data=chunk)
        resp = da.get_response()
        if "OK" not in (resp or ""):
            log(f"    upload: chunk write rejected at {pos:#x}: {resp!r}")
            return False
        pos += n
        bytestowrite -= n
        if display:
            pct = int(pos * 100 / length) if length else 100
            if pct // 10 != last_decile:
                last_decile = pct // 10
                log(f"    upload: {pos:#x}/{length:#x} ({pct}%)")
    # raw=False: do NOT send an extra ack here.
    cmd, result_s = da.get_command_result()
    log(f"    upload: post-data frame cmd={cmd!r} result={str(result_s)[:120]!r}")
    da.ack()
    if cmd == "CMD:END" and result_s == "OK":
        cmd2, res2 = da.get_command_result()
        if cmd2 == "CMD:START":
            return True
        log(f"    upload: expected CMD:START, got {cmd2!r}/{res2!r}")
        return False
    try:
        c3, r3 = da.get_command_result()
        log(f"    upload: drain after error got {c3!r}/{str(r3)[:120]!r}")
    except Exception as exc:  # noqa: BLE001
        log(f"    upload: drain exception: {exc}")
    return False


def write_flash_noraw(da, addr, length, parttype, path=None, wdata=None, log=print, display=True):
    """Same as DAXML.writeflash but uses raw=False and streams files from disk."""
    ensure_mtkclient()
    from mtkclient.Library.DA.xmlflash.xml_lib import FileSysOp, DwnFile

    fh = None
    if path is not None:
        path = Path(path)
        if not path.is_file():
            log(f"    write: missing file {path}")
            return False
        fsize = path.stat().st_size
        length = min(fsize, length)
        if length % 512:
            length += 512 - (length % 512)
        fh = open(path, "rb")
        source = fh
    else:
        if wdata is None:
            log("    write: neither path nor wdata given")
            return False
        if len(wdata) % 512:
            wdata = wdata + b"\x00" * (512 - (len(wdata) % 512))
        length = len(wdata) if length is None else length
        source = wdata

    partinfo = da.daconfig.storage.get_storage(parttype, length)
    if not partinfo:
        if fh:
            fh.close()
        log(f"    write: get_storage failed parttype={parttype} length={length:#x}")
        return False
    storage, ptype, rlength = partinfo
    log(f"    write: part={ptype} addr={addr:#x} length={length:#x} (storage_len={rlength:#x})")
    try:
        sent = da.send_command(da.cmd.cmd_write_flash(partition=ptype, offset=addr,
                                                      mem_length=length), noack=True)
        if not sent:
            log("    write: WRITE-FLASH command rejected by DA")
            return False
        cmd, fileopresult = da.get_command_result()
        log(f"    write: first resp cmd={cmd!r} type={type(fileopresult).__name__}")
        if type(fileopresult) is not FileSysOp:
            log(f"    write: expected FileSysOp, got {fileopresult!r}")
            return False
        if fileopresult.key != "FILE-SIZE":
            log(f"    write: unexpected FILE-SYS key {fileopresult.key!r}")
            return False
        da.ack_value(length)
        cmd, result = da.get_command_result()
        log(f"    write: second resp cmd={cmd!r} type={type(result).__name__}")
        if type(result) is not DwnFile:
            log(f"    write: expected DwnFile, got {result!r}")
            return False
        ok = upload_stream_noraw(da, result, source, length, log, display=display)
        log(f"    write: upload_stream_noraw -> {ok}")
        return ok
    finally:
        if fh:
            fh.close()


def build_restore_plan(fw_dir: Path, include_b: bool = False):
    scatter = fw_dir / "images" / "MT6789_Android_scatter.xml"
    entries = parse_ufs_scatter(scatter)
    by_name = {e["name"]: e for e in entries}
    wanted = RESTORE_FILES_A + (RESTORE_FILES_B if include_b else [])
    out = []
    for part, fname in wanted:
        e = by_name.get(part)
        if e is None:
            raise RuntimeError(f"scatter missing partition {part}")
        img = fw_dir / "images" / fname
        if not img.is_file():
            raise RuntimeError(f"missing image {img}")
        out.append({
            "part": part,
            "scatter_name": part,
            "file": fname,
            "path": img,
            "addr": e["addr"],
            "size": e["size"],
            "region": e["region"],
            "parttype": "lu2",
            "bytes": img.stat().st_size,
            "sha256": sha256_file(img),
        })
    return out


def build_full_stock_plan(fw_dir: Path, slots: str = "both",
                          wipe_userdata: bool = False,
                          flash_preloader: bool = False):
    """All stock images written by the Xiaomi flash scripts (via DA2 writeflash)."""
    scatter = fw_dir / "images" / "MT6789_Android_scatter.xml"
    entries = parse_ufs_scatter(scatter)
    by_name = {e["name"]: e for e in entries}
    whitelist = set(FULL_STOCK_FILES)
    if wipe_userdata:
        whitelist.add("userdata.img")
    if flash_preloader:
        whitelist.add("preloader_yunluo.bin")
    images_dir = fw_dir / "images"
    ops = []
    seen = set()

    def add_entry(entry, image_name, logical_name):
        if entry is None or image_name == "NONE":
            return
        img = images_dir / image_name
        if not img.is_file():
            raise RuntimeError(f"missing image: {img}")
        key = (entry["name"], entry["addr"], entry["region"])
        if key in seen:
            return
        seen.add(key)
        ops.append({
            "part": logical_name or entry["name"],
            "scatter_name": entry["name"],
            "file": image_name,
            "path": img,
            "addr": entry["addr"],
            "size": entry["size"],
            "region": entry["region"],
            "parttype": REGION_TO_PARTTYPE.get(entry["region"], "user"),
            "bytes": img.stat().st_size,
        })

    if flash_preloader:
        add_entry(by_name.get("preloader"), "preloader_yunluo.bin", "preloader")
        add_entry(by_name.get("preloader_backup"), "preloader_yunluo.bin", "preloader_backup")

    for entry in entries:
        name = entry["name"]
        if name in ("preloader", "preloader_backup"):
            continue
        if entry["file"] in whitelist and entry["file"] != "preloader_yunluo.bin":
            if not name.endswith(("_a", "_b")):
                add_entry(entry, entry["file"], name)

    for entry in entries:
        name = entry["name"]
        if not name.endswith("_a"):
            continue
        if entry["file"] not in whitelist:
            continue
        base = name[:-2]
        slot_a = entry
        slot_b = by_name.get(base + "_b")
        if slots in ("a", "both"):
            add_entry(slot_a, entry["file"], base + "_a")
        if slots in ("b", "both") and slot_b is not None:
            add_entry(slot_b, entry["file"], base + "_b")
    return ops


def do_restore(dl, da, fw_dir: Path, log, include_b: bool = False,
               full_stock: bool = False, wipe_userdata: bool = False,
               flash_preloader: bool = False) -> bool:
    log("[*] DA2 init / storage")
    try:
        r = da.send_command(da.cmd.cmd_notify_init_hw())
        log(f"    DA2 NOTIFY-INIT-HW: {r!r}")
    except Exception as exc:  # noqa: BLE001
        log(f"    warning NOTIFY-INIT-HW: {exc}")
    try:
        prop = da.get_sys_property("DA.SLA")
        if isinstance(prop, (bytes, bytearray)):
            prop = prop.decode("utf-8", "replace")
        log(f"    DA.SLA: {str(prop)[:200]!r}")
    except Exception as exc:  # noqa: BLE001
        log(f"    warning DA.SLA: {exc}")
    try:
        da.reinit(display=False)
    except Exception as exc:  # noqa: BLE001
        log(f"    warning reinit: {exc}")
    fix_da2_storage(dl, getattr(da, "mtk", None), fw_dir, log)
    log(f"    storage flashtype={dl.daconfig.storage.flashtype} "
        f"pagesize={dl.daconfig.pagesize:#x}")
    try:
        _, parts = da.read_partition_table()
        if parts:
            log(f"    partition table entries: {len(parts)}")
            for p in parts:
                if p.name in ("misc", "boot_a", "vendor_boot_a", "dtbo_a", "vbmeta_a"):
                    log(f"      {p.name}: start={p.start:#x} size_pages={p.size:#x}")
    except Exception as exc:  # noqa: BLE001
        log(f"    warning READ-PARTITION-TABLE: {exc}")

    log("[*] Clearing misc head (UFS-LUA2 0x8000, 0x1000 zeros, raw=False writeflash)")
    zero = b"\x00" * MISC_CLEAR_LEN
    ok = write_flash_noraw(da, MISC_LU_OFFSET, len(zero), MISC_PARTTYPE,
                           wdata=zero, log=log, display=False)
    if not ok:
        log("[!] misc writeflash failed; STOP")
        return False
    log("[+] misc head writeflash returned success")

    log("[*] Transport alignment check: CMD:SET-HOST-INFO")
    try:
        ok = da.send_command(da.cmd.cmd_set_host_info())
        log(f"    SET-HOST-INFO -> {ok!r}")
    except Exception as exc:  # noqa: BLE001
        log(f"    SET-HOST-INFO exception: {exc}")
        ok = False
    if not ok:
        log("[!] no post-write sync; STOP before flashing boot images")
        return False
    log("[+] transport aligned after raw=False writeflash")

    if full_stock:
        plan = build_full_stock_plan(fw_dir, slots="both",
                                     wipe_userdata=wipe_userdata,
                                     flash_preloader=flash_preloader)
        log(f"[*] FULL STOCK mode: {len(plan)} images "
            f"(preloader={'yes' if flash_preloader else 'no'}, "
            f"userdata={'yes' if wipe_userdata else 'no'})")
    else:
        plan = build_restore_plan(fw_dir, include_b=include_b)
        log(f"[*] Flashing stock boot images ({len(plan)} partitions)")
    for op in plan:
        parttype = op.get("parttype", "lu2")
        log(f"    [{op['part']}] {op['file']} addr={op['addr']:#x} part={parttype} "
            f"part_bytes={op['bytes']:#x}")
        ok = write_flash_noraw(da, op["addr"], op["size"], parttype,
                               path=op["path"], log=log, display=True)
        if not ok:
            log(f"[!] flash {op['part']} failed; STOP")
            return False
        log(f"[+] flashed {op['part']}")
    log("[+] restore writes complete")
    return True
