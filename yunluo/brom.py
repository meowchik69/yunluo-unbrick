"""MediaTek MT6789 BROM helpers: SLA bypass (0xE0 token package) + SEND_AUTH/DA/JUMP_DA.

All command sequences here were validated live on a Redmi Pad `yunluo`
(hwcode 0x1208, BROM target_config 0xe7) on 2026-12-29.
"""
from __future__ import annotations

import hashlib
import logging
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

from .common import ensure_mtkclient

HW_CODE_EXPECTED = 0x1208

EFUSE_60 = 0x11C10060
EFUSE_120 = 0x11C10120
EFUSE_130 = 0x11C10130
EFUSE_10810 = 0x11C10810

DA1_ADDR = 0x200000
DA1_SIGLEN = 0x100

# BROM D1 read windows (eFuse + protected register windows)
READ_WINDOWS = (
    (0x10007000, 0x10008000),
    (0x1001A080, 0x1001A110),
    (0x11C10000, 0x11C11000),
)

TARGET_CONFIG_BITS = (
    (0x001, "SBC"),
    (0x002, "SLA"),
    (0x004, "DAA"),
    (0x010, "EPP"),
    (0x020, "read-window gate"),
    (0x040, "write-window gate"),
    (0x080, "report-only"),
    (0x100, "C8 gated"),
)

TOKPKG_FINAL_SHA256 = "37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec"
TOKPKG_VER2_SHA256 = "a7ac155ed70b9ffcca30b67463460b01e62cd608b685273dd3e3f1d05fbee19b"
AUTH_SV5_SHA256 = "f75f4387b279e27271cbf9c038837dd73620c75870bcf76bb56c1fc51f1f6c34"


class BromError(RuntimeError):
    pass


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fmt_target_config(tc: int) -> str:
    names = [name for bit, name in TARGET_CONFIG_BITS if tc & bit]
    return f"{tc:#x} ({', '.join(names) if names else 'none'})"


def _in_window(addr: int, windows) -> bool:
    return any(start <= addr < end for start, end in windows)


def scan_usb_ids() -> set[tuple[int, int]]:
    ids: set[tuple[int, int]] = set()
    for dev in Path("/sys/bus/usb/devices").glob("*"):
        try:
            v = int((dev / "idVendor").read_text().strip(), 16)
            p = int((dev / "idProduct").read_text().strip(), 16)
        except (OSError, ValueError):
            continue
        ids.add((v, p))
    return ids


def usb_mode_summary(ids=None) -> str:
    if ids is None:
        ids = scan_usb_ids()
    if not ids and shutil.which("lsusb"):
        try:
            out = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=5).stdout or ""
            for line in out.splitlines():
                parts = line.lower().split()
                if len(parts) >= 6 and parts[4].startswith("id"):
                    pass  # sysfs is preferred; lsusb fallback not needed on Linux
        except Exception:
            pass
    bits = []
    if (0x0E8D, 0x0003) in ids:
        bits.append("BROM 0e8d:0003")
    if (0x0E8D, 0x2000) in ids:
        bits.append("Preloader VCOM 0e8d:2000")
    if any(v == 0x18D1 for v, _ in ids):
        bits.append("Fastboot/ADB (18d1:*)")
    if (0x1D6B, 0x0104) in ids or (0x1D6B, 0x0106) in ids:
        bits.append("Linux USB gadget (1d6b:01xx)")
    return ", ".join(bits) if bits else "none"


def make_brom_mtk(loglevel=logging.WARNING):
    ensure_mtkclient()
    from mtkclient.config.mtk_config import MtkConfig
    from mtkclient.Library.mtk_class import Mtk

    config = MtkConfig(loglevel=loglevel, gui=None, guiprogress=None)
    mtk = Mtk(config=config, loglevel=loglevel)
    mtk.port.cdc.portconfig = {0x0E8D: {0x0003: -1}}
    return mtk


def wait_for_brom(mtk, timeout: float, log=print) -> bool:
    deadline = time.time() + max(0.0, timeout)
    last_mode = None
    while time.time() < deadline:
        ids = scan_usb_ids()
        if (0x0E8D, 0x0003) in ids:
            log("[+] BROM 0e8d:0003 appeared; handshaking...")
            try:
                if mtk.port.wait_for_device(max_attempts=1, wait=False):
                    if mtk.port.run_handshake(retries=2):
                        return True
            except Exception:
                pass
        else:
            mode = usb_mode_summary(ids)
            if mode != last_mode:
                log(f"  [USB] {mode}")
                last_mode = mode
        time.sleep(0.15)
    return False


def brom_hwcode(pl) -> tuple[int, int]:
    res = pl.sendcmd(b"\xfd", 4)
    if isinstance(res, (bytes, bytearray)) and len(res) == 4:
        hwcode, hwver = struct.unpack(">HH", res)
        return hwcode, hwver
    raise BromError(f"GET_HW_CODE failed: {res!r}")


def brom_target_config(pl) -> int:
    if not pl.echo(b"\xd8"):
        raise BromError("GET_TARGET_CONFIG echo failed")
    raw = pl.rbyte(6)
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 6:
        raise BromError(f"GET_TARGET_CONFIG short reply: {raw!r}")
    tc, status = struct.unpack(">IH", raw)
    if status > 0xFF:
        raise BromError(f"GET_TARGET_CONFIG status {status:#x}")
    return tc


def brom_read32(pl, addr: int) -> int:
    if not _in_window(addr, READ_WINDOWS):
        raise BromError(f"refusing read outside known windows: {addr:#010x}")
    if not pl.echo(b"\xd1"):
        raise BromError("D1 cmd echo failed")
    if not pl.echo(struct.pack(">I", addr)):
        raise BromError(f"D1 addr echo failed at {addr:#010x}")
    if not pl.echo(struct.pack(">I", 1)):
        raise BromError("D1 count echo failed")
    st1 = pl.rword()
    if not isinstance(st1, int) or st1 > 0xFF:
        raise BromError(f"D1 status1 {st1!r} at {addr:#010x}")
    raw = pl.usbread(4)
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 4:
        raise BromError(f"D1 short data at {addr:#010x}: {raw!r}")
    val = struct.unpack(">I", raw)[0]
    st2 = pl.rword()
    if not isinstance(st2, int) or st2 > 0xFF:
        raise BromError(f"D1 status2 {st2!r} at {addr:#010x}")
    return val


def read_exact(pl, n: int) -> bytes:
    data = pl.usbread(n)
    if not isinstance(data, (bytes, bytearray)) or len(data) != n:
        raise RuntimeError(f"short USB read: wanted {n}, got {data!r}")
    return bytes(data)


def xor16(buf: bytes) -> int:
    c = 0
    for i in range(0, len(buf) - 1, 2):
        c ^= struct.unpack_from("<H", buf, i)[0]
    if len(buf) & 1:
        c ^= buf[-1]
    return c & 0xFFFF


def e7_socid(pl, log=print) -> bytes:
    pl.usbwrite(b"\xe7")
    echo = pl.usbread(1)
    if echo != b"\xe7":
        raise RuntimeError(f"0xE7 echo mismatch: {echo!r}")
    ln = struct.unpack(">I", pl.usbread(4))[0]
    data = pl.usbread(ln)
    st = pl.usbread(2)
    log(f"    E7 SOC_ID len={ln} status={st.hex()}")  # value intentionally not logged
    if len(data) != 32:
        raise RuntimeError(f"unexpected SOC_ID length {len(data)}")
    return bytes(data)


def e1_meid(pl, log=print) -> bytes:
    pl.usbwrite(b"\xe1")
    echo = pl.usbread(1)
    if echo != b"\xe1":
        raise RuntimeError(f"0xE1 echo mismatch: {echo!r}")
    ln = struct.unpack(">I", pl.usbread(4))[0]
    data = pl.usbread(ln)
    st = pl.usbread(2)
    log(f"    E1 ME_ID len={ln} status={st.hex()}")
    return bytes(data)


def send_auth(pl, auth: bytes, log=print) -> bool:
    log(f"[*] SEND_AUTH (0xE2) len={len(auth)} (0x{len(auth):x}) ...")
    pl.usbwrite(b"\xe2")
    if read_exact(pl, 1) != b"\xe2":
        log("ERROR: 0xE2 echo mismatch")
        return False
    pl.usbwrite(struct.pack(">I", len(auth)))
    if read_exact(pl, 4) != struct.pack(">I", len(auth)):
        log("ERROR: 0xE2 len echo mismatch")
        return False
    st1 = read_exact(pl, 2)
    log(f"    auth status1 raw={st1.hex()}")
    if st1 != b"\x00\x00":
        return False
    pl.usbwrite(auth)
    pl.usbwrite(b"")
    time.sleep(0.035)
    cks = read_exact(pl, 2)
    st2 = read_exact(pl, 2)
    log(f"    auth checksum raw={cks.hex()} final_status raw={st2.hex()}")
    if st2 != b"\x00\x00":
        log(f"    SEND_AUTH rejected: {st2.hex()}")
        return False
    return True


def send_da(pl, addr: int, data: bytes, siglen: int, log=print) -> bool:
    log(f"[*] SEND_DA (0xD7) addr={addr:#x} len={len(data):#x} siglen={siglen:#x} ...")
    pl.usbwrite(b"\xd7")
    if read_exact(pl, 1) != b"\xd7":
        log("ERROR: 0xD7 echo mismatch")
        return False
    for val, name in ((addr, "addr"), (len(data), "len"), (siglen, "siglen")):
        pl.usbwrite(struct.pack(">I", val))
        echo = read_exact(pl, 4)
        if echo != struct.pack(">I", val):
            log(f"ERROR: 0xD7 {name} echo mismatch: {echo.hex()}")
            return False
    st1 = read_exact(pl, 2)
    log(f"    da status1 raw={st1.hex()}")
    if st1 != b"\x00\x00":
        log(f"    SEND_DA refused before upload: {st1.hex()} (1d0d=SLA still on)")
        return False
    pos = 0
    while pos < len(data):
        chunk = data[pos:pos + 0x200]
        pl.usbwrite(chunk)
        pos += len(chunk)
    pl.usbwrite(b"")
    cks = read_exact(pl, 2)
    st2 = read_exact(pl, 2)
    log(f"    da checksum raw={cks.hex()} final_status raw={st2.hex()}")
    if st2 != b"\x00\x00":
        log(f"    SEND_DA/DAA rejected: {st2.hex()}")
        return False
    return True


def jump_da(pl, addr: int, log=print) -> bool:
    log(f"[*] JUMP_DA (0xD5) addr={addr:#x} ...")
    pl.usbwrite(b"\xd5")
    if read_exact(pl, 1) != b"\xd5":
        log("ERROR: 0xD5 echo mismatch")
        return False
    pl.usbwrite(struct.pack(">I", addr))
    echo = read_exact(pl, 4)
    if echo != struct.pack(">I", addr):
        log(f"ERROR: 0xD5 addr echo mismatch: {echo.hex()}")
        return False
    st = read_exact(pl, 2)
    log(f"    jump status raw={st.hex()}")
    if st != b"\x00\x00":
        log(f"    JUMP_DA rejected: {st.hex()}")
        return False
    return True


def parse_token_offset(blob: bytes) -> int:
    """Locate the 32-byte token window of the subtype-7 E0 package."""
    if len(blob) < 0x70:
        raise ValueError("blob too short")
    file_len = struct.unpack_from("<I", blob, 0x20)[0]
    sig_len = struct.unpack_from("<I", blob, 0x2C)[0]
    if struct.unpack_from("<H", blob, 0x18)[0] != 5:
        raise ValueError("unexpected FileInfo file_type")
    if struct.unpack_from("<I", blob, 0x34)[0] != 0xC2610000:
        raise ValueError("unexpected FileInfo attr")
    P = file_len - sig_len
    off = P + 4
    n = 0
    last4 = None
    while off + 0x10 <= file_len and n < 4:
        magic = struct.unpack_from("<I", blob, off)[0]
        if magic != 0xE291F358:
            raise ValueError(f"bad TLV magic at {off:#x}: {magic:#x}")
        size = struct.unpack_from("<H", blob, off + 8)[0]
        typ = (struct.unpack_from("<I", blob, off + 0xC)[0] >> 16) & 0xF
        if typ == 4:
            last4 = off
        if size == 0:
            raise ValueError("zero TLV size")
        off += size
        n += 1
    if last4 is None:
        raise ValueError("no type4 entry found")
    return last4 + 0x10


def patch_token(blob: bytes, socid: bytes) -> tuple[bytes, int]:
    if len(socid) != 32:
        raise ValueError(f"SOC_ID must be 32 bytes, got {len(socid)}")
    toff = parse_token_offset(blob)
    if toff + 32 > len(blob):
        raise ValueError(f"token window beyond blob: {toff:#x}")
    out = bytearray(blob)
    out[toff:toff + 32] = socid
    return bytes(out), toff


def verify_token_packages(final_path: Path, ver2_path: Path, log=print):
    final_b = Path(final_path).read_bytes()
    ver2_b = Path(ver2_path).read_bytes()
    for label, b, want_sha in (
        ("final", final_b, TOKPKG_FINAL_SHA256),
        ("ver2", ver2_b, TOKPKG_VER2_SHA256),
    ):
        if len(b) != 0xB00:
            raise BromError(f"{label} package size {len(b)} != 0xB00")
        got = sha256_hex(b)
        if got != want_sha:
            raise BromError(f"{label} package sha256 mismatch: {got} != {want_sha}")
        toff = parse_token_offset(b)
        if toff != 0xA40:
            raise BromError(f"{label} token offset {toff:#x} != 0xa40")
        log(f"[*] {label}: {len(b)} B sha256={got} token_off={toff:#x}")
    return final_b, ver2_b


def run_brom_bypass(*, final_path: Path, ver2_path: Path, auth_path: Path, da1_bytes: bytes,
                    save_blob: str | None = None, timeout: float = 30.0,
                    force: bool = False, log=print) -> bool:
    """Run BROM SLA bypass + SEND_AUTH + SEND_DA(DA1) + JUMP_DA.

    Returns True when DA1 has been jumped to (JUMP_DA status 0).
    """
    try:
        final_b, ver2_b = verify_token_packages(final_path, ver2_path, log)
    except Exception as exc:  # noqa: BLE001
        log(f"ERROR: token package verification failed: {exc}")
        return False

    auth = Path(auth_path).read_bytes()
    if sha256_hex(auth) != AUTH_SV5_SHA256:
        log(f"[!] warning: auth_sv5 sha256={sha256_hex(auth)} != known yunluo stock "
            f"{AUTH_SV5_SHA256}")
    if len(da1_bytes) != 0x610C0:
        log(f"ERROR: DA1 region length {len(da1_bytes):#x} != 0x610c0")
        return False

    mtk = make_brom_mtk()
    log(f"[*] Waiting for BROM 0e8d:0003 (up to {timeout:.0f}s)...")
    if not wait_for_brom(mtk, timeout, log=log):
        log(f"ERROR: BROM not found. USB state: {usb_mode_summary()}")
        try:
            mtk.port.close()
        except Exception:
            pass
        return False
    try:
        pl = mtk.preloader
        hwcode, hwver = brom_hwcode(pl)
        tc_before = brom_target_config(pl)
        log(f"[+] BROM hwcode={hwcode:#06x} hwver={hwver:#06x} "
            f"target_config={tc_before:#x} ({fmt_target_config(tc_before)})")
        if hwcode != HW_CODE_EXPECTED:
            log("ERROR: unexpected hwcode; refusing.")
            return False

        rf = {}
        for addr, name in ((EFUSE_60, "EFUSE_60"), (EFUSE_120, "EFUSE_120"),
                           (EFUSE_130, "EFUSE_130"), (EFUSE_10810, "EFUSE_10810")):
            try:
                rf[name] = brom_read32(pl, addr)
                log(f"    {name} @{addr:#010x} = {rf[name]:#010x}")
            except Exception as exc:  # noqa: BLE001
                log(f"    {name} @{addr:#010x} = READFAIL ({exc})")

        ok = True
        if "EFUSE_60" in rf:
            if rf["EFUSE_60"] & (1 << 17):
                ok = False
                log("[!] precondition FAIL: EFUSE_60 bit17 != 0")
            if rf["EFUSE_60"] & (1 << 15):
                ok = False
                log("[!] precondition FAIL: EFUSE_60 bit15 != 0")
        if "EFUSE_130" in rf:
            if rf["EFUSE_130"] & 3:
                ok = False
                log(f"[!] precondition FAIL: EFUSE_130 low2={rf['EFUSE_130'] & 3}")
            if rf["EFUSE_130"] & (1 << 4):
                ok = False
                log("[!] precondition FAIL: EFUSE_130 bit4 != 0")
        if not ok and not force:
            log("ERROR: eFuse preconditions mismatch; aborting before consuming 0xE0 "
                "(use --force-brom to override).")
            return False

        socid = e7_socid(pl, log=log)
        try:
            e1_meid(pl, log=log)
        except Exception as exc:  # noqa: BLE001
            log(f"[!] E1 read failed: {exc}")

        if rf.get("EFUSE_10810") == 0xFFFFFFFF:
            base_blob, chosen = ver2_b, "tokpkg_sub7_ver2 (EFUSE_10810==0xffffffff)"
        else:
            base_blob, chosen = final_b, "tokpkg_sub7_final"
        blob, toff = patch_token(base_blob, socid)
        log(f"[*] chosen package: {chosen}")
        log(f"[*] patched SOC_ID at token_off={toff:#x}; blob len={len(blob)} "
            f"sha256={sha256_hex(blob)} xor16={xor16(blob):#06x}")
        if save_blob:
            Path(save_blob).write_bytes(blob)
            log(f"[*] saved patched blob: {save_blob}")

        log(f"[*] Sending 0xE0 len={len(blob)} (0x{len(blob):x}) ...")
        pl.usbwrite(b"\xe0")
        echo = pl.usbread(1)
        if echo != b"\xe0":
            log(f"ERROR: 0xE0 echo mismatch: {echo!r}")
            return False
        pl.usbwrite(struct.pack(">I", len(blob)))
        echo_len = pl.usbread(4)
        if echo_len != struct.pack(">I", len(blob)):
            log(f"ERROR: len echo mismatch: {echo_len!r}")
            return False
        st1 = pl.usbread(2)
        log(f"[*] upload status raw={st1.hex()}")
        if st1 != b"\x00\x00":
            log(f"[-] E0 did not accept upload (status {st1.hex()}); "
                "0x700f=cap/gate, 0x1d0c=one-shot used, 0x1d0d=gate.")
            try:
                tc_after = brom_target_config(pl)
                log(f"[*] target_config after={tc_after:#x} SLA={bool(tc_after & 2)}")
            except Exception as exc:  # noqa: BLE001
                log(f"[!] D8 after failed: {exc}")
            return False

        pl.usbwrite(blob)
        cks_raw = read_exact(pl, 2)
        cks = struct.unpack(">H", cks_raw)[0]
        log(f"[*] upload checksum word raw={cks_raw.hex()} be={cks:#06x} "
            f"expected={xor16(blob):#06x}")
        st2_raw = read_exact(pl, 2)
        st2 = struct.unpack(">H", st2_raw)[0]
        log(f"[*] final status raw={st2_raw.hex()} be={st2:#06x}")

        tc_after = brom_target_config(pl)
        log(f"[*] target_config after={tc_after:#x} ({fmt_target_config(tc_after)}) "
            f"SLA={bool(tc_after & 2)}")

        if not (st2 == 0 and not (tc_after & 2)):
            if st2 == 0x7011:
                log("[-] RESULT: token compare mismatch (0x7011); SLA remains.")
            elif st2 == 0:
                log("[!] RESULT: status 0 but D8 SLA bit still 1; unexpected.")
            else:
                log(f"[-] RESULT: verifier rejected status {st2:#06x}; SLA remains.")
            return False

        log("[+] RESULT: PACKAGE ACCEPTED AND SLA DISABLED (bit1=0)!")
        log(f"[*] auth: {auth_path} size={len(auth)} sha256={sha256_hex(auth)}")
        log(f"[*] DA1 : region len={len(da1_bytes):#x} sha256={sha256_hex(da1_bytes)}")
        if not send_auth(pl, auth, log=log):
            log("[-] SEND_AUTH failed; stopping before SEND_DA.")
            return False
        if not send_da(pl, DA1_ADDR, da1_bytes, DA1_SIGLEN, log=log):
            log("[-] SEND_DA failed; stopping before JUMP_DA.")
            return False
        if not jump_da(pl, DA1_ADDR, log=log):
            log("[-] JUMP_DA failed.")
            return False
        log("[+] JUMP_DA ok: DA1 should now be running.")
        return True
    except Exception as exc:  # noqa: BLE001
        log(f"ERROR: {exc!r}")
        return False
    finally:
        try:
            mtk.port.close()
        except Exception:
            pass
