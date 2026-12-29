#!/usr/bin/env python3
"""yunluo_restore.py - complete live restore for Redmi Pad `yunluo` (MT6789, hwcode 0x1208).

This script performs the full chain that was validated live on 2026-12-29:
  1. BROM SLA bypass via the <=0xB00 subtype-7 E0 token package (token = E7 SOC_ID)
     -> SEND_AUTH(auth_sv5) -> SEND_DA(DA1) -> JUMP_DA(0x200000).
  2. DA1 HeapBait: failing BOOT-TO staging -> CMD:DEBUG:DRAM-REPAIR L=0x3c
     -> forged DPC callback -> 100-byte stub updates DA1's DA2 digest slot
     -> BOOT-TO of the policy-patched DA2 (sub_40029858 byte 0x29858 01->00).
  3. DA2: UFS init -> clear `misc` head (UFS-LUA2 0x8000, 0x1000 zeros) using a
     corrected streaming writeflash without mtkclient's extra raw=True ack ->
     SET-HOST-INFO sync check -> flash stock boot_a/vendor_boot_a/dtbo_a.

After success: power-cycle the device; it boots stock Android with super and
userdata untouched.  The stock firmware/DA/auth files are NOT shipped with this
repository - point --fw-dir at your own yunluo OS1.0.9.0.ULYMIXM package.

Usage:
  python3 scripts/yunluo_restore.py --dry-run --fw-dir /path/to/yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0
  sudo -E .venv/bin/python -u scripts/yunluo_restore.py --execute --yes --fw-dir /path/to/firmware

The script re-executes itself after the BROM phase to attach to DA1 in a fresh
process (this mirrors the live-proven two-process handoff).
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from yunluo import brom, common, da1, da2  # noqa: E402

ASSETS = ROOT / "assets"
TOKPKG_FINAL = ASSETS / "tokpkg_sub7_final.bin"
TOKPKG_VER2 = ASSETS / "tokpkg_sub7_ver2.bin"


def build_arg_parser():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="validate assets and print the plan only")
    ap.add_argument("--execute", action="store_true", help="perform the live restore")
    ap.add_argument("--yes", action="store_true", help="confirm --execute")
    ap.add_argument("--skip-brom", action="store_true",
                    help="skip BROM phase; attach to an already running DA1")
    ap.add_argument("--brom-only", action="store_true",
                    help="do only the BROM bypass + SEND_AUTH/DA1/JUMP_DA, then exit")
    ap.add_argument("--fw-dir", default=None,
                    help="path to yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0 (or $YUNLUO_FW_DIR)")
    ap.add_argument("--da-path", default=None,
                    help="DA_BR.bin path (default: <fw-dir>/images/download_agent/DA_BR.bin)")
    ap.add_argument("--auth", default=None,
                    help="auth_sv5.auth path (default: <fw-dir>/images/download_agent/auth_sv5.auth)")
    ap.add_argument("--save-blob", default=None, help="save the SOC_ID-patched E0 blob to this path")
    ap.add_argument("--timeout", type=float, default=30.0, help="BROM wait timeout (seconds)")
    ap.add_argument("--force-brom", action="store_true", help="ignore eFuse precondition mismatch")
    ap.add_argument("--also-slot-b", action="store_true",
                    help="also flash stock boot_b/vendor_boot_b/dtbo_b (default: slot A only)")
    ap.add_argument("--full-stock", action="store_true",
                    help="flash the complete stock image set (both slots, super, cust, rescue, "
                         "vbmeta*, lk, etc.) via DA2 instead of the minimal boot_a/vendor_boot_a/dtbo_a set")
    ap.add_argument("--flash-preloader", action="store_true",
                    help="with --full-stock: also flash preloader/preloader_backup (UFS-LUA0/LUA1)")
    ap.add_argument("--wipe-userdata", action="store_true",
                    help="with --full-stock: also flash userdata.img (note: metadata erase is not performed)")
    ap.add_argument("--no-frames", action="store_true",
                    help="disable da2 frame-level TX/RX logging")
    ap.add_argument("--log", default=None, help="log file path (default: logs/restore_<timestamp>.log)")
    ap.add_argument("--append-log", action="store_true", help=argparse.SUPPRESS)
    return ap


def resolve_paths(args):
    fw_dir = common.find_fw_dir(args.fw_dir)
    da_path = Path(args.da_path) if args.da_path else fw_dir / "images" / "download_agent" / "DA_BR.bin"
    auth_path = Path(args.auth) if args.auth else fw_dir / "images" / "download_agent" / "auth_sv5.auth"
    return fw_dir, da_path, auth_path


def validate_and_plan(args, fw_dir: Path, da_path: Path, auth_path: Path, log):
    final_b, ver2_b = brom.verify_token_packages(TOKPKG_FINAL, TOKPKG_VER2, log)
    if not da_path.is_file():
        raise RuntimeError(
            f"DA_BR.bin not found: {da_path}\n"
            "Pass --fw-dir pointing to your stock yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0.")
    assets = da1.parse_da_assets(da_path)
    log(f"[*] DA_BR sha256={assets['da_file_sha256']}")
    log(f"[*] DA1 region={len(assets['da1']):#x} sha256={da1.sha256_bytes(assets['da1'])}")
    log(f"[*] DA2 patched digest={assets['digest_patched'].hex()}")
    log(f"[*] fixed stub len={len(assets['stub'])} sha256={da1.sha256_bytes(assets['stub'])}")
    log(f"[*] staged blob len={len(assets['blob'])} sha256={da1.sha256_bytes(assets['blob'])}")
    log(f"[*] DRAM payload len={len(assets['dram_payload'])} "
        f"sha256={da1.sha256_bytes(assets['dram_payload'])}")
    if not auth_path.is_file():
        raise RuntimeError(f"auth_sv5.auth not found: {auth_path}")
    log(f"[*] auth_sv5={auth_path} sha256={common.sha256_file(auth_path)}")
    if args.full_stock:
        plan = da2.build_full_stock_plan(fw_dir, slots="both",
                                         wipe_userdata=args.wipe_userdata,
                                         flash_preloader=args.flash_preloader)
        log(f"[*] FULL STOCK plan: {len(plan)} images "
            f"(preloader={'yes' if args.flash_preloader else 'no'}, "
            f"userdata={'yes' if args.wipe_userdata else 'no'})")
    else:
        plan = da2.build_restore_plan(fw_dir, include_b=args.also_slot_b)
        log(f"[*] restore plan: misc zeros UFS-LUA2 {da2.MISC_LU_OFFSET:#x}/{da2.MISC_CLEAR_LEN:#x} "
            f"+ {len(plan)} stock partitions")
    total_bytes = sum(op["bytes"] for op in plan)
    log(f"[*] image total: {total_bytes / (1024 ** 3):.2f} GiB")
    for op in plan:
        sha = f" sha256={op['sha256']}" if "sha256" in op else ""
        log(f"    {op['part']:16s} <- {op['file']:20s} addr={op['addr']:#010x} "
            f"part={op.get('parttype', 'lu2')} size={op['size']:#x} "
            f"bytes={op['bytes']:#x}{sha}")
    return assets, plan


def run_post_da1(args, fw_dir: Path, da_path: Path, auth_path: Path, assets, plan, log):
    log("[*] === DA1/DA2 restore phase ===")
    log(f"[*] DA_BR={da_path} sha256={assets['da_file_sha256']}")
    log(f"[*] mode={'FULL STOCK' if args.full_stock else 'minimal boot restore'}: "
        f"{len(plan)} images")
    log(f"[*] auth={auth_path}")
    mtk, dl, da = da2.attach_running_da1(da_path, log)
    log("[+] attached to DA1")
    log("[*] DA1 HeapBait -> patched DA2")
    da1.perform_da1_chain(da, assets, log=log)
    log("[+] patched DA2 booted")
    fl = da2.FrameLogger(da, log, enabled=not args.no_frames)
    try:
        ok = da2.do_restore(dl, da, fw_dir, log,
                            include_b=args.also_slot_b,
                            full_stock=args.full_stock,
                            wipe_userdata=args.wipe_userdata,
                            flash_preloader=args.flash_preloader)
    finally:
        fl.enabled = False
    if ok:
        log("[+] SUCCESS: misc cleared and stock boot images flashed.")
        log("[*] Power-cycle the device (unplug USB, hold Power 15-20 s, then power on normally).")
        log("[*] Do NOT run `fastboot reboot recovery` afterwards (it writes boot-recovery into misc).")
        return 0
    log("[!] FAILED: see frame log above; device remains in DA for diagnostics.")
    return 1


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
    except Exception:
        pass
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    if args.execute and not args.yes:
        ap.error("--execute requires --yes")
    if args.execute and args.dry_run:
        ap.error("choose either --dry-run or --execute")
    dry = not args.execute

    fw_dir, da_path, auth_path = resolve_paths(args)
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    default_log_dir = ROOT / "logs"
    log_path = Path(args.log) if args.log else default_log_dir / (
        f"restore_dry_{ts}.log" if dry else f"restore_live_{ts}.log")
    log = common.Logger(log_path, append=args.append_log)
    log(f"{'=' * 78}")
    log(f"yunluo_restore: {'DRY-RUN' if dry else 'EXECUTE'} "
        f"fw_dir={fw_dir} log={log_path}")
    try:
        try:
            assets, plan = validate_and_plan(args, fw_dir, da_path, auth_path, log)
        except Exception as exc:  # noqa: BLE001
            log(f"ERROR: validation failed: {exc}")
            return 2

        if dry:
            log("[DRY] Plan:")
            log("  1. BROM 0e8d:0003: read hwcode/eFuse/E7 SOC_ID; patch token @0xa40 in "
                f"{TOKPKG_FINAL.name} (or ver2 if EFUSE_10810==0xffffffff); send 0xE0 len=0xb00; "
                "expect status 0000 and D8 SLA bit1=0.")
            log("  2. SEND_AUTH(auth_sv5) -> SEND_DA(DA1@0x200000, len 0x610c0, siglen 0x100) "
                "-> JUMP_DA(0x200000).")
            log("  3. DA1: failing BOOT-TO staging at 0x40000000; DRAM-REPAIR L=0x3c overflow; "
                "100-byte stub copies patched DA2 digest 0x40000080->0x260f90; BOOT-TO patched DA2.")
            log("  4. DA2: NOTIFY-INIT-HW, GET-HW-INFO, partition table; WRITE-FLASH misc zeros "
                f"(UFS-LUA2 {da2.MISC_LU_OFFSET:#x}/{da2.MISC_CLEAR_LEN:#x}); SET-HOST-INFO sync.")
            log("  5. Flash stock images (raw=False streaming writeflash): "
                f"{'FULL STOCK' if args.full_stock else 'minimal boot restore'}, {len(plan)} files")
            for op in plan:
                log(f"       {op['part']} <- {op['file']} @ {op['addr']:#x}")
            log("  6. Exit; manually power-cycle and boot Android normally.")
            log("[DRY] no USB access performed.")
            return 0

        if args.skip_brom:
            return run_post_da1(args, fw_dir, da_path, auth_path, assets, plan, log)

        # --- Phase 1: BROM bypass in this process -------------------------
        log("[*] === BROM bypass phase ===")
        ok = brom.run_brom_bypass(
            final_path=TOKPKG_FINAL,
            ver2_path=TOKPKG_VER2,
            auth_path=auth_path,
            da1_bytes=assets["da1"],
            save_blob=args.save_blob,
            timeout=args.timeout,
            force=args.force_brom,
            log=log,
        )
        log(f"[*] BROM bypass result: {ok}")
        log.close()
        if not ok:
            return 1
        if args.brom_only:
            print("[+] BROM bypass + DA1 jump done (--brom-only). "
                  "Run again with --skip-brom to restore via DA2.")
            return 0

        # --- Phase 2: fresh process attaches to DA1 (live-proven handoff) --
        child_args = [
            sys.executable, "-u", str(Path(__file__).resolve()),
            "--skip-brom", "--execute", "--yes",
            "--fw-dir", str(fw_dir),
            "--da-path", str(da_path),
            "--auth", str(auth_path),
            "--log", str(log_path),
            "--append-log",
        ]
        if args.also_slot_b:
            child_args.append("--also-slot-b")
        if args.full_stock:
            child_args.append("--full-stock")
        if args.flash_preloader:
            child_args.append("--flash-preloader")
        if args.wipe_userdata:
            child_args.append("--wipe-userdata")
        if args.no_frames:
            child_args.append("--no-frames")
        os.execv(sys.executable, child_args)
        return 1  # unreachable
    finally:
        try:
            log.close()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
