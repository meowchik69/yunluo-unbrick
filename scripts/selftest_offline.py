#!/usr/bin/env python3
"""Offline self-test for yunluo-unbrick (no USB/device required)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from yunluo import brom, common, da1, da2  # noqa: E402

ASSETS = ROOT / "assets"
TOKPKG_FINAL = ASSETS / "tokpkg_sub7_final.bin"
TOKPKG_VER2 = ASSETS / "tokpkg_sub7_ver2.bin"

STUB_SHA256 = "12007af748149dd57951f35abc262722a103db30f553c0a703f79692adb7dd28"
BLOB_SHA256 = "1d24c69b291b7a737d358e0dfdc02a357aca6aa6ebb02c13d6fd17dcde0f95a6"
PAYLOAD_SHA256 = "1ccd114fcac091fc942de45d456aa33b01a4bc368ddd498ee8282933ee929ba3"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--da-path", default=None, help="optional stock DA_BR.bin to verify")
    args = ap.parse_args()

    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
        if not cond:
            ok = False

    final_b, ver2_b = brom.verify_token_packages(TOKPKG_FINAL, TOKPKG_VER2, log=print)
    check("token package sizes", len(final_b) == 0xB00 and len(ver2_b) == 0xB00)
    for label, b in (("final", final_b), ("ver2", ver2_b)):
        toff = brom.parse_token_offset(b)
        socid = bytes((i * 7 + 0x11) & 0xFF for i in range(32))
        patched, toff2 = brom.patch_token(b, socid)
        check(f"{label} token offset", toff == 0xA40 and toff2 == 0xA40, hex(toff))
        outside = [i for i in range(len(b)) if not (0xA40 <= i < 0xA60) and b[i] != patched[i]]
        check(f"{label} token patch stays in window",
              not outside and patched[0xA40:0xA60] == socid)

    stub = da1.build_stub()
    check("fixed stub length", len(stub) == 100, hex(len(stub)))
    check("fixed stub sha256", common.sha256_bytes(stub) == STUB_SHA256,
          common.sha256_bytes(stub))

    if args.da_path:
        assets = da1.parse_da_assets(args.da_path)
        check("DA_BR file sha256", assets["da_file_sha256"] == da1.DA_FILE_SHA256)
        check("DA1 region sha256", common.sha256_bytes(assets["da1"]) == da1.DA1_BODY_SHA256)
        check("DA2 patched digest", assets["digest_patched"].hex() == da1.DA2_PATCHED_DIGEST)
        check("stub sha256 in assets", common.sha256_bytes(assets["stub"]) == STUB_SHA256)
        check("blob sha256", common.sha256_bytes(assets["blob"]) == BLOB_SHA256,
              common.sha256_bytes(assets["blob"]))
        check("payload sha256", common.sha256_bytes(assets["dram_payload"]) == PAYLOAD_SHA256,
              common.sha256_bytes(assets["dram_payload"]))
        check("DA2 patch byte", assets["da2_body_orig"][da1.DA2_PATCH_OFF] == da1.DA2_PATCH_ORIG)
    else:
        print("[SKIP] DA_BR.bin checks (pass --da-path to enable)")

    print("RESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
