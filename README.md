# yunluo-unbrick — Redmi Pad (MT6789 / MT8781) BROM SLA bypass & restore

Live-tested unbrick toolkit for the **Xiaomi Redmi Pad `yunluo`** (`MT6789` /
`MT8781`, hwcode `0x1208`, stock firmware `OS1.0.9.0.ULYMIXM_14.0`).

It restores a device stuck in a BROM brick (e.g. after `fastboot reboot
recovery` writes `boot-recovery` into `misc`) back to booting stock Android,
without losing `super`/`userdata`.

> **Status:** validated end-to-end on real hardware on 2026-12-29.
> Final log: [`docs/evidence/finish_restore_live_20261229T050136Z.log`](docs/evidence/finish_restore_live_20261229T050136Z.log)

---

## What it does

1. **BROM SLA bypass** — sends a crafted ≤0xB00 subtype-7 `0xE0` package
   (`assets/tokpkg_sub7_final.bin`, fallback `tokpkg_sub7_ver2.bin`) whose
   32-byte token window (offset `0xa40`) is patched at runtime with the live
   `0xE7` SOC_ID. The token lies outside all signed/hashed ranges, so no private
   keys are needed. Live result: `0xE0` status `0000`, `D8 target_config`
   `0xe7 → 0xe5` (SLA disabled).
2. **DA1** — `SEND_AUTH(auth_sv5)` → `SEND_DA(DA1 @ 0x200000)` → `JUMP_DA`.
3. **DA1 HeapBait** — failing `CMD:BOOT-TO` staging at `0x40000000` (stub +
   digest), then `CMD:DEBUG:DRAM-REPAIR` with declared `L=0x3c` and a 0x4c-byte
   overflow. `free()` writes `dpc->cb=0x40000000`; `cmd_loop` calls the 100-byte
   stub, which updates DA1's expected-DA2-digest slot (`0x260f90`) while
   preserving `r4-r11`. The real `BOOT-TO` then loads the patched DA2.
4. **DA2** — patches the security-policy gate `sub_40029858`
   (`0x29858: 01 → 00`), clears the first `0x1000` bytes of `misc`
   (UFS-LUA2 `0x8000`) with a corrected streaming `WRITE-FLASH` implementation
   (no extra `raw=True` ack), sync-checks the transport, and flashes stock
   `boot_a`, `vendor_boot_a` and `dtbo_a`.
5. **Power-cycle** → stock Android boots with existing `super` and `userdata`.

Everything in steps 1–4 is implemented in one entry point:
[`scripts/yunluo_restore.py`](scripts/yunluo_restore.py).

## Repository layout

```
assets/
  tokpkg_sub7_final.bin     # primary E0 SLA-bypass token package (2816 B)
  tokpkg_sub7_ver2.bin      # fallback when EFUSE 0x11c10810 == 0xffffffff
docs/
  TECHNICAL_WRITEUP.md      # full technical explanation + addresses
  PROTOCOL_NOTES.md         # BROM/DA wire protocol and ack sequencing
  LIVE_RUN_2026-12-29.md    # live failures, fixes and final successful run
  TROUBLESHOOTING.md        # status codes, button timing, recovery notes
  DISCLAIMER.md
  evidence/                 # sanitized live log, hashes, stub regression
scripts/
  yunluo_restore.py         # main all-in-one live restore
  selftest_offline.py       # no-hardware verification
yunluo/
  brom.py                   # BROM primitives + E0 token bypass
  da1.py                    # DA_BR parser + HeapBait chain + fixed stub
  da2.py                    # DA2 attach, frame logger, raw=False writeflash
  common.py                 # paths, mtkclient discovery, logging
setup.sh                    # venv + external bkerler/mtkclient checkout
requirements.txt
```

## Requirements

- Linux (tested on x86_64), Python 3.10+, `git`, `sudo`.
- A USB data cable and the tablet in **BROM mode**:
  power off (hold Power 15–20 s), hold **Volume Up + Volume Down**, connect USB.
  `lsusb` should show `0e8d:0003`.
- Stock firmware directory `yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0/`
  containing at least:
  - `images/download_agent/DA_BR.bin`
    (SHA-256 `98e5851b…159a89`, the exploit is address-specific to this build)
  - `images/download_agent/auth_sv5.auth`
    (SHA-256 `f75f4387…6c34`)
  - `images/MT6789_Android_scatter.xml`
  - `images/boot.img`, `images/vendor_boot.img`, `images/dtbo.img`
- The firmware is **not** redistributed here. Use the **Fastboot ROM**
  (`yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0_*.tgz`, typically ~6+ GB),
  not the Recovery ROM. Obtain it from the official/community firmware
  archives (e.g. Xiaomi Firmware Updater, MiFirm, or the stock-firmware section
  of your device's 4PDA thread), extract it and verify:

  ```bash
  tar -xf yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0_*.tgz
  sha256sum yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0/images/download_agent/DA_BR.bin
  # must be 98e5851bce5271c1fab4be5ab40bc04e98d00dd2aa311eb78ef2d4a70e159a89
  sha256sum yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0/images/download_agent/auth_sv5.auth
  # must be f75f4387b279e27271cbf9c038837dd73620c75870bcf76bb56c1fc51f1f6c34
  ```

  Only the `images/download_agent/DA_BR.bin`, `auth_sv5.auth`,
  `images/MT6789_Android_scatter.xml`, `images/boot.img`,
  `images/vendor_boot.img` and `images/dtbo.img` files are read from it.
- `mtkclient` and Python packages are fetched automatically by `./setup.sh`.

## Setup

```bash
git clone <your-fork-url> yunluo-unbrick
cd yunluo-unbrick
./setup.sh                    # creates .venv and clones mtkclient into third_party/
source .venv/bin/activate
export YUNLUO_FW_DIR=/path/to/yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0
```

Run the offline checks first:

```bash
python3 scripts/selftest_offline.py --da-path "$YUNLUO_FW_DIR/images/download_agent/DA_BR.bin"
python3 scripts/yunluo_restore.py --dry-run --fw-dir "$YUNLUO_FW_DIR"
```

## Usage

1. Power off the tablet completely (unplug USB, hold **Power** 15–20 s).
2. Hold **Volume Up + Volume Down**, plug in USB, confirm `0e8d:0003`.
3. Run the restore (the E0 attempt is one-shot per BROM session; reconnect
   BROM if it fails):

```bash
sudo -E .venv/bin/python -u scripts/yunluo_restore.py \
  --execute --yes \
  --fw-dir "$YUNLUO_FW_DIR" \
  --save-blob logs/tokpkg_patched.bin
```

The script performs the BROM phase in the current process and then re-executes
itself with `--skip-brom` in a fresh process to attach to DA1 (this mirrors the
live-proven two-process handoff).

Expected milestones in the log:

```
[+] BROM hwcode=0x1208 ... target_config=0xe7
[+] RESULT: PACKAGE ACCEPTED AND SLA DISABLED (bit1=0)!
[+] JUMP_DA ok: DA1 should now be running.
...
stub ran and returned; DA1 is alive and ready
[+] Patched DA2 booted successfully
[+] misc head writeflash returned success
[+] transport aligned after raw=False writeflash
[+] flashed boot_a
[+] flashed vendor_boot_a
[+] flashed dtbo_a
[+] restore writes complete
[+] SUCCESS
```

4. Unplug USB, hold **Power** ~15–20 s, then power on **normally** (no buttons).
   Stock Android should boot with `super`/`userdata` intact.

> Do **not** run `fastboot reboot recovery` after restoring — it writes
> `boot-recovery` into `misc` and recreates the brick.

### Useful options

- `--skip-brom` — attach to an already running DA1 (if you ran the BROM bypass
  separately, e.g. with `--brom-only`).
- `--brom-only` — stop after BROM SLA bypass + `SEND_AUTH` + `SEND_DA` +
  `JUMP_DA`.
- `--also-slot-b` — additionally flash `boot_b`, `vendor_boot_b`, `dtbo_b`.
- `--full-stock` — flash the complete stock image set (35 images, ~5.72 GiB:
  `super`, `cust`, `rescue`, `vbmeta*`, `lk`, `tee`, `gz`, `boot_ab`,
  `vendor_boot_ab`, etc.) through DA2 using streaming writeflash instead of the
  minimal `boot_a`/`vendor_boot_a`/`dtbo_a` set. Preloader and userdata are
  excluded by default (`--flash-preloader`, `--wipe-userdata` to include them;
  `--wipe-userdata` writes `userdata.img` but does not erase metadata).
  The minimal mode is live-tested; `--full-stock` uses the same verified
  writeflash path over the other stock images and is dry-run validated.
- `--flash-preloader` — with `--full-stock`: also write
  `preloader`/`preloader_backup` (UFS-LUA0/LUA1).
- `--wipe-userdata` — with `--full-stock`: also write `userdata.img`.
- `--no-frames` — disable DA2 TX/RX frame logging.
- `--log PATH` — custom log path (default `logs/restore_<timestamp>.log`).

### Full stock firmware flash (all files)

If a user wants to rewrite the whole firmware package, two options:

1. **Fastboot (official stock scripts, recommended for a complete wipe):**
   after the restore script has cleared `misc` and restored boot, power-cycle,
   hold **Volume Down** to enter fastboot, verify `fastboot getvar product`
   is `yunluo` and `unlocked: yes`, then run from the extracted stock firmware
   directory:
   - `bash flash_all_except_storage.sh` — all stock partitions, keeps userdata;
   - `bash flash_all.sh` — all stock partitions, wipes userdata/metadata.

   These scripts flash `preloader_ab`, `super`, `cust`, `rescue`, `vbmeta*`,
   `lk`, `tee`, `logo`, `gz`, `boot`, `vendor_boot`, etc.
2. **Without fastboot — DA2 full-stock mode:**
   run the restore script with `--full-stock` (add `--flash-preloader` /
   `--wipe-userdata` if truly everything is required). All images are streamed
   from disk; `super.img` is never loaded into RAM.

## Scope and safety notes

- Intended only for **your own** Redmi Pad `yunluo` with the stock
  `OS1.0.9.0.ULYMIXM_14.0` `DA_BR.bin`. The script refuses a different
  `DA_BR.bin` hash and a different hwcode.
- No eFuse or preloader writes. `super`, `userdata`, `vbmeta` and preloader are
  not touched by the default restore; only `misc` head and slot-A
  `boot`/`vendor_boot`/`dtbo` are written.
- Back up `misc` yourself if you modify the script; the original research run
  saved `misc[0:0x1000]` before clearing it (hash in `docs/evidence/hashes.txt`).
- `mtkclient` is an external GPLv3 dependency; see `LICENSE` (GPLv3) and
  credit below.

## Documentation

- [Technical write-up](docs/TECHNICAL_WRITEUP.md) — vulnerability details,
  addresses, token package layout, HeapBait geometry, stub bug/fix, DA2 policy
  patch, `raw=True` ack bug.
- [Protocol notes](docs/PROTOCOL_NOTES.md) — wire-level BROM / DA XML flow.
- [Live run log & timeline](docs/LIVE_RUN_2026-12-29.md).
- [Troubleshooting](docs/TROUBLESHOOTING.md).
- [Disclaimer](docs/DISCLAIMER.md).

## Credits & license

- USB / MTK protocol layer: [bkerler/mtkclient](https://github.com/bkerler/mtkclient) (GPLv3).
- BROM SLA token-package bypass, DA1 HeapBait integration, fixed stub, DA2
  policy patch and `raw=False` streaming writeflash: original research for
  Redmi Pad `yunluo`, 2026-12-29.

Licensed under **GPL-3.0** (see [`LICENSE`](LICENSE)).
