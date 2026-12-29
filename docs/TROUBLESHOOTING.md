# Troubleshooting

## Entering BROM mode

1. Unplug USB.
2. Hold **Power** for 15–20 s to force power off. Verify the tablet disappears
   from `lsusb` (`lsusb | grep 0e8d` empty).
3. Hold **Volume Up + Volume Down** simultaneously and plug in the USB cable.
4. `lsusb | grep 0e8d` should show `0e8d:0003`. Start the script quickly; BROM
   waits only a short window (~3 s) for a host command before booting preloader.

On some USB controllers/ports, BROM does not appear with one port; try another
USB port/cable or hold the buttons before connecting.

## Permission errors / device not found

- Run with `sudo -E` so `pyusb`/libusb can claim the CDC interface.
- Make sure no other mtkclient/SP Flash Tool process holds the device.
- Verify the virtualenv: `.venv/bin/python -c "import usb, Cryptodome"`.

## BROM `0xE0` failures

| status | meaning / action |
|---|---|
| `0x0000` + `D8 0xe7→0xe5` | success; SLA disabled |
| `0x7011` | token mismatch — verify `0xE7` SOC_ID read and token offset `0xa40`; reconnect BROM and retry |
| `0x700f` | cap/gate rejection — wrong package length/content |
| `0x1d0c` | one-shot already consumed in this BROM session — power-cycle and re-enter BROM |
| `0x1d0d` | gate/SLA closed |
| `0x700e` | signature/verifier rejection — wrong package or corrupted asset; check SHA-256 with `selftest_offline.py` |
| `0x706c` | eFuse/version failure — if `EFUSE 0x11c10810 == 0xffffffff`, script selects `tokpkg_sub7_ver2.bin`; check eFuse read works |

Precondition failure messages for `EFUSE_60`/`EFUSE_130` abort before consuming
the one-shot `0xE0`. Do not override with `--force-brom` unless the eFuse values
match a known yunluo variant.

## Where to get the stock firmware files

You need the **Fastboot ROM** for `yunluo` build
`OS1.0.9.0.ULYMIXM_14.0` (`yunluo_global_images_OS1.0.9.0.ULYMIXM_14.0_*.tgz`).
A Recovery ROM does not contain the needed `download_agent/` files and
scatter. Common sources are Xiaomi Firmware Updater, MiFirm mirrors, or the
official-firmware links in the device's 4PDA thread. After extracting the
archive, verify `images/download_agent/DA_BR.bin` and `auth_sv5.auth` against
the SHA-256 values in `docs/evidence/hashes.txt`; a different build has a
different `DA_BR.bin` and is not supported by the fixed exploit addresses.

## Wrong DA_BR.bin / hwcode mismatch

The exploit addresses are specific to the stock
`OS1.0.9.0.ULYMIXM_14.0` `DA_BR.bin` (SHA-256
`98e5851bce5271c1fab4be5ab40bc04e98d00dd2aa311eb78ef2d4a70e159a89`). The script
refuses any other hash and refuses hwcode != `0x1208`. Obtain the matching stock
firmware package; do not force other images.

## DA1 HeapBait failures

- If the script fails at `expected CMD:START after stub`, the old stub bug is
  present or a different DA1 build is in use. This repo contains the fixed
  100-byte stub (verified by `selftest_offline.py`).
- If `BOOT-TO staging unexpectedly reported success` or DRAM-REPAIR ack fails,
  the DA state/version differs; reconnect BROM from a power cycle.
- A hung DA1 (USB `0e8d:0003` present but silent) cannot be recovered over USB;
  power-cycle the tablet and redo the BROM bypass in a fresh BROM session.

## `Read flash isn't supported` after writeflash

This was caused by `mtkclient`'s `upload(raw=True)` sending an extra `OK` ack
after the final data chunk, desynchronizing the next DA2 command. This repo's
`yunluo/da2.py` uses `upload_stream_noraw()` with no extra ack; after the write
it runs `CMD:SET-HOST-INFO` as a transport sanity check and stops before
flashing boot images if that fails.

`mtkclient`'s generic `readflash()` is not used by the restore script after the
write; the boot result is the final verification.

## Restore finished but the device did not boot Android

- Ensure you power-cycled (unplug USB, hold Power 15–20 s) and powered on
  **without** holding keys.
- Try entering fastboot: hold **Volume Down** while powering on/connecting USB;
  check `fastboot devices`, `fastboot getvar product`, `fastboot getvar unlocked`.
  If `unlocked: yes`, the stock fastboot package can be flashed with
  `flash_all_except_storage.sh` from the firmware directory.
- If slot A still does not boot, rerun the restore with `--also-slot-b` to write
  the same stock images to slot B, or inspect the frame log.
- Do **not** run `fastboot reboot recovery`: it writes `boot-recovery` into
  `misc` and recreates the original brick.

## MISC geometry check

`misc` in the yunluo UFS scatter is:
- region `UFS_LU2`, byte offset `0x8000`, size `0x400000`
- BCB at offset `0`, bootctrl `BCAB` at `0x804`
- UFS page size `0x1000` (partition table reports start page `0x8`, size `0x400` pages)

The script clears `0x1000` bytes from offset `0x8000` (both BCB and bootctrl).

## Large images / memory / full stock flash

The script streams image files chunk-by-chunk and does not load `super.img` into
RAM. The default restore writes only `boot_a`, `vendor_boot_a`, `dtbo_a`
(about 128 MiB).

For a complete stock rewrite:
- `--full-stock` writes all 35 stock images (about 5.72 GiB, including
  `super.img`), both slots, preloader and userdata excluded unless
  `--flash-preloader` / `--wipe-userdata` are given. This uses the same
  `write_flash_noraw` path as the live-tested minimal restore.
- Or use the stock Xiaomi fastboot scripts (`flash_all_except_storage.sh` /
  `flash_all.sh`) from fastboot after the minimal restore. They also flash
  preloader and handle metadata/userdata erase. `flash_all.sh` wipes userdata.
