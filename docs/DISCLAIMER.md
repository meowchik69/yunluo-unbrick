# Disclaimer

This repository documents and automates a low-level bootloader/DA exploit for
the Xiaomi Redmi Pad `yunluo` (MediaTek MT6789 / MT8781) and is provided for
research, repair and educational purposes on devices you own or are explicitly
authorized to service.

- Flashing bootloader/download-agent/partition data carries a risk of permanent
  brick or data loss. No warranty of any kind is provided; use at your own risk.
- The stock firmware, `DA_BR.bin`, `auth_sv5.auth` and Android images are
  proprietary Xiaomi/MediaTek files and are **not** included in this
  repository. Obtain them from your own device's firmware package.
- The exploit targets a specific stock `OS1.0.9.0.ULYMIXM_14.0` `DA_BR.bin`
  build and BROM hwcode `0x1208`. Other firmware versions, devices or SoCs may
  differ and are not supported.
- Do not use this material against devices you do not own or have permission to
  modify. You are responsible for complying with applicable laws and
  contractual obligations (warranty, carrier, etc.).
- `mtkclient` (https://github.com/bkerler/mtkclient) is a separate GPLv3
  project used as the USB/protocol dependency; this repository does not modify
  or redistribute it.
- No affiliation with Xiaomi, Redmi, MediaTek or the mtkclient project.

License for this repository: GPL-3.0 (see `LICENSE`).
