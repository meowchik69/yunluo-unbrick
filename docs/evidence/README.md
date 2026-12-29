# Evidence directory

Files in this directory are evidence from the live restore of a Redmi Pad
`yunluo` (MT6789, hwcode 0x1208, stock OS1.0.9.0.ULYMIXM_14.0) on
2026-12-29.

- `finish_restore_live_20261229T050136Z.log` — full frame-level log of the
  successful DA1 → patched DA2 → misc clear → stock boot_a/vendor_boot_a/dtbo_a
  flash (paths sanitized; stock binaries/firmware not included).
- `hashes.txt` — SHA-256 of token packages, stock firmware inputs, derived
  exploit constants and the misc backup.
- `stub_regression.md` — root cause of the old DA1 stub hang and offline
  Unicorn regression results for the fixed 100-byte stub.

Operator confirmation after power cycle: device booted Android normally
(“EZ, ЗАПУСТИЛСЯ”).
