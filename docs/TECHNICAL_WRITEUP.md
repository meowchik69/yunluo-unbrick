# Technical write-up — Redmi Pad `yunluo` (MT6789 / MT8781) unbrick

Device: Xiaomi Redmi Pad `yunluo`
SoC: MediaTek MT6789 / MT8781, hwcode `0x1208`
Firmware: `OS1.0.9.0.ULYMIXM_14.0`
Tested live: 2026-12-29

---

## 1. Brick state and goal

The device was left in BROM (`0e8d:0003`) after earlier mainline experiments and
`fastboot reboot recovery`:

- `misc` began with `boot-recovery` (BCB) and `bootctrl` (`BCAB` at `misc+0x804`).
  LK checks `misc[0]` for `boot-recovery` before checking the RGU nibble 3
  (Volume Down fastboot), so fastboot no longer appeared.
- Slot A carried mainline `boot_a`, `vendor_boot_a` and an empty `dtbo_a`;
  `super`, `userdata`, `vbmeta`, preloader and LK were still stock.
- BROM was reachable with `target_config=0xe7` (SBC + SLA + DAA + read/write
  window gates). Pre-auth BROM cannot write flash, and `SEND_DA` is blocked by
  SLA until a signed auth is accepted or SLA is switched off.

Goal: get a running DA with flash-write access, clear the `misc` head, restore
stock slot-A boot images and boot Android while keeping `super`/`userdata`.

---

## 2. BROM SLA bypass via `0xE0` token package

### 2.1 Relevant BROM facts

- Live eFuse values:
  - `0x11c10060 = 0x4e`
  - `0x11c10120 = 0x1000`
  - `0x11c10130 = 0x8440`
  - `0x11c10810 = 0x1`
- `0xE7` returns a 32-byte SOC_ID; `0xE1` returns ME_ID.
- `0xE0` uploads an authentication package with cap `0xB00`; the `0x63D4`
  verifier parses it, compares the package token with the SOC_ID, and on success
  clears SLA (observed as `0xD8` `target_config` `0xe7 → 0xe5`, bit1=0).
- One `0xE0` attempt is allowed per BROM session.

### 2.2 Package layout (`assets/tokpkg_sub7_final.bin`)

- Size `2816 B = 0xB00` (exact cap), SHA-256
  `37e193785af5027c4aac0f1099607bc86dd92599912b4f376f8e53b6cc94f6ec`.
- FileInfo version 1, `file_type=5`, `content_offset=0x6c`,
  `file_len=0xb00`, `sig_len=0xa94`, `attr=0xC2610000`.
- TLV chain after the fixed header:

| offset | type | size | contents |
|---|---|---|---|
| `0x70`  | 1 | `0x144` | key record |
| `0x1b4` | 1 | `0x52c` | key record |
| `0x6e0` | 3 | `0x350` | signature record |
| `0xa30` | 4 | `0x144` | 4th record; token window at `rec+0x10 = 0xa40..0xa60` |

The last type-4 record's 32-byte token window at `0xa40` lies in the free tail
outside all signed/hashed ranges (`sig1`, `sig2`, `sig3`, hash pin). The 32
bytes are overwritten at runtime with the live `0xE7` SOC_ID; signatures do not
need recomputation.

Fallback package `assets/tokpkg_sub7_ver2.bin` (version 2, SHA-256
`a7ac155e…e19b`) is selected automatically if `EFUSE 0x11c10810 == 0xFFFFFFFF`.

### 2.3 Live result

`0xE0` upload status `0000`, final status `0000`, `0xD8` `0xe7 → 0xe5`
(SLA=False). In the same BROM session:

1. `SEND_AUTH(0xE2)` with stock `auth_sv5.auth`
   (SHA-256 `f75f4387…6c34`) — status1 0, final 0.
2. `SEND_DA(0xD7)` with DA1 @ `0x200000`, length `0x610c0`, siglen `0x100`,
   DAA key `s3` — final 0.
3. `JUMP_DA(0xD5)` target `0x200000` — status 0.

DA1 then enumerates as XML DA on `0e8d:0003` and emits `CMD:START`.

---

## 3. DA1 HeapBait → patched DA2

The exploitation target is the stock `DA_BR.bin` from
`OS1.0.9.0.ULYMIXM_14.0` (SHA-256 `98e5851b…159a89`).
Only this build has the expected addresses; `da1.parse_da_assets()` rejects any
other file.

- DA1 load address: `0x200000`, region length `0x610c0`
- DA2 load address: `0x40000000`, body length `0x50b60`
- DA1 expected DA2 digest slot: `0x260f90` (file offset `0x60f90`)
- DA1 heap: `0x2e8000..0x2f8000`, heap head `0x2df340`
- DPC struct: `0x2df320`; forged node: `0x2df31c` (`dpc - 4`)
- `cmd_loop`: `0x202e2c`, `blx r4` at `0x203304`, continuation `0x203308`
- `CMD:DEBUG:DRAM-REPAIR` handler: `0x201f2c`
- `fp_read_host_file`: `0x24bc80`; unclamped store: `0x24bf9c`
- `free()` core write: `0x2035a8` (`str r1, [r0, #8]`)

### 3.1 Step 1 — staging a stub and digest through a failing BOOT-TO

`CMD:BOOT-TO` copies a supplied file to `0x40000000`, computes SHA-256 and
compares it with `0x260f90`. Sending 160 bytes (`stub` + zero padding + digest
at `+0x80`) fails the hash check but leaves the data in DRAM at `0x40000000`.

### 3.2 Step 2 — DRAM-REPAIR overflow

`CMD:DEBUG:DRAM-REPAIR` with declared length `L=0x3c` allocates
`align4(L+0x10)=0x4c` from an exact-fit hole whose payload capacity is `0x40`.
The host streams `0x4c` bytes:

```
0x40 zero bytes
+ 0x0c fake chunk header:
    u32 magic         = 0xDEADBEEF
    u32 forged node   = 0x002DF31C
    u32 size/callback = 0x40000000
```

After the `ERR\0` abort the XML tree cleanup calls `free()`, which writes the
forged header's size into `node+8 = 0x2df324`, i.e. `dpc->cb = 0x40000000`.
After the host acknowledges `CMD:END`, `cmd_loop` executes:

```
0x2032f4  ldr r4, [dpc+4]      ; 0x40000000
0x203300  ldr r0, [dpc+8]
0x203304  blx r4               ; enters stub at 0x40000000
```

### 3.3 Step 3 — fixed 100-byte stub (critical bug fix)

The first stub version was 76 bytes and loaded the 32-byte digest with
`ldm r3, {r0-r7}`, destroying `r5/r6/r7`. Immediately after the stub returned to
`0x203308`, `cmd_loop` reached:

```
0x202ebc  ldr r0, [r6]          ; r6 = &CMD:START XML pointer
```

with `r6` overwritten by digest word 6 -> ARM data abort; DA1 stopped sending
`CMD:START` and the host timed out after ~100 s. This was reproduced in a
faithful Unicorn replay (see `docs/evidence/stub_regression.md`).

The fixed stub (100 bytes, SHA-256
`12007af748149dd57951f35abc262722a103db30f553c0a703f79692adb7dd28`) touches
only caller-saved `r0-r3, r12`:

- unlink forged free-list node `0x2df31c`;
- copy digest `0x40000080..0x400000a0` to `0x260f90..0x260fb0` in two 16-byte
  halves via `r0-r3`;
- clear `0x2df320`, `0x2df324`, `0x2df328`;
- `bx lr` back to `0x203308`, preserving `r4-r11`.

After returning, `cmd_loop` sends `CMD:START` and continues normally.

### 3.4 Step 4 — patched DA2

DA2 policy gate helper `sub_40029858` is:

```
40029858: mov r1, #1
4002985c: str r1, [r0]
40029860: mov r0, #0
40029864: bx  lr
```

The patch changes byte `0x29858` from `0x01` to `0x00` (`MOV R1,#0`). All nine
write/erase/flash handlers call this helper and skip their per-partition policy
denial branch when it writes 0. The patched DA2 body (length unchanged
`0x50b60`) has SHA-256
`5f12a56f7e0cb521d7603c42639eaa4a4eba75ea10ed2492392401a78dcdd1c1`.

The stub writes that digest into `0x260f90`; the next real `CMD:BOOT-TO` loads
the patched DA2 at `0x40000000`. DA1's success path sets
`dpc->cb=0x40000000`, `dpc->arg=0x2ddd30`; DA2 starts its own XML command loop
and emits `CMD:START`.

---

## 4. DA2 restore

DA2 reports `DA.SLA = DISABLED`, UFS storage with pagesize `0x1000`, and a
71-entry partition table. `misc` is at UFS-LUA2 offset `0x8000` with size
`0x400000` (scatter pages `0x8` × `0x1000`, size `0x400` pages).

### 4.1 `misc` head clear

- First `0x1000` bytes of `misc` are overwritten with zeros, removing both BCB
  `boot-recovery` and bootctrl (`BCAB` at `misc+0x804`). Preloader recreates the
  default `_a` slot when bootctrl magic is absent.
- `misc` backup from the live run: 4096 B SHA-256
  `00ab3d1b8ff127d6beb9c16e7558d51c9665aebf655a37b07e79f3d0183da4cb`
  (contains `boot-recovery` at offset 0 and `BCAB` at `0x804`).

### 4.2 Host protocol bug: `upload(raw=True)` extra ack

`mtkclient`'s `xml_lib.writeflash()` calls `upload(result, data, raw=True)`.
In `upload()`, `raw=True` sends an extra `self.ack()` after the last data
chunk. The DA2 download worker (`0x4002ca5c`) finishes after sending its final
`OK@0x0` response and returns without waiting for another ack; `cmd_loop`
expects exactly one ack for `CMD:END` and one for the following `CMD:START`.

Consequence in the live run at 04:46Z:

- `WRITE-FLASH misc zeros` itself succeeded (upload 100%, `CMD:END/OK`), but
  left one surplus host ack queued;
- the next `READ-FLASH` command was parsed from that stray `OK` frame and
  failed with `Read flash isn't supported`, desynchronizing DA2.

Fix in `yunluo/da2.py`: `upload_stream_noraw()` implements the same chunk
sequence with `raw=False` and streams files from disk (no 5.4 GiB `super.img`
in RAM). After `WRITE-FLASH`, a `CMD:SET-HOST-INFO` sync check confirms the
transport is aligned before flashing boot images.

Frame sequence of a successful `WRITE-FLASH` (see live log):

1. host `CMD:WRITE-FLASH` XML → DA `OK`, `CMD:FILE-SYS-OPERATION` (FILE-SIZE)
2. host ack, `OK@0x<len>` → DA `CMD:DOWNLOAD-FILE`
3. host ack, `OK@0x<len>` → DA `OK`
4. per chunk: host `OK@0x0` → DA `OK`; host data chunk → DA `OK@0x0`
5. after last chunk: **no extra ack**; DA sends `CMD:END/OK` → host ack →
   DA `CMD:START` → host ack.

### 4.3 Stock boot images

Only the partitions modified by the earlier mainline experiment are restored:

| partition | image | offset UFS-LUA2 | image size |
|---|---|---|---|
| `boot_a` | `boot.img` | `0x23100000` | `0x4000000` (64 MiB) |
| `vendor_boot_a` | `vendor_boot.img` | `0x27100000` | `0x4000000` (64 MiB) |
| `dtbo_a` | `dtbo.img` | `0x2c900000` | `0xcbb0` (padded to `0xcc00`) |

`super`, `userdata`, `vbmeta*`, preloader and LK are untouched in the default
mode. `--also-slot-b` can optionally flash `boot_b`, `vendor_boot_b`, `dtbo_b`
with the same images. `--full-stock` instead builds the complete 35-image stock
set (both slots, `super`, `cust`, `rescue`, `vbmeta*`, `lk`, `tee`, `gz`, ...),
streaming every image through the same `write_flash_noraw` path; preloader and
userdata remain excluded unless `--flash-preloader` / `--wipe-userdata` are
specified.

After the writes, the script exits without rebooting; power-cycle the device
and Android boots normally.

---

## 5. Verification

- Live restore log: `docs/evidence/finish_restore_live_20261229T050136Z.log`
  (886 lines, frame-level TX/RX logging).
- `selftest_offline.py`: verifies token packages, token offset `0xa40`, fixed
  stub encoding/hash, DA_BR/DA1/DA2 hashes and patched digest.
- Faithful Unicorn replay (research workspace): old stub reproduces the live
  `CMD:START` timeout at `regpc=0x202ebc`; fixed stub reaches `after_start_ok`
  and DA2 handoff (`dpc=[0, 0x40000000, 0x2dd30]`).
- Operator confirmed the tablet booted Android after the final power cycle.
