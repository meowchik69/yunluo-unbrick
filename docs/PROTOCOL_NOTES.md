# Protocol notes — BROM and DA XML on `yunluo` (MT6789)

This file records the exact wire sequences used by the restore script.

## 1. BROM (USB `0e8d:0003`)

BROM is driven directly via `mtkclient`'s USB port object (`Mtk` / `port`)
after `mtk.port.run_handshake()`.

| opcode | name | request / response (big-endian fields) |
|---|---|---|
| `0xFD` | GET_HW_CODE | send `FD`, read 4 bytes: `u16 hwcode`, `u16 hwver` (`0x1208`, `0xca00`) |
| `0xD8` | GET_TARGET_CONFIG | send `D8`, read 6 bytes: `u32 target_config`, `u16 status` |
| `0xD1` | READ32 | `D1`, `u32 addr`, `u32 count`, status, data, status |
| `0xE7` | GET_SOC_ID | send `E7`, read echo + `u32 len` + 32-byte SOC_ID + `u16 status` |
| `0xE1` | GET_ME_ID | send `E1`, read echo + `u32 len` + data + `u16 status` |
| `0xE0` | AUTH PACKAGE | send `E0`, echo, `u32 len`, echo, `u16 upload_status`, payload, `u16 checksum`, `u16 final_status` |
| `0xE2` | SEND_AUTH | send `E2`, echo, `u32 len`, echo, `u16 status1`, auth bytes, empty write, `u16 checksum`, `u16 status2` |
| `0xD7` | SEND_DA | send `D7`, echo, `u32 addr`, `u32 len`, `u32 siglen` (each echoed), `u16 status1`, payload in 0x200-byte writes + empty write, `u16 checksum`, `u16 status2` |
| `0xD5` | JUMP_DA | send `D5`, echo, `u32 addr`, echo, `u16 status` |

### `0xE0` upload checksum

The checksum is the XOR of little-endian `u16` words over the payload:

```python
def xor16(buf):
    c = 0
    for i in range(0, len(buf) - 1, 2):
        c ^= struct.unpack_from("<H", buf, i)[0]
    if len(buf) & 1:
        c ^= buf[-1]
    return c & 0xffff
```

For the 0xB00 package the live run observed `xor16 = 0x9426` (first run).
Checksum is verified by host before reading final status; final status `0000`
plus `D8` bit1 clear (`0xe7 → 0xe5`) means SLA is off.

### Token package (subtype 7, ≤ 0xB00)

- FileInfo header: `file_type=5`, `content_offset=0x6c`, `file_len=0xb00`,
  `sig_len=0xa94`, `attr=0xC2610000`.
- TLV records with magic `0xE291F358`:
  `0x70 type1(0x144) → 0x1b4 type1(0x52c) → 0x6e0 type3(0x350) →
  0xa30 type4(0x144)`.
- Token window: `0xa30 + 0x10 = 0xa40..0xa60` — overwritten with SOC_ID.
  This region is outside all signature/hash checked ranges, so signatures stay
  valid after patching.

### Error statuses seen/known

- `0x700f` — length/cap/gate rejection at upload.
- `0x1d0c` — one-shot already consumed in this BROM session.
- `0x1d0d` — SLA/DA gate still closed.
- `0x7011` — token comparison mismatch.
- `0x700e` — signature/verifier failure.
- `0x706c` — eFuse/version/key format failure (e.g. `EFUSE_10810 == 0xffffffff`
  requires `tokpkg_sub7_ver2.bin`).

## 2. DA XML transport (DA1 / DA2 on `0e8d:0003`)

After `JUMP_DA`, the device speaks XML DA over USB CDC with `mtkclient`'s
`DAXML` transport.

Frame format (USB bulk):

```
u32 magic   = 0xFEEEEEEF (little-endian)
u32 type    = 1 (DT_PROTOCOL_FLOW) or 2 (DT_MESSAGE)
u32 length
[type 2: u32 priority, length -= 4]
body[length]
```

Typical command cycle:

1. DA sends `CMD:START` XML and waits for a 0x40-byte handshake body `"OK"`.
2. Host sends a command XML (`<?xml ...><da><version>1.0</version>
   <command>CMD:...</command>...`).
3. DA sends a bare `OK` body, then executes the handler.
4. DA sends result/`CMD:END` XML, waits for host `OK` ack.
5. DA sends `CMD:START` again, waits for host `OK` handshake.

### DA1 commands used

- `CMD:BOOT-TO` (`0x200f38`): copies a host file to a target address, compares
  SHA-256 with expected digest slot (`0x260f90`).
- `CMD:DEBUG:DRAM-REPAIR` (`0x201f2c`): XML fields `target_file`, `param_file`,
  `source_file`; triggers `fp_read_host_file` (`0x24bc80`).
- `CMD:SET-HOST-INFO` (`0x2015c4`): transport sanity check.

### DA2 commands used

- `CMD:NOTIFY-INIT-HW`
- `CMD:GET-SYS-PROPERTY` key `DA.SLA`
- `CMD:GET-HW-INFO` (UFS geometry, `pagesize=0x1000`)
- `CMD:READ-PARTITION-TABLE` (71 partitions; `misc` start page `0x8` size `0x400`
  pages = offset `0x8000`, size `0x400000`)
- `CMD:WRITE-FLASH` (partition `UFS-LUA2` for `misc`/`boot_a`/`vendor_boot_a`/`dtbo_a`)
- `CMD:SET-HOST-INFO` (sync check after writeflash)

### `WRITE-FLASH` data phase and ack rules

For `CMD:WRITE-FLASH(partition, offset, source_file=MEM://host:length)`:

1. DA replies `OK`, sends `CMD:FILE-SYS-OPERATION` (`<key>FILE-SIZE</key>`),
   gets host ack.
2. Host sends `OK@0x<length>`; DA sends `CMD:DOWNLOAD-FILE`; host acks.
3. Upload:
   - host sends `OK@0x<length>` → DA `OK`;
   - for each chunk:
     - host sends `OK@0x0` → DA `OK`;
     - host sends raw chunk → DA `OK@0x0` (or `OK@0x<count>`);
   - after the final chunk, DA finishes the handler, sends `CMD:END/OK`,
     waits for one host ack, sends `CMD:START`, waits for one ack.
4. **No extra ack may be sent after the final chunk.** `mtkclient`'s
   `upload(raw=True)` sends one; it remains queued and is then consumed as the
   next command's XML, causing `Read flash isn't supported` on the following
   `READ-FLASH`. This repository's `upload_stream_noraw()` uses exactly the
   sequence above with no extra ack.

For `READ-FLASH` (not used by the restore script after the live issue),
`mtkclient` `readflash()` has additional quirks after a desynchronized
writeflash; see `docs/TROUBLESHOOTING.md`.
