# DA1 stub regression (Unicorn replay, 2026-12-29)

The live hang at 2026-12-29T04:14Z was caused by the original 76-byte stub
clobbering `r5/r6/r7` while loading the 32-byte digest into `r0-r7`:

```
0x4000000c  movw r3,#0x0080 ; movt r3,#0x4000
0x40000014  ldm  r3, {r0-r7}          ; destroys r4, r5, r6, r7
...
0x40000030  bx lr                      ; returns to 0x203308
0x202ebc    ldr  r0, [r6]              ; r6 = digest word -> data abort
```

`cmd_loop` uses `r5` (handshake buffer), `r6` (`&CMD:START` XML pointer) and
`r7` (CMD:START length) immediately after the stub returns.

## Faithful Unicorn replay

A Unicorn harness ran the real mtkclient `DAXML` host in a thread over a
body-faithful virtual USB bridge, replaying the exact live sequence
(SET-RUNTIME-PARAMETER → HOST-SUPPORTED-COMMANDS → NOTIFY-INIT-HW →
SET-HOST-INFO → BOOT-TO staging → SET-HOST-INFO → DRAM-REPAIR L=0x3c).

| run | stub | result |
|---|---|---|
| old stub | 76 B, `ldm {r0-r7}` | host error `expected CMD:START after stub, got ''/''`; Unicorn `UC_ERR_MAP` at `regpc=0x202ebc`; forged free-list write `0x2df31c = 0x40000000` |
| fixed stub | 100 B, r0-r3/r12 only | `status=after_start_ok`; host received `CMD:START` after stub; 0 errors |
| fixed stub, full chain | 100 B | after stub CMD:START and patched DA2 BOOT-TO accepted; DA1 reached DA2 handoff with `dpc=[0, 0x40000000, 0x2dd30]`, BLX target `0x40000000`, `r0=0x2dd30` |

The replay stubs only `0x200ce4` (battery/charger hardware check in
NOTIFY-INIT-HW) to return success, because Unicorn has no PMIC registers.
Static audit confirmed no `malloc` calls in that path, and the DRAM-REPAIR
download malloc free-list in the replay was the same exact-fit hole
(node `0x2e9978`, size `0x4c`, for declared L=0x3c).

Fixed stub SHA-256:
`12007af748149dd57951f35abc262722a103db30f553c0a703f79692adb7dd28`

Full replay JSON artifacts remain in the original research workspace; this
repository ships the fixed stub and self-test that locks its encoding/hash.
