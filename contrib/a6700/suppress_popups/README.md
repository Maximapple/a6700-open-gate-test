# ILCE-6700 / A6700 (2.00) Suppress Popups (`hs10bit_a6700_v1` + `ntscpal_a6700_v1`)

**OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

100% volatile RAM-only `appFw.so` patches implementing Erlla Method 13 (`suppress_popups`).
Zero flash, NAND, `Backup.bin`, or `sdboot-loader` writes; a cold boot (battery out for 10 seconds) returns the camera to stock.

## Step Sets

| Step Set | Levels / Steps | Sites | Behavior & Timing |
|---|---|---|---|
| `hs10bit_a6700_v1` | `HS36` (check), `HS37` (apply), `HS38` (putback) | 68 (55 `seg0` + 13 `.data.rel.ro`, 272 B) | Suppresses XAVC HS 4:2:2 10bit caution (`0x3e1 -> 0x42b` `NO_CAUTION_DISPLAY`) across Rec Setting, File Format, 9 caution getters, 44 option-row builders, and 13 static option rows. **`hs10bit` takes effect immediately in RAM.** |
| `ntscpal_a6700_v1` | `NP36` (check), `NP37` (apply), `NP38` (putback) | 2 (`seg0`, 8 B) | Skips `"Running on NTSC."` (`0x325`) and `"Running on PAL."` (`0x32d`) modal checks in `rep_boot_controller::init`. **`ntsc-pal` applies to warm standby/resume cycles only (not cold boot).** |

## Regenerating Libraries

```bash
python contrib/a6700/suppress_popups/build_suppress_popups_a6700.py --appfw /path/to/appFw.so --compile
```
