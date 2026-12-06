# Full Card-Speed Check Off (`cardspeed_off_a6700_v1`, steps `W36` / `W37` / `W38`)

Status: **OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).** Volatile RAM only.

## What It Does
Disables card-speed class enforcement (`Class 10`, `V30`, `V60`, `V90`, `VPG200`, `VPG400`) inside `libmpr.so` (`RateCheck::GetMediaTransferRateInh` at `0xe3f0c`, 592 bytes):
- `0xe404c`: `600200b9` (`str w0, [x19]`) -> `1f2003d5` (`nop`) — skips low-tier inhibit store (`0x800` / `0x1000`).
- `0xe40e0`: `600200b9` (`str w0, [x19]`) -> `1f2003d5` (`nop`) — skips high-tier inhibit store (`0x2000` / `0x4000` / `0x8000`).
- **Safety:** Settings missing from Sony's rate tables still store `0x400` (`0xe3f48`, `0xe3f90`, `0xe4154`) and remain refused.
- **Disjoint from Wave 1 `cardspeed400_a6700_v1`:** `W36`–`W38` guard the full 624-byte `0xe3eec..0xe415c` range and only touch `0xe404c` and `0xe40e0`; if `cardspeed400` (`0xe40c0` / `0xe40d0`) is already applied, `W37` detects the mismatch in the guard and refuses with 0 writes.

## Usage
```bash
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py cardspeed-check
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py cardspeed
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py cardspeed-putback
# Or combined with open gate:
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py apply --cardspeed
```
Or use `macos/cardspeed_{check,apply,putback}.command` or `windows/cardspeed_{check,apply,putback}.cmd`. A cold boot (10-second battery pull) returns `libmpr.so` to stock.

## Verification
- **OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00)** in `emulation_result_cardspeed.txt`:
  - `W36` (`READY` / `APPLIED` / `NOT READY`), `W37` (`DONE`, `NOTHING TO DO`, `pwrite64` rollback, 8 guard/env/`cardspeed400`-conflict refusals), `W38` (reverse-order restore), and end-to-end Unicorn ARM64 execution of `RateCheck::GetMediaTransferRateInh`.
