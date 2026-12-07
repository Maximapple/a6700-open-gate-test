# True Shutter Angle 3.0 (`shutterangle3_a6700_v1`) for Sony A6700 (ILCE-6700) Firmware 2.00

> **STATUS: OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.**
> 100% volatile RAM-only patch (`appFw.so` in memory). A cold boot (battery out for 10 seconds) or running `shutterangle3_putback` returns the camera to stock. Zero flash, NVRAM, or `Backup.bin` writes.

Ports ZV-E1 PR #39 / A7S III PR #24 / A7C II `shutterangle3` to Sony A6700 firmware 2.00 (`appFw.so` SHA-256 `e65fd595052be5d0475c4cf7d3e3f6e49e892751d5b9cd3660f4cf6e8c8173be`).

## Features & Behavior
- **19 shutter angles (`360°` down to `5.6°`, default index `6` = `180°`)**: quantized against the camera's real `build_valid_shutter_list` (`0x030DFC74`, 20-byte shutter table at `0x03F37ED8`, outputting `u32 (numer<<16)|denom` at `[x8 + 8 + 4*i]`).
- **Lock-free dual-plane degree OSD**: renders centered raw `"180°"` tokens via `0x019B746C` across `LV1/2/3` and `OSD_VIEW_MP`, hides the child widget at `x19 + 0x5a0`, sets `mode = 3` in `hook_mp_get_mode`, and preserves `FooterTouch` `< 180° >` (`0x02CA2090`).
- **Auto FPS & mode sync**: tracks movie frame rates (`MOVIE_FPS_X100` indices `0..6`, fallback `7 -> [x0, #4]`), `FileFormat` fallback (`0xB`), `S&Q` frame rates (`SQ_FPS_LIST` indices `0..15`, fallback `16 -> [x0, #4]`), and Flexible Exposure Tv manual gating.
- **C1 custom-key toggle**: toggles Shutter Angle ON/OFF in Movie / S&Q / Flexible-TV and consumes `KEY_NONE = 0x01C5`; stills mode passes through unchanged.

## Memory Map (Disjoint from Open Gate, `ddxbase`, `dsqmenu`, and Waves 1-4)
- **RX Cave (`.rela.dyn`, zero-ADRP):** `0x01720000..0x01722000`
- **RW State Page (`.bss`, zero-ADRP):** `0x148E8C00..0x148E9000` (`STATE_MAGIC = 0x53413231` `"SA21"`)
- **Total write sites:** `176` (`14` hooks + cave chunks; applied cave-first, hooks-last; put back hooks-first, cave-zeroed).

## Pinned Shared Libraries
| Step | Level | Role | File | Size | SHA-256 |
|---|---:|---|---|---:|---|
| `C36` | 36 | Check (read-only) | `helper_a6700/libJit_a6700_shutterangle3_36.so` | 22912 | `e074eb91a8f9eeac521ff3456e075fb3216ad5b2d4ea5b17f7b355cd688c8471` |
| `C37` | 37 | Apply (RAM-only) | `helper_a6700/libJit_a6700_shutterangle3_37.so` | 24488 | `09dcb8d932bdf6d61ab5f335c126e47b8018a89f3354134ab768dc145417cf4b` |
| `C38` | 38 | Put back (RAM-only) | `helper_a6700/libJit_a6700_shutterangle3_38.so` | 24568 | `cbec9a868dc63f74106a1c9ebba2ff9cd1c679c2c1216c1b0d10b8a832eabae0` |

## Emulation & Reproduction
Full real-binary AArch64 Unicorn checks (`A1..A5` functional hooks + `B1..B3` ELF lifecycle, refusals, and `pwrite64` rollbacks) pass and are recorded in `emulation_result_shutter3_a6700.txt`.

```sh
A6700_APPFW=/path/to/appFw.so python3 contrib/a6700/shutter3/build_shutter3_a6700.py --verify-only
python3 windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py shutterangle3 --dry-run
python3 windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py shutterangle3 --selftest
```
