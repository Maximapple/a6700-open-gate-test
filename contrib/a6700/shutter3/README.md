# True Shutter Angle 3.0 (`shutterangle3_a6700_v1`) for Sony A6700 (ILCE-6700) Firmware 2.00

> **STATUS: OFFLINE-EMULATED ONLY — updated for `@antodellarte` re-test on physical hardware.**
> 100% volatile RAM-only patch (`appFw.so` in memory). A cold boot (battery out for 10 seconds) or running `shutterangle3_putback` returns the camera to stock. Zero flash, NVRAM, or `Backup.bin` writes.

Ports ZV-E1 PR #39 / A7S III PR #24 / A7C II `shutterangle3` to Sony A6700 firmware 2.00 (`appFw.so` SHA-256 `e65fd595052be5d0475c4cf7d3e3f6e49e892751d5b9cd3660f4cf6e8c8173be`).

## Features & Behavior
- **19 shutter angles (`360°` down to `5.6°`, default index `6` = `180°`)**: quantized against the camera's real `build_valid_shutter_list` (`0x030DFC74`, 20-byte shutter table at `0x03F37ED8`, outputting `u32 (numer<<16)|denom` at `[x8 + 8 + 4*i]`).
- **Lock-free dual-plane degree OSD**: renders centered raw `"${v1}"` (`0x0204E5F0`) `"180°"` tokens via `0x019B746C` across `LV1/2/3` and `OSD_VIEW_MP`, hides the child widget at `x19 + 0x5a0`, sets `mode = 3` in `hook_mp_get_mode`, and preserves `FooterTouch` `< 180° >` (`0x02CA2090`).
- **Auto FPS & mode sync**: tracks movie frame rates (`MOVIE_FPS_X100` indices `0..6`, fallback `7 -> [x0, #4]`), `FileFormat` fallback (`0xB`), `S&Q` frame rates (`SQ_FPS_LIST` indices `0..15`, fallback `16 -> [x0, #4]`), and Flexible Exposure Tv manual gating, including dials passing `w2 = 1` (`execute_shutter_speed_step` `0x02217534`).
- **Pre-remap C1 custom-key toggle**: intercepts C1 (`0x02150000..0x02150002`) at `0x026D2200` before `0x01907A28` remaps `[x21, #8]` (`[x29, #0x1d8]`), toggles Shutter Angle ON/OFF in Movie / S&Q / Flexible-TV and suppresses both `[x21, #8]` and `[x29, #0x68]` with `KEY_NONE = 0x01C5`; stills mode passes through unchanged to `0x01907A28`.

## Memory Map (Disjoint from Open Gate, `ddxbase`, `dsqmenu`, and Waves 1-4)
- **RX Cave (`.rela.dyn`, zero-ADRP):** `0x01720000..0x01722000`
- **RW State Page (`.bss`, zero-ADRP):** `0x148E8C00..0x148E9000` (`STATE_MAGIC = 0x53413637` `"SA67"`)
- **Total write sites:** `177` (`14` hooks + cave chunks; applied cave-first, hooks-last; put back hooks-first, cave-zeroed).

## Pinned Shared Libraries
| Step | Level | Role | File | Size | SHA-256 |
|---|---:|---|---|---:|---|
| `C36` | 36 | Check (read-only) | `helper_a6700/libJit_a6700_shutterangle3_36.so` | 22952 | `20f335c1134a62f573702784f22585e90ac712d948b16c5d4b0225d5e7cdcf06` |
| `C37` | 37 | Apply (RAM-only) | `helper_a6700/libJit_a6700_shutterangle3_37.so` | 24528 | `a8dbc0af1ea5e1e1d3d4b413c4229f8583b02723605357f25e57c76a84eff508` |
| `C38` | 38 | Put back (RAM-only) | `helper_a6700/libJit_a6700_shutterangle3_38.so` | 24608 | `bc0e5faf3978f41c9bf7ba140cca0ce7b8dd8567a6a83268733c6f9a6ab20816` |

## Emulation & Reproduction
Full real-binary AArch64 Unicorn checks (`A1..A5` functional hooks + `B1..B3` ELF lifecycle, refusals, and `pwrite64` rollbacks) pass and are recorded in `emulation_result_shutter3_a6700.txt`.

```sh
A6700_APPFW=/path/to/appFw.so python3 contrib/a6700/shutter3/build_shutter3_a6700.py --verify-only
python3 windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py shutterangle3 --dry-run
python3 windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py shutterangle3 --selftest
```
