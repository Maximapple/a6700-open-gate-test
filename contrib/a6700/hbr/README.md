# Higher Bitrates (`hbr_a6700_v1` / `og_highbitrate_a6700_v1`, steps `G19` / `G20`)

Status: **OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).** Volatile RAM only.
Ported from the hardware-proven ZV-E1 `og_highbitrate_zv_v1` design (ZV-E1 PR `#38`: `140M -> 299.5 Mbps` actual video bitrate, 0 decode errors).

## What It Does
RAM-only, data-only step (**160 `av-cam.bin` data sites, 0 code sites**, 43 `av-cam.bin` guards + 1 `libmpr.so` ELF guard) that raises the bitrate and codec level of all **40 4K Long-GOP movie profiles** (XAVC HS 4K and XAVC S 4K at **23.98p**, **25p**, and **29.97p**) on the Sony A6700 (`ILCE-6700`, firmware `2.00`):
- **16 high-tier profiles** (`qc` 21, 24, 26 — stock `97M` / `140M` / `200M`): raised to **300.0 Mbps** (`339.97M max`, `340.0M buf`), Level 6.1 (AVC `0x3d`, HEVC `0xb7`).
- **24 mid/low-tier profiles** (`qc` 32, 33, 34, 36, 39, 41 — stock `33M`–`70M`): raised to **200.0 Mbps** (AVC `200M max / 200M buf` Level 6.0 `0x3c`; HEVC `204M max / 204M buf` Level 6.0 `0xb4`).

## Compatibility & Stacking
- Works standalone on stock firmware **or** stacked on top of `3840x2560` open gate (`L19` / `N19` / `I19` / `M19`), `avdec8k` (`P29`), and `cardspeed` (`W37`) — **0 overlapping sites** with any of them.
- **Refuses cleanly (0 writes)** if `5.76K` (`K19`, `5760x3840`) is already applied (`width == 3840` guard on profile key 3 at `0x3abe78`).
- Use a fast SD card (V60 / V90) for sustained ~300 Mbps writes.

## Usage
```bash
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py hbr
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py hbr-putback
# Or combined with 3840x2560 open gate:
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py apply --hbr
```
Or use `macos/hbr_{apply,putback}.command` or `windows/hbr_{apply,putback}.cmd`. A cold boot (10-second battery pull) also returns all sites to stock.

## Verification
- **OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00)** in `emulation_result_hbr.txt` (reproducible with `A6700_FW_DIR=/path/to/0700_part_image/dev python -I -B contrib/a6700/hbr/build_hbr.py --verify-only`):
  - **A1:** All 40 4K Long-GOP profiles verified against ILCE-6700 2.00 `av-cam.bin`, 0 overlaps with `L19` / `N19` / `I19` / `M19` / `P29`.
  - **B1–B3:** Compiled `libJit_a6700_G19.so` / `libJit_a6700_G20.so` apply (160 sites, 0 `libmpr.so` writes), re-apply no-op, bit-exact putback on stock, `L19+I19`, and `M19` memory, `K19` conflict refusal + all `204/204` guard/site 1-bit flips refused (`0` writes), and `pread64` pass-1 refusal + post-write readback mismatch rollback (`apply` & `putback`).
