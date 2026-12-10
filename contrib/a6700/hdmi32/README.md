# A6700 2.00 Clean 3:2 HDMI & Cinema OSD (`hdmi32_a6700_v1` + `hdmi32_pro_a6700_v1`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).** Volatile RAM only.

100% volatile coprocessor RAM patches (`cpapp-b.bin` RAM only; zero flash/NVRAM/Backup writes; zero overlap with `lcdfill_a6700_v2` `S16`/`S17` or `ddxbase_a6700_v1`). A 10-second cold boot (battery out) returns the camera to stock.

## Components

1. **`hdmi32_a6700_v1`** (`J43` check, `J44` apply, `J45` putback; `libJit_a6700_hdmi43..45.so`, 13 unique aligned 4-byte sites / 15 ordered writes with two-phase `picture_ratio` chaining, 8 guards, `WORDS_ORDERED 1`):
   - `picture_ratio` (`0x1f61e4..0x1f61fc`, two-phase chained write at `0x1f61e8`/`0x1f61ec` with `0x1f61ec` committed last): adds clean 3:2 pillarboxed HDMI (`1620x1080` on 1080p, `3240x2160` on 4K) when De-Squeeze Display is Off.
   - `hdmi_desqueeze_ratio` (`0x1f6584..0x1f658c`, `0x1f6598..0x1f65a0`, `0x1f662c..0x1f6634`): adjusts A6700's two anamorphic de-squeeze modes (`1.3x` `45/104 -> 20/39`, `2.0x` `3/8 -> 1/3`) for uncropped 3:2 framing. (A6700 2.00 has no `1.5x`/`1.65x` modes.)
   - `2.0x` 4:3 HDMI centre crop disable (`0x6bbf54`: `7dd1 -> 7de0`, `bne #0x6bc052 -> b #0x6bc052` on HDMI path `r6 == 1` only).
2. **`hdmi32_pro_a6700_v1`** (`O46` check, `O47` apply, `O48` putback; `libJit_a6700_hdmi46..48.so`, 59 aligned 4-byte sites, 8 guards, `WORDS_ORDERED 1`):
   - Compact Thumb-2 cave inside executable `.text` dead-zero tail at `0xc12d78..0xc12e5c` (228 bytes, pre-guard `0xc12d68`, post-guard `0xc12e5c`, strictly `< 0xc13000` `.rodata` and disjoint from `ddxbase` `0xc12f30..`).
   - 4-byte aligned Hook 1 at `0x1f638c` (VDF HDMI OSD preservation, checking `0x1f61ea == 3` or A6700 open-gate drive modes `0x820/0x880/0x890/0x8c0/0x8d0` via `DRV_GLOBAL 0x017fb2cc`) and Hook 2 at `0x6ba26c` (`chunk 0x17` HDMI OSD preservation reading `panel_aspect` from `[sp, #0x20]`).

## Usage

```bash
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py hdmi32 --dry-run
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py hdmi32-pro --selftest
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py apply --hdmi32 --hdmi32-pro --selftest
```

## Verification
- **OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00)**:
  - Full AArch64 ELF Unicorn emulation (`J43..J45`, `O46..O48`) + ordered write/rollback + guard corruption refusal + `UC_PROT_READ` buffer enforcement.
  - Full ARM32 Thumb-2 Unicorn execution against A6700 2.00 `cpapp-b.bin` for `picture_ratio`, `hdmi_desqueeze_ratio` (`1.3x` / `2.0x`), HDMI 2.0x 4:3 crop disable, `pillarbox_rect_3x2`, `h1_vdf_osd` (`0x1f638c`), and `h2_chunk17_osd` (`0x6ba26c`).
