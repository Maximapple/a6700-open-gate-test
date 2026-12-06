# A6700 2.00 De-Squeeze AF & Tracking Box Fix (`desqueeze_af_a6700_v1`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00).** Volatile RAM only.

100% volatile coprocessor RAM patch (`cpapp-b.bin` RAM only; zero flash/NVRAM/Backup writes; zero overlap with `lcdfill_a6700_v2` `S16`/`S17`, `hdmi32_a6700_v1` `J43..J45`, `hdmi32_pro_a6700_v1` `O46..O48`, or `ddxbase_a6700_v1`). A 10-second cold boot (battery out) returns the camera to stock.

## Included: `desqueeze_af_a6700_v1` (`U49` check, `U50` apply, `U51` putback)
- Helper libraries: `libJit_a6700_dsq49..51.so` (90 aligned 4-byte sites, 6 guards, `WORDS_ORDERED 1`).
- Shared bounds helper `d_check_bounds` placed in executable `.text` dead-zero tail at `0xc12e6c..0xc12f10` (164 bytes; pre-guard `0xc12e5c`, post-guard `0xc12f10`; strictly `< 0xc12f30` and `< 0xc13000` `.rodata`).
- Inline checks inside `cpActAfWindow` (`0x12854c..0x1285a4`) and `cpActTrackingFrame` (`0x1293bc..0x129428`):
  - Recovers HDMI panel output flag (`panel_out_idx == 2` directly from `r6` in `cpActAfWindow`, and from `([this + 0x1e] & 0xb) == 8` via `r8 - 0x4d0` in `cpActTrackingFrame`).
  - On LCD/EVF (`panel_out_idx != 2`), keeps horizontal `|X - rect.x| <= 5` and `|W - rect.w| <= 5` checks while relaxing vertical `Y/H` bounds (`Y >= -5`, `H >= 160`, `Y + H <= 485`) and allowing CinemaScope `2b` OSD (`60 <= X <= 120`, `430 <= W <= 500`, `632 <= W + 2*X <= 648`, `Y >= 100`, `H >= 200`, `Y + H <= 380`).
  - On HDMI (`panel_out_idx == 2`), allows any centered/bounded OSD rect (`X >= -5`, `Y >= -5`, `W >= 160`, `H >= 160`, `X + W <= 645`, `Y + H <= 485`).

## Not Applicable on A6700 (2.00): `anamorphic_17_18x`
FX30 `6.01` includes four stock de-squeeze menu values (`1.3x`, `1.5x`, `1.6x`, `2.0x`) backed by a 7-entry UI enum and lookup tables in `appFw.so` and `cpapp-b.bin`, which allows replacing/extending unused codes `5`/`6` for `1.7x`/`1.8x`. On A6700 (`2.00`):
- `appFw.so` exposes only three values in `EXTERN_VAL_DE_SQUEEZE_DISP_*` (`OFF_1_0X = 0`, `1_3X = 1`, `2_0X = 2`; `0x49b7410..0x49b7430`), with no `1.5x`, `1.6x`, or extra UI menu entries.
- `cpapp-b.bin` `desqueeze_ratio` (`0x6ba392`) and `hdmi_desqueeze_ratio` (`0x1f6564`) only branch on codes `1` (`1.3x`) and `2` (`2.0x`), rejecting `0` or `>= 3` without lookup slots for extra ratios.
- Therefore, `anamorphic_17_18x` is intentionally omitted for A6700 `2.00` (clean N/A, verified in tests).

## Usage
```bash
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py desqueeze-af --dry-run
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py desqueeze-af --selftest
python windows/tools/camera_tests/CT6_memory_read_check/a6700_apply.py apply --hdmi32 --hdmi32-pro --desqueeze-af --selftest
```
