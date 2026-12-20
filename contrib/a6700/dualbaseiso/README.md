# ILCE-6700 2.00 One-Button Dual Base ISO Toggle (`dualbaseiso_a6700_v1`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware. ILCE-6700 `2.00` only.**

Volatile RAM-only patch for Sony ILCE-6700 firmware `2.00` (`appFw.so`, SHA-256 `e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3`). No flash, NAND, `Backup.bin`, or bootloader files are modified; a 10-second battery pull (cold boot) or putback (`q38`) restores stock behavior bit-for-bit.

## Behavior

- **Active mode**: Movie mode (`*appfw_system_mode() == 3`) when Cine EI is **not** active (`*get_log_shooting() not in (2, 3)`).
- **Triggers**:
  - Physical **Trash / Delete** button (`0x02030000` ON / OFF / REPEAT), or
  - Any Custom Key remapped to **Switch Base ISO** (`EVENT_FUNC_CUSTOM_BASE_ISO_SELECT_ON` `0x021A0052` / `_OFF` `0x021A0053`).
- **Toggle rule**: Reads current Movie/shared ISO property (`get_is_separate_movie_iso() ? *get_movie_iso_prop() : *get_iso_prop()`). If at Low Base ISO (`800`, enum `0x0E`), switches to High Base ISO (`2500`, enum `0x13`); otherwise switches to `800` (`0x0E`). Swallows trigger events with `KEY_NONE` (`0x20000001`).
  - **Base ISO provenance**: S-Log3 dual base ISO 800/2500 (0x0E/0x13). Verified by appFw.so play_string_list.cpp (ISO 12800/2500/800), IMX671 parity with FX30, and cineei2_a6700 B-bih target 0x13.
- **Pass-through**: Stills (`mode == 2`), Playback (`mode == 4`), and active Cine EI (`log_shooting in (2, 3)`) pass straight through untouched.
- **Zero-NVRAM guarantee**:
  - Skips `write_backup_shadow` (`0x02D74320` at `0x02DB23A0` and `0x02DB23E0`) while `state.in_toggle == 1`.
  - Chains into `Backup_write@PLT` at `0x0176B6D4` (`ldr x17, [x16, #0xc60]` -> `PLT+8`) to return `0` without writing `BKID_ISO` (`0x02CF0332`) or `BKID_MOVIE_ISO` (`0x02CF1098`) once toggled (`state.active == 1`).
- **Disjoint cave / RW state / PLT chain**:
  - RX cave: `0x01761010..0x01761810` (dead `.rela.dyn` `R_AARCH64_RELATIVE` `0x101` 0-addend records).
  - RW state: `0x148E8400..0x148E8440` (64 B inside `PT_LOAD[1]` zero-BSS).
  - Sibling chain: PLT+4 (`0x0176b6d4`), non-overlapping write between cine-ei (`PLT+0`, `0x0176b6d0`) and aspect-markers (`PLT+8`); cave disjoint from cine-ei (`0x01750000`/`0x01751020`), aspect-markers (`0x01752010`), ftp-bkclamp (`0x01753000`).
  - **Strict LIFO ordering with `bkclamp3` (`cineei`):** `bkclamp3` carries a read-only `kind=0` guard over `0x0176b6d4..0x0176b6e0` (expecting stock bytes), whereas `dualbaseiso` does not guard `0x0176b6d0`. Apply **`cineei` (`bkclamp3`) first, then `dualbaseiso` (`q37`)**; put back **`dualbaseiso` (`q38`) first, then `cineei-putback` (`bkclamp3`)**.
- **Pinned steps**: `libJit_a6700_q36.so` (check), `libJit_a6700_q37.so` (apply), `libJit_a6700_q38.so` (putback).

## Verify

```sh
A6700_APPFW=/path/to/appFw.so pytest tests/test_dualbaseiso_a6700.py -q
A6700_APPFW=/path/to/appFw.so python3 contrib/a6700/dualbaseiso/build_dualbaseiso.py
```
