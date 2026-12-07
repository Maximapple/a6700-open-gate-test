# dsqmenu_a6700_v1 — 9-Ratio De-Squeeze Display Menu for Sony A6700 (`ILCE-6700`, fw `2.00`)

**Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**
100% volatile RAM-only (zero flash, NVRAM, or `Backup.bin` writes).

## Overview

Ports `dsqmenu` (`dsqmenu_a7s3` / `dsqmenu_zve10m2` architecture) to the Sony A6700 (`ILCE-6700`, firmware `2.00`):

- **Menu entry**: repurposes the hidden `Viewfinder Magnifi.` leaf (`leaf 897`, `0x4ba4c18`, inside `Setup -> Finder/Monitor`) with title `De-Squeeze Display` (`0x021c6dec`) and 9 aspect states (`3:2`, `2:1`, `2.25:1`, `2.39:1`, `2.55:1`, `1.33V`, `1.5V`, `1.6V`, `1.7V`) backed by a freestanding position-independent AArch64 block and 7 donor option aliases from `leaf 909` (`2678..2684`) moved to `leaf 897` in `GROUP_CONTAINER`.
- **Movie & stills geometry (`cpapp-b.bin`)**: updates rear `3:2` LCD, `4:3` EVF, and `16:9` HDMI fit modes, `ratio()` constants, stills bypass `SS`/`SJ`, and AF/tracking frame tables (`T0`, `T1`, `ST0`, `ST1`).
  - Movie lines (`A`, `T0`, `T1`) require the screen step `S16` (`lcdfill_a6700_v2`, `A=0`, `T0/T1=(0,0,640,480)` in `3:2` state); without `S16` movie lines are cleanly refused while stills lines (`SS`, `SF`, `SK`, `SJ`, `ST0`, `ST1`) still apply.
- **Native safety**: Sony's native De-Squeeze setter/commit (`0x2365ea0`, `0x23705fc`, `0x2d0d52c`, `0x2d0c930`, `0x2d553e4`) are never referenced or called; `SONY_GET` (`0x234f770`) is checked read-only via prologue guard.
- **Steps**: `D36` (`dsqmenu-check`), `D37` (`dsqmenu`), `D38` (`dsqmenu-putback`).

## Build & Verify

```bash
A6700_FW_DEV=/path/to/0700_part_image/dev python3 contrib/a6700/dsqmenu/build_dsqmenu_a6700.py
```
