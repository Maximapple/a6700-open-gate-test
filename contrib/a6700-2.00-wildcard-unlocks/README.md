# A6700 (ILCE-6700) 2.00 — Wildcard RAM-Only Unlocks

Optional standalone **RAM-only** freestanding AArch64 helpers for **ILCE-6700 firmware 2.00**:

1. **Power-Off Shutter Curtain** (`libJit_a6700_poweroff_apply.so` / `libJit_a6700_poweroff_putback.so`)
   - Unlocks Sony's hidden **Anti-dust Function -> Shutter When Pwr OFF** (`0x4bb`) and its Silent-Mode link (`0x6b2`).
   - Checks 19 guards and all 9 pre-state bytes before writing anything.
   - Updates 9 static `appFw.so` bytes (`.rodata` `0x3f17334`, `0x3f1773c` with `mprotect` RW->RX, plus 7 `PT_LOAD[1]` menu-mask bytes), updates `MAP_PID_SUPPORT_VA` (`0x138bd888`) live map nodes, and safely decrements-by-1 the 6 live `.bss` exclusion pairs (clearing the flag byte only when the counter reaches `0`).
   - **Caution:** When Shutter When Pwr OFF is set to On, always attach the lens cap before storing the camera (direct sunlight focused onto the closed shutter curtain can cause heat/burn damage).

2. **Worldwide 5GHz Wi-Fi Unlock** (`libJit_a6700_wifi5ghz_apply.so` / `libJit_a6700_wifi5ghz_putback.so`)
   - Validates all guards and pre-bytes in **both** `libWlanResource.so` and `libNetService.so` before patching either library.
   - Overrides `Backup_read(0x00A5000B/0x00A5000C)` region code to `03` (`bcm4339_*_03.txt`: `ccode=XR, regrev=77`) at `libWlanResource.so + 0x758c` and forces `isValidWifi5GHz()` at `libNetService.so + 0x7b118` to return `1`, with full ARM64 I-cache maintenance (`dc cvau`, `dsb ish`, `ic ivau`, `dsb ish`, `isb`).
   - Toggle `Network -> Wi-Fi -> Wi-Fi Connect` OFF -> ON once after applying so `appFw.so` re-reads `isValidWifi5GHz()`.
   - Users remain responsible for complying with local 5 GHz radio / DFS regulations.

## Safety & Scope

- **100% RAM-only, zero flash writes, zero `/dev/mem`, zero `libc` dependencies.**
- Removing the battery restores stock firmware completely.
- **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

## Build & Verify

```sh
sh build.sh /tmp/a6700_wc_build
A6700_FW_LIB_DIR=/path/to/a6700_200/lib python3 -B verify_wildcard.py
```

## Credits & Licence

GPL-3.0-only. Research based on [`Mehanna98/Project-Wildcard-a6700`](https://github.com/Mehanna98/Project-Wildcard-a6700) (`src/a6700_features_spec.h`, `src/a6700_og_menu_ram.c`).
