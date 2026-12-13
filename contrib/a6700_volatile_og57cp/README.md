# A6700 (ILCE-6700) 2.00 — Volatile Movie-Only `HsTypeToIndex` & Drop-In Volatile `og57cp`

> **Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware.** Verified via Capstone disassembly and Unicorn ARM32 Thumb-2 + ARM64 emulation on A6700 2.00 `cpapp-b.bin`. Cold boot / battery pull restores stock `.text` and RAM tables.

Offline-designed and Unicorn-verified 100% volatile coprocessor `.text` RAM patch (`cpapp-b.bin`) that returns `idx = 4` (4 scaler units for 5.76K) in Movie 4K (`r0 == 1`, `r6 in {2, 3}`), while keeping **Still AND S&Q HD 240 fps (`r0 != 1`) 100% stock** with **ZERO writes to `0x0199eeb0` (`CamShadow` NVRAM `BKID 0x00030072`)**.

Ported from `@jeromykovatana`'s FX30 6.01 (`fx30#48`) and ZV-E10 II 1.02 (`zve10ii#15`) volatile Movie-only `HsTypeToIndex` pattern.

## Why not write `0x0199eeb0`?

In A6700 2.00 `cpapp-b.bin`, the BKID table at `0x010df638` maps `BKID 0x00030072` to the `0x100`-byte `CamShadow` block at `0x0199eea0` (`0x010df5f0`). Legacy `og57cp_a6700_v1` (`K16`) wrote `0x03000000` to `0x0199eeb0` (`0x0199eea0 + 0x10`), which:
1. Persists in NVRAM (`BKID 0x00030072`) across battery pulls and crashes.
2. Unconditionally overrides `r1 = 4` at `0x004b515c..0x004b5176` in `HsTypeToIndex` (`0x004b5104..0x004b51c6`), including when `r0 != 1` (Still AND S&Q HD 240 fps modes `0x0aa0/0x0ae0/0x0b20/0x0bc0`), hitting `0x004b5198` (`FATAL! Mode/GetInfo.cpp:0x4a0`).

## Patch (`0x004b515c..0x004b516c`)

Note that in A6700 2.00 `HsTypeToIndex` (`0x004b5104`), `hs_type` (`arg1`) is held in `r6` (`0x004b510c: mov r6, r1`). The 16 bytes at `0x004b515c..0x004b516c` replace the `0x0199eeb0` CamShadow read directly:

```text
0x004b515c: 0128       cmp   r0, #1          ; Movie (1) vs Still / S&Q HD 240fps (0)
0x004b515e: 0ad1       bne   #0x4b5176       ; r0 != 1 -> leave stock r1 untouched
0x004b5160: b21e       subs  r2, r6, #2
0x004b5162: 012a       cmp   r2, #1          ; r6 in {2, 3} (Movie 4K)?
0x004b5164: 98bf       it    ls
0x004b5166: 0421       movls r1, #4          ; Movie 4K -> 4 scaler units (idx = 4)
0x004b5168: 00f005b8   b.w   #0x4b5176       ; jump over dead CamShadow lookup
```

- **Movie 4K (`r0 == 1`, `r6 in {2, 3}`):** `r1 = 4` -> returns `idx = 4` (4 scaler units for 5.76K).
- **Movie HD (`r0 == 1`, `r6 not in {1, 2, 3}`):** keeps stock `r1` -> returns stock `idx = 3`.
- **Still & S&Q HD 240 fps (`r0 != 1`):** branches straight to `0x004b5176` -> 100% stock (`idx = 0`/`1`), never hits `0x004b5198` FATAL.
- **NVRAM (`0x0199eeb0`):** zero writes; guarded to verify `0x0199eeb0 == 0x00000000` before applying.

## Files

| File | Purpose |
|---|---|
| `volatile_hstype_a6700_200.json` | Standalone `.text` patch JSON (4 sites / 16B at `0x004b515c..0x004b516c`, 4x 16B code anchors, `0x0199eeb0 == 0` guard) |
| `og57cp_volatile_a6700_v1.json` | Drop-in volatile replacement for `og57cp_a6700_v1` omitting `0x0199eeb0` (4 `.text` + 4 RAM table sites, zero `0x0199eeb0` writes) |
| `expected_sites_vol_hstype_a6700.h` | C header matching both JSONs |
| `src/a6700_vol_hstype.c` | Freestanding AArch64 helper (`LEVEL=41/42` standalone `.text` -> `VH41`/`VH42`; `LEVEL=43/44` drop-in `og57cp_volatile` -> `KV43`/`KV44`) |
| `build.sh` | Reproducible Zig (`clang`) AArch64 `.so` builder |
| `libJit_a6700_vol_hstype_apply.so` | Standalone `.text` apply helper (`8,664` B, `VH41`) |
| `libJit_a6700_vol_hstype_putback.so` | Standalone `.text` putback helper (`8,696` B, `VH42`) |
| `libJit_a6700_og57cp_vol_apply.so` | Drop-in volatile `og57cp` apply helper (`10,984` B, `KV43`) |
| `libJit_a6700_og57cp_vol_putback.so` | Drop-in volatile `og57cp` putback helper (`11,016` B, `KV44`) |
| `verify_volatile_hstype.py` | Offline Capstone + Unicorn ARM32 (Movie/Still/S&Q 240fps) + ARM64 + 2-build reproducibility verifier |
| `SHA256SUMS` | SHA-256 manifest for all committed artifacts |

## Offline Verification

```bash
A6700_FW_DIR=/path/to/a6700/0700_part_image/dev python3 verify_volatile_hstype.py
shasum -a 256 -c SHA256SUMS
```
