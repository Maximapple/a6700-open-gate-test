# lensaf_a6700_v1 — Third-Party E-Mount Lens Filter Bypass (ILCE-6700 2.00)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Optional, strictly RAM-only coprocessor patch (`readcheck.c` LEVEL 16 apply / LEVEL 17 put back) that makes `cp_Mount_IsModelIdFiltered` always return `0` in volatile DMA RAM. Zero flash writes; cleared on battery pull / cold boot.

Reference: `xcsilent/a7iv-video-extensions` commit `ad4f4d63` (`feature=lens-af`).
Background: `Erlla/sony-a7m4-custom-firmware` (`methods/05-third-party-lens-af/`).

## Verified site (`cpapp-b.bin`, load base `0x108000`)

| Field | Value |
|---|---|
| Firmware | `ILCE-6700` `2.00` |
| `cpapp-b.bin` SHA-256 | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| Classifier VA (`UpdateModelIdFilter`) | `0xa7d290` (2 callers) |
| Getter VA (`IsModelIdFiltered`) | `0xa7d2d2` (12 callers) |
| Filter flag VA | `0x1a6451b` |
| Config byte VA | `0x11e1317` |
| Aligned 4-byte DMA site | `0xa7d2d8` (file offset `0x9752d8`, mode `ldrb_at_plus6`) |
| Stock / Patched hex | `a6100078` -> `a6100020` |

## Built helpers

| Level | File | Size | SHA-256 |
|---|---|---:|---|
| 16 (apply) | `windows/tools/camera_tests/CT6_memory_read_check/helper_a6700/libJit_a6700_level16_lensaf_a6700_v1.so` | 16400 | `9bd703833bc8f773675fea9a5f2ed7aca8d2c577be329d15f53e8aae227e6390` |
| 17 (put back) | `windows/tools/camera_tests/CT6_memory_read_check/helper_a6700/libJit_a6700_level17_lensaf_a6700_v1.so` | 16400 | `e5599d1a1d706e69a35590d7e1cfd0ee83f866e4b8ac8ee6421d8d617c5de3e0` |

## Scope and safety

- Single atomic 4-byte aligned DMA write, strictly within one 64-byte cache line.
- Non-overlapping bracketing guards verify exact firmware bytes before any write.
- Classifier (`UpdateModelIdFilter`) is untouched and continues recording the raw `model_id >= 0xC000 && (model_id & 0xFFF) != 0xFFF` classification in RAM.
- This bypasses Mechanism 1 (the numeric lens-ID compatibility filter) only. It does not remove separate category/capability/profile-based AF range gates.
- No physical AF speed, tracking, or burst claims are made until tested on real hardware.
