# xml3x2_a6700_v1

**Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Scoped 3:2 XML sidecar (`M01.XML` `AspectRatio` / `ImageSize`) and Long-GOP AVC level (`avcC`) fix for Sony A6700 (`ILCE-6700`, firmware `2.00`, `libmpr.so`).

## Purpose

When open gate records 3840x2560 (or 5.76K) in `libmpr.so`, stock `NrtMetaWrapper::Init` (`0x21b5ac`) stamps `VideoLayout` from static `3840x2160` (`16:9`) fields, and `CalcCodecLevel` (`0x1ebd74`) only enters the 4K AVC level branch when `height == 2160` (`0x870`).

`xml3x2_a6700_v1` applies two scoped patches in `libmpr.so` RAM via a standalone freestanding AArch64 library (`a6700_xml3x2.c`, zero `DT_NEEDED`, `/proc/self/mem`):

1. **84-byte AArch64 cave in `.rela.dyn` (`0x645b8..0x64618`, 4 consecutive `R_AARCH64_ABS64` records)** hooked from `NrtMetaWrapper::Init` (`0x21b5ac -> b 0x645b8 -> 0x21b5c4`):
   - Only activates when stock `(width, height) == (3840, 2160)` and live `g_videoParamComb[0]` (`0x27e594`) has `height > 2160`.
   - Updates `VideoLayout.pixel` / `numOfVerticalLine` to live `(w, h)` and clears `b_aspectValid = 0`.
   - Leaves 720p, 1080p, DCI 4K (4096x2160), and stock 3840x2160 untouched.
2. **Long-GOP AVC level (`0x1ebdb0`)**: `b.eq #0x1ebe34` (`20040054`) -> `b.hs #0x1ebe34` (`22040054`), so `avc1` Long-GOP streams with `height >= 2160` receive Level 5.1 / 5.2 / 6.0 instead of falling back to 4.0.

## Apply / Putback

- `X19` (`libJit_a6700_xml19.so`, `LEVEL=1919`): verifies ELF header + 6 guards + 8 sites, then writes cave (`0x645b8..0x6460c`) FIRST, AVC level (`0x1ebdb0`) SECOND, and hook (`0x21b5ac`) LAST.
- `X20` (`libJit_a6700_xml20.so`, `LEVEL=1920`): restores hook (`0x21b5ac`) FIRST, AVC level (`0x1ebdb0`) SECOND, and `.rela.dyn` cave LAST.

## Verification

- `build_xml3x2.py`: 6/6 suites passed in Unicorn ARM64 (apply order, `NrtMetaWrapper::Init` across 15 modes, `CalcCodecLevel` across 21 cases, idempotency, bit-exact putback, 52/52 guard/site refusals, 16/16 readback-failure rollbacks).
- Physical hardware testing: **NOT YET RUN ON PHYSICAL HARDWARE**.
