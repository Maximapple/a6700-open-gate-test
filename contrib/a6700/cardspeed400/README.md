# cardspeed400_a6700_v1

**Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Tiered safe V30/V60 card-speed cap (`<= 400 Mbps`) for Sony A6700 (`ILCE-6700`, firmware `2.00`, `libmpr.so`).

## Purpose

Stock `RateCheck::GetMediaTransferRateInh` (`0xe3f0c`) requires `rate >= 400` and UHS-II (`cardType == 4`) for `rateClass == 3`, and classifies single-card `<= 300 Mbps` All-Intra modes (`Normal_AVC_Intra_4K` 240M/250M/300M and `Normal_AVC_Intra_FHD` 89M..222M) under `rateClass == 4` (`V90`).

`cardspeed400_a6700_v1` modifies 2 code instructions and 8 `rateClass` bytes via freestanding AArch64 `/proc/self/mem` helpers (`a6700cardspeed400.c`, `DT_NEEDED == []`):

- **Code sites** (`0xe3eec..0xe415c` guard, 624 B):
  - `0xe40c0`: `00328052` (`mov w0, #0x190`) -> `000f8052` (`mov w0, #0x78`, 120 Mbps V30 threshold)
  - `0xe40d0`: `e1179f1a` (`cset w1, eq`) -> `21008052` (`mov w1, #1`, accept UHS-I V30 as well as UHS-II)
- **Data table sites** (`Normal_AVC_Intra_4K` @ VA `0x2b5c00` and `Normal_AVC_Intra_FHD` @ VA `0x2b5e88`, single-card `dual=0` rows `<= 300M`, `rateClass 4 -> 3`):
  - `0x2b5c39`, `0x2b5c51`, `0x2b5c69` (4K 24p 240M, 30p 300M, 25p 250M)
  - `0x2b5e91`, `0x2b5ea9`, `0x2b5ec1`, `0x2b5ed9`, `0x2b5ef1` (FHD 60p/50p/24p/30p/25p)

Profiles `>= 500 Mbps` (4K 50p 500M, 60p 600M, S&Q 120p, `dual=1`) remain blocked by the camera's own speed check.

## Steps

- `c36` (`libJit_a6700_cs400_c36.so`, `LEVEL=3836`): read-only check (`O_RDONLY`, 0 writes).
- `c37` (`libJit_a6700_cs400_c37.so`, `LEVEL=3837`): apply (code sites FIRST, then data table bytes).
- `c38` (`libJit_a6700_cs400_c38.so`, `LEVEL=3838`): put back (data bytes FIRST, then code sites).

## Verification

- `build_cardspeed400_a6700.py`: 71/71 `RateCheck::GetMediaTransferRateInh` matrix cases passed in Unicorn ARM64.
- `emu_cs400_a6700.py`: full ELF + `MprProcess` + Unicorn test suite passed (idempotency, 1,700+ single-byte guard refusals, 60 write-failure rollbacks, 10 partial states, environment refusals, end-to-end applied/restored verification).
- Physical hardware testing: **NOT YET RUN ON PHYSICAL HARDWARE**.
