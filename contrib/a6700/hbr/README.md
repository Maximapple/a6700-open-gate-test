# Higher Bitrates (`hbr_a6700_v1`, steps `e19` / `e20`) — a6700 2.00

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

RAM-only, data-only step (**160 `av-cam.bin` data sites, 0 code sites**, 43 `av-cam.bin` guards + 1 `libmpr.so` ELF guard):
- **16 high-tier profiles** (`qc` 21, 24, 26): raised to **300.0 Mbps** (Level 6.1).
- **24 mid/low-tier profiles** (`qc` 32, 33, 34, 36, 39, 41): raised to **200.0 Mbps** (Level 6.0).
- Includes defensive 2-byte `width == 3840` guard at `0x3abe7c` (refuses 4224-wide states with 0 writes).
