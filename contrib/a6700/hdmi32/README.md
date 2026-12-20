# HDMI 3:2 Monitoring (`hdmi32_a6700_v1` / `hdmi32_pro_a6700_v1`, `m43`–`m48`) — ILCE-6700 2.00

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

- `hdmi32_a6700_v1` (`m43` check / `m44` apply / `m45` putback): two-phase ordered `picture_ratio` (`0x1f61e4`), HDMI de-squeeze `2.0x -> 1/3` & `1.3x -> 20/39`, VDF crop disabled.
- `hdmi32_pro_a6700_v1` (`m46` check / `m47` apply / `m48` putback): 184 B Thumb-2 cave at `0xc12d78..0xc12e30` (executable `.text` tail `< 0xc13000` XN=1).
