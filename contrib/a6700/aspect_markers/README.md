# A6700 Full 14-Ratio Movie Aspect Markers (`aspect15_a6700_v1` + `aspect_bkclamp_a6700_v1`)

**OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

100% volatile RAM-only `appFw.so` step modules (zero flash, NAND, `Backup.bin`, or `sdboot-loader` writes; battery pull for 10 seconds restores 100% stock).

## Stock Parity Audit (ILCE-6700 / A6700 firmware 2.00)

- **Variable Shutter (`HIGH_RES_SS`, Var. Shutter):** **ALREADY 100% ENABLED IN STOCK A6700 2.00** (`cpapp-b.bin` `cp_hrs=True`, `set_high_reso_shut_mode_i=True`, `HIGH_RES_SS` / `HIGH_RES_SS_SET` menu leaves `c13=1`, `HRS_grp` menu group active). No Variable Shutter patch is needed or applied.
- **Movie Aspect Markers (`sid = 0x4F0`, `BKID_APP_MR_SETTING_CENTER = 0x02CF0324`):** A6700 2.00 natively defines **15 options (`val = 0..14`: `Off + 14 ratios`)** (`16:9` `val=15` is absent from menu leaf `0x4B51F90` and OSD renderer `0x03132850` / `0x03F3F050`). Stock enables 8 (`0=Off, 4=4:3, 5=13:9, 6=14:9, 7=15:9, 9=1.66:1, 10=1.85:1, 13=2.35:1`) and hides 7 (`1=9:16, 2=4:5, 3=1:1, 8=17:9, 11=1.91:1, 12=2:1, 14=2.39:1`) via both menu `c13=0` and per-row `+0x80 inh` callbacks.

## Steps

| Step | Design | Sites | Notes |
|---|---|---|---|
| `AB36` / `AB37` / `AB38` | `aspect_bkclamp_a6700_v1` | Cave `0x01752010..0x017520E8` (dead `.rela.dyn` ABS64) + hook `0x0176B6D8` (`Backup_write@PLT + 8`), RW `.bss` slots `0x148E8F80` / `0x148E8F88` | Applied FIRST (`AB37`), put back LAST (`AB38`). Clamps `0x02CF0323`/`0x02CF0324` values in un-stock mask `{1,2,3,8,11,12,14}` (`0x590E`) and `>= 15` to `0` (`Off`) before reaching `Backup.bin`. |
| `AS36` / `AS37` / `AS38` | `aspect15_a6700_v1` | `7` `.data.rel.ro` row `c13` (`0 -> 1`) + `7` `seg0` `+0x80` `inh` (`ldrb [x0, #9+idx]` -> `ldrb [x0, #0xd]`) | Unlocks all 14 Aspect Marker ratios present in A6700 2.00 firmware while preserving Stills/Playback inhibit gating from `4:3` (`ASP_obj + 0xd`). |
