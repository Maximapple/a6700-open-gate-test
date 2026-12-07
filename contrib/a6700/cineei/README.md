# A6700 (`ILCE-6700`, firmware `2.00`) Cine EI Bundle (`cineei2 + ceiiso + bkclamp3`)

> **OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.**
>
> 100% volatile RAM-only port of ZV-E1 PR #50 (`cineei2` + `ceiiso` + `bkclamp3`) / A7C II `cineei-c2`
> onto Sony A6700 (`ILCE-6700`, firmware `2.00`) `appFw.so` (`e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3`).
> Cold boot (battery out 10 seconds) returns the camera completely to stock; zero flash, NVRAM, or `Backup.bin` writes.

## Components

1. **`cineei2_a6700_v1`** (`contrib/a6700/cineei/cineei2/`)
   - 192-byte RX cave in dead `.rela.dyn` `ABS64` tail at `0x01750000..0x017500c0` (clear of `shutterangle3` at `0x01720000..0x01722000`).
   - 256-byte selective `CIE2` v2 undo record in trailing kernel-mapped `.bss` page at `0x148e8e00..0x148e8f00` (`UNDO_MAGIC = 0x43494532`, `UNDO_VERSION = 2`, checksum + counter/cell bitmasks + saved Base ISO High).
   - 4 hooks in `.text`:
     - `0x03616d00` (`bk4_clamp_1`), `0x03616da0` (`bk4_clamp_2`): clamp `0x467` (Log Shooting) backup payload `> 1 -> 1` in `0x03616ca0` when `w23 == 0x467`, leaving `[x25]` live mirror intact.
     - `0x03300c90` (`step8_seq_1`), `0x03304cac` (`step8_seq_2`): force ISO speed index `0xe` (`800`) or `0x13` (`2500`) from `RAM_BASE_ISO_VA` (`0x08d37994`) when `RAM_LOG_VA` (`0x08d36d58`) is `2` (`Cine EI Quick`) or `3` (`Cine EI`).
   - Support table (`0x04980718 + 24*pid`) already holds `word0 == 0` for `{0x467, 0x506..0x50a, 0x1574..0x1576}` (`0x03615a34` guarded; `CI_NPRED = 0`).
   - 71 column-9 (`LS`) UI visibility bytes in `.data.rel.ro` (`PT_GNU_RELRO`), copied from column `8` (`LAX`, FX30 IMX671 dual base ISO `800 / 2500`): `Log Shooting Setting` submenu (`0x4c0bf18`), `Log Shooting` (`0x467` Off / Flex ISO / Cine EI / Cine EI Quick), `Select LUT` (`0x468`), `Embed LUT File` (`0x469`), `Base ISO` (`0x506` `800 / 2500`), `Switch EI` (`0x507`), `EI Auto/Low/High` (`0x508..0x50a`).
   - Live `Base ISO High` (`0x08d915e8`, `pid 0x1575`) updated from `0x1a` (`12800`) to `0x13` (`2500`) so `0x022d6008` resolves string `0x589` (`"2500"`) and `0x02d4ec18` EI LUT aligns cleanly; original value is saved in `UNDO` and restored on putback.
   - 113 HAITA inhibit counters (`0x08cf60c0 + 4*id`) and 6 cell flag spans (`117` bytes across `{0x467, 0x506..0x50a}` from `CELL_TABLE 0x047eebd0 + 16*pid + 8`).

2. **`ceiiso_a6700_v1`** (`contrib/a6700/cineei/ceiiso/`)
   - Single 8-byte data pointer write at `0x051bff38` (`LS` `[0]` class-map slot in writable `.data`, rule object `0x045414d8`), populated live from `0x051bff40` (`LAX` `[1]`, dual base ISO `800 / 2500`, `lo + 0x04585258`), verified against 8 guards.

3. **`bkclamp3_a6700_v1`** (`contrib/a6700/cineei/bkclamp3/`)
   - Built from `windows/tools/camera_tests/CT6_memory_read_check/helper/readcheck.c` (levels 36/37/38, `PB_H="expected_pb_bkclamp3_a6700_v1.h"`).
   - 144-byte RX cave in dead `.rela.dyn` tail at `0x01751020..0x017510b0` hooking `Backup_write@PLT[0]` (`0x0176b6d0`).
   - Private `.bss` slots `0x148e8f20` (request worker `0x031ec790` via wrapper `0x0356eed0`) and `0x148e8f28` (Backup thread `0x0356ee90` -> `0x0356ee94`).
   - Clamps saved Log Shooting backup payload `2/3 -> 1` for BKID `0x02cf1018` (`pid 0x467`, offset 0, size 1) from the two known callers only; original caller buffer and live state are never modified.

## Apply & Putback Order

- Apply (`cineei` / `--cineei-only`): `E37` (`cineei2_a6700_v1`) -> `i37` (`ceiiso_a6700_v1`) -> `k37` (`bkclamp3_a6700_v1`).
- Check (`cineei-check`): `E36` -> `i36` -> `k36` (read-only).
- Put back (`cineei-putback` / `--cineei-only --putback`): `k38` -> `i38` -> `E38` (clamps live `RAM_LOG_VA` / mirror / init `<= 1` first, restores hooks first, restores Base ISO High & undo masks).

## Pinned `helper_a6700` Libraries (SHA-256)

| Step | Design | SHA-256 |
|---|---|---|
| `E36` | `cineei2_a6700_v1` | `37e5e5efaabc460274a8492575f7988c8ad2f8a5824cf675573b6d21e7f223f3` |
| `E37` | `cineei2_a6700_v1` | `720c5d869a13718d9994eef3079e9a0ae62001f924b4a046a8749f90d06ee38d` |
| `E38` | `cineei2_a6700_v1` | `504fd0032f7a64c2937e5de4322f0d9f24a6caa9ebd1937a98d2a37597f007bf` |
| `i36` | `ceiiso_a6700_v1` | `3fa12615a74279095da3697e1c880e8a300235e2a4a24ca1223a4afedb5679b7` |
| `i37` | `ceiiso_a6700_v1` | `eba66a39a6ec845fe1c2c0ac5ada49a64a872f4efa2a0efe99a15f13e0fdecac` |
| `i38` | `ceiiso_a6700_v1` | `04388fac4c69ee1c96b4b9e1a1ea6e59a5895f221dd162af9bb3c5f54872aa99` |
| `k36` | `bkclamp3_a6700_v1` | `4c23d496d8ae0de02132565d7b3a63cb91701f2cb0833b07c202fc9fffe82c6e` |
| `k37` | `bkclamp3_a6700_v1` | `785108df32bd5eecf955784e0181167bdf01519ad1d125b356db0e2ed3b1bf77` |
| `k38` | `bkclamp3_a6700_v1` | `bc70235e469dc84b49787b03654552a60c1df59237e16f7f04ab497264b71688` |

## Offline Verification Summary

- `emu_ceiiso_a6700.py`: **20/20 checks passed** (ELF lifecycle, 64 single-byte guard refusals, invalid slot refusals, rollback, UNDO INCOMPLETE).
- `emu_bkw3_a6700.py`: **22/22 checks passed** (ELF lifecycle, guard refusal, rollback, real-binary Unicorn hook tests for `BKID 0x02cf1018`, wrapper/thread callers, passthrough).
- `emu_cineei2_a6700.py`: **50/50 checks passed** (ELF lifecycle, Log Shooting `<= 1` putback clamp, selective undo, guard/counter/flag/undo refusals, rollback, `Support()` predicates, Base ISO `2500` resolution, `step8_seq_1/2` `800/2500` ISO forcing, `bk4_clamp_1/2`).
- `a6700_apply.py`: `cineei`, `cineei-check`, `cineei-putback`, `--cineei-only`, and `--cineei-only --putback` pass `--dry-run` and `--selftest`.
