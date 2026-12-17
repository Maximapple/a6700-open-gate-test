# helper_a6700/sdboot: ILCE-6700 (firmware 2.00) start-up loader, build `a6700boot_v1`

> **STATUS: OFFLINE-EMULATED ONLY — NOT YET RUN ON RAM-ONLY OR PHYSICAL HARDWARE (REQUIRES §5.6 RAM-ONLY RUN + §5.7 EXPLICIT OWNER GO-AHEAD).**
>
> Do **not** install onto any camera's flash (`/etc/a6700boot`, `/etc/ld.so.preload`) until §5.6 (RAM-only run from `/tmp_wbshd/a6700boot` via `SD1..SD22`, plan `SD31`/`SD50..SD57`, `SD30`) has run on a real ILCE-6700 (`a6700`) 2.00 and the owner gives explicit approval (§5.7) for that install.

## What is in this directory

| File | Role |
|---|---|
| `a6700boot_hook.c` / `a6700boot_hook.so` | Preload hook named in `/etc/ld.so.preload`. Freestanding AArch64 shared object (zero `DT_NEEDED`, zero undefined symbols). Reads `/sys/kernel/debug/suspend_stats`, atomically claims `/tmp_wbshd/a6700boot.g<n>` via `O_CREAT \| O_EXCL`, double-forks, closes inherited fds, verifies every payload file in `/etc/a6700boot` against its compiled-in SHA-256 manifest, and execs `a6700boot_helper`. |
| `a6700boot_helper.c` / `a6700boot_helper` | Freestanding static AArch64 ELF (zero `PT_INTERP`, zero `PT_DYNAMIC`, so `/etc/ld.so.preload` is never loaded into it). Enforces `AGENTS.md` Rules A, B, C, D, and E before any step runs; reads `A67BOOT/SETTINGS.TXT` or `A67BOOT.TXT` directly from `/dev/mmcb1` or `/dev/mmcb` (`O_RDONLY`, no `mount`); runs pinned step libraries; monitors `im.elf` for 60 s after the last step before clearing Rule B's attempt counter. |
| `a6700boot_cp.c` / `a6700boot_cp.so` | Coprocessor IPC shim (`soname libsencore.so`) providing `_Z9dmm_allocjPj`, `_Z8dmm_freej`, and `sen_dma_transfer` via A6700 2.00 `libosal_uipc.so` queues (`0x0061003c`, `0x928a0770`) and `/dev/pcidma` ioctl `0x40185001`. |
| `a6700boot_mp_gen.c` | Generated from `helper/readcheck.c` with `MP_EDITS`: levels 18–20 (`SD60`, `SD62`–`SD66`, `SD68`–`SD71`) operating on `im.elf` via `/proc/<pid>/maps` and `/proc/<pid>/mem`, using cached `O_RDWR` without `O_SYNC` plus `pread64` kernel-view verification for `av-cam.bin`. |
| `a6700boot_read_out_gen.c` | Generated from `helper_a6700/a6700read.c` with `OUT_EDITS`: `SD61` read-only check reading `im.elf` maps and memory. |
| `a6700boot_put.c` | Kit staging steps (`SD1`–`SD22`): writes payload chunks to `/tmp_wbshd/a6700boot/<name>.part`, reads back, compares, and renames atomically. RAM only. |
| `a6700boot_ctl.c` | Kit control steps: `SD30` (RAM-only run now), `SD31` (choose `og2560_32`), `SD40` (flash install: unlinks `/etc/ld.so.preload` + `fsync_dir` first, clears stale counters, writes preload last), `SD41` (flash uninstall, unlinks `/etc/ld.so.preload` first), `SD42` (read-only status), `SD50`–`SD57` (RAM plan selection), `SD58` / `SD59` (create/remove `/etc/a6700boot/off`). |
| `a6700boot_sys.h`, `a6700boot_out.h` | Freestanding AArch64 Linux syscall wrappers, SHA-256 implementation, and kit result framing. |
| `a6700boot_manifest.h`, `a6700boot_hookfile.h`, `a6700boot_plans.h`, `a6700boot_pins.json` | Build-generated manifest, hook record, compiled-in plan allowlist, and SHA-256 pins. |
| `libJit_a6700_{L13,L5,T5,Q5,L16,S16,K16}.so` | Copied byte-for-byte from `helper_a6700/` and verified against `a6700_run.py` pinned SHA-256s. |
| `libJit_a6700_SD60..SD66,SD68..SD71.so`, `libJit_a6700_SD1..SD59.so` | Built outside-`im.elf` step libraries and loader management steps. |
| `build_a6700boot.py`, `update_runner.py`, `pins_for_runner.py` | Build script, `a6700_run.py` pin updater, and pin/manifest verifier. |
| `emu/prepare_emu.py`, `emu/emu_a6700boot.py`, `emu/emu_a6700cp_diff.py`, `emu/emu_a6700read_out.py` | Offline Unicorn AArch64 full-stack emulation harness covering `AGENTS.md` §5.1–§5.5. |
| `emu/RESULT_emu_a6700boot.txt` | Recorded output of `emu_a6700boot.py --save-result` (`OFFLINE-EMULATED ONLY`). |

## Plans

All boot-time plans come strictly from `A67BOOT/SETTINGS.TXT` or `A67BOOT.TXT` (max 256 bytes, matched against the compiled-in allowlist in `a6700boot_plans.h`; unrecognized or oversized files behave as absent):

- `check`: `SD61` (read-only)
- `og2560`: `L13 L5 L16 SD62 S16` (put-back: `SD63`)
- `og2560nometa`: `L13 L5 L16 SD66 S16` (put-back: `SD63`)
- `og2560noscreen`: `L13 L5 L16 SD62` (put-back: `SD63`)
- `og2560si`: `L13 L5 L16 SD62 SD68 S16` (put-back: `SD69 SD63`)
- `og2560full`: `L13 L5 L16 SD70 S16` (put-back: `SD71`)
- `og2560pal50`: `L13 L5 Q5 L16 SD70 S16` (put-back: `SD71`)
- `og2560_32`: `L13 T5 L16 SD62 S16` (put-back: `SD63`)
- `og57`: `L13 L5 K16 SD64 S16` (put-back: `SD65`)

## Offline Build and Verification

Point `A6700_FW_DEV` at the unpacked A6700 2.00 firmware `0700_part_image/dev` tree:

```sh
A6700_FW_DEV=/path/to/0700_part_image/dev python3 -B build_a6700boot.py
python3 -B pins_for_runner.py --check
A6700_FW_DEV=/path/to/0700_part_image/dev python3 -B emu/prepare_emu.py
A6700_FW_DEV=/path/to/0700_part_image/dev python3 -B emu/emu_a6700boot.py --save-result
A6700_FW_DEV=/path/to/0700_part_image/dev python3 -B emu/emu_a6700cp_diff.py
A6700_FW_DEV=/path/to/0700_part_image/dev python3 -B emu/emu_a6700read_out.py
```

Again: **OFFLINE-EMULATED ONLY — NOT YET RUN ON RAM-ONLY OR PHYSICAL HARDWARE (REQUIRES §5.6 RAM-ONLY RUN + §5.7 EXPLICIT OWNER GO-AHEAD).**
