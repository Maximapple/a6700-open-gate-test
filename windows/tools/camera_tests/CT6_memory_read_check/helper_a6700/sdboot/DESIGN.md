# ILCE-6700 (2.00) Start-up Loader Design (`a6700boot_v1`)

> **STATUS: OFFLINE-EMULATED ONLY — NOT YET RUN ON RAM-ONLY OR PHYSICAL HARDWARE (REQUIRES §5.6 RAM-ONLY RUN + §5.7 EXPLICIT OWNER GO-AHEAD).**

This design implements the ILCE-6700 (`a6700`) firmware `2.00` (`32001_06.2025052401`) start-up loader (`helper_a6700/sdboot`) constrained strictly by `AGENTS.md` §§1–6.

## 1. Architecture and Allowed Operations (`AGENTS.md` §1 & §2)

1. **`a6700boot_hook.so`** (`/etc/a6700boot/a6700boot_hook.so`, loaded via `/etc/ld.so.preload`):
   - Freestanding AArch64 shared object with zero `DT_NEEDED` and zero undefined symbols.
   - Reads `/sys/kernel/debug/suspend_stats` (`0` on cold boot or unreadable, `>= 1` on suspend-resume).
   - Atomically claims `/tmp_wbshd/a6700boot.g<n>` via `openat(..., O_WRONLY | O_CREAT | O_EXCL, 0600)`. All non-winning programs return at once.
   - The winning process double-forks, closes descriptors `0..1023`, opens `/dev/null` on `0/1/2`, calls `setsid()`, verifies every file in `/etc/a6700boot` against the compiled-in SHA-256 manifest (`a6700boot_manifest.h`), and execs `/etc/a6700boot/a6700boot_helper`.
   - Does **not** interpret `off`, counters, or the SD card (Rule E).

2. **`a6700boot_helper`** (`/etc/a6700boot/a6700boot_helper`):
   - Freestanding **static** AArch64 ELF (`-static`, zero `PT_INTERP`, zero `PT_DYNAMIC`), so `/etc/ld.so.preload` is never loaded into it.
   - Guarded by atomic `O_CREAT | O_EXCL` on `/tmp_wbshd/a6700boot.lock.<n>`. A second helper in the same boot triggers Rule C/D self-removal immediately before any step.
   - All permanent writes are strictly limited to:
     - Creating and deleting empty (0-byte) counter files `/etc/a6700boot/nosd`, `/etc/a6700boot/try1`, `/etc/a6700boot/try2`.
     - Self-removal: `unlink("/etc/ld.so.preload")` **first** (with `fsync` of `/etc`), then deleting `/etc/a6700boot/*` and `rmdir("/etc/a6700boot")`.
   - All runtime logs, lock files, staged files, and step results go to `/tmp_wbshd/` (RAM disk).
   - Memory writes occur exclusively through pinned step libraries (`libJit_a6700_*.so`) via `LD_PRELOAD` on `/bin/busybox true`, with `a6700boot_cp.so` (`soname libsencore.so`) providing coprocessor transfers for steps that require `libsencore.so`.

## 2. Self-Removal and Counter Rules (`AGENTS.md` §3)

- **Counters are 0-byte empty files** (`/etc/a6700boot/nosd`, `/etc/a6700boot/try1`, `/etc/a6700boot/try2`) created with `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` and verified with `lstat` (`S_IFREG`, `st_size == 0`) + `O_RDWR | O_NOFOLLOW` + 0-byte `read`.
- **Rule C (every doubt ends in removal):** before any SD wait or step runs, `ctr_dir_healthy()` and `ctr_check()` inspect `/etc/a6700boot` and `nosd`, `try1`, and `try2`. Any non-empty file, symlink, directory, unreadable/unwritable counter, unexpected file (`try3`, etc.), or `try2` without `try1` triggers immediate `self_remove()`.
- **Rule B (two crashes in a row):** checked before Rule A / SD access. Notes `try1` / `try2` before step 1; clears ONLY after `im.elf` stays alive with the same single PID for 60 s (`12 * 5 s`) after the last step. Finding both `try1` and `try2` triggers immediate `self_remove()` with zero steps.
- **Rule A (two cold boots in a row with no SD card):** first no-card cold boot creates empty `/etc/a6700boot/nosd` and runs stock; second consecutive no-card cold boot removes the loader. Any cold boot with card present (with or without a settings file) clears `nosd` and runs stock.

## 3. SD Card as Data Only (`AGENTS.md` §4)

- `a6700boot_helper` never calls `mount`. It opens `/dev/mmcb1` or `/dev/mmcb` (A6700 single card slot) with `O_RDONLY | O_NOFOLLOW` and parses MBR partitions plus FAT16, FAT32, or exFAT directory entries for `A67BOOT/SETTINGS.TXT` or `A67BOOT.TXT` (8.3 compliant without LFN mangling).
- File size is capped at 256 bytes (`SD_FILE_CAP`), trimmed of ASCII whitespace, and matched strictly against the compiled-in `a6700boot_plans[]` allowlist (`a6700boot_plans.h`).
- Unrecognized, empty, missing, or oversized settings files behave identically to an absent file: no plan is applied and the loader stays installed.

## 4. Offline Verification Gates (`AGENTS.md` §5.1–§5.5)

All offline gates run inside `emu/emu_a6700boot.py`, `emu/emu_a6700cp_diff.py`, and `emu/emu_a6700read_out.py` using Unicorn AArch64 and the real A6700 2.00 `/lib/ld-2.25.so`, `libc-2.25.so`, `/bin/busybox`, `startBTCore.sh`, `libosal_uipc.so`, `av-cam.bin`, and `libmpr.so`:

- **§5.1**: Exact SHA-256 verification of all 21 payload files and 48 step libraries (`SD1`–`SD22`, `SD30`–`SD31`, `SD40`–`SD42`, `SD50`–`SD59`, `SD60`–`SD66`/`SD68`–`SD71`), staging, `SD40` refusals/install (including preload-first removal, stale-counter clearing, and reinstall race fix), `SD42`, `SD58`/`SD59`, `SD41`, tampered payload rejection, truncated-hook hazard, warm-boot plans (`og2560`, `og2560nometa`, `og2560noscreen`, `og2560si`, `og2560full`, `og2560pal50`, `og2560_32`, `og57`, `check`), `LD_DEBUG=files` shadowing, multi-lib put-back on `fail_cache`, firmware/multi-`im.elf` refusals, and `SD30` RAM-only execution.
- **§5.2**: Storm test (`startBTCore.sh` + `/usr/bin/bsa_server` + shell pipelines + external binaries under `/etc/ld.so.preload` -> strictly 1 `a6700boot_helper` exec, baseline output preserved).
- **§5.3**: Broken-claim test (`BROKEN_CLAIM` hook -> Rule C/D detects second helper, unlinks `/etc/ld.so.preload` first, deletes `/etc/a6700boot/`, 0 coprocessor writes).
- **§5.4**: Power-on sequences for Rules A, B, and C, card without file, unrecognized/oversized settings files, warm card-out put-back, PID-change/crash x2 self-removal, and damaged/unreadable/readonly/unwritable/unexpected counters.
- **§5.5**: Full syscall trace audit of all traced operations verifying zero operations outside `AGENTS.md` §1 (including non-`O_SYNC` `av-cam.bin` writes).

**Next required gates before any flash install:** §5.6 (RAM-only run on real A6700 2.00 via `SD1`–`SD22`, plan `SD31`/`SD50`–`SD57`, `SD30`) and §5.7 (explicit owner approval).
