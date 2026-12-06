# ibisroll_a6700_v1 (4-Axis Anamorphic IBIS Roll Lock)

**Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

4-Axis Anamorphic IBIS Roll Lock (`ibisroll_a6700_v1`) for Sony A6700 (`ILCE-6700`, firmware `2.00`, `cpapp-b.bin`).

## Purpose

Locks Roll axis IBIS compensation to neutral while preserving 4-axis Pitch/Yaw and X/Y stabilization for anamorphic shooting.

## Sites (5 aligned 4-byte Thumb-2 words in `cpapp-b.bin` RAM)

- `0x00a9e68c` (`5ed04ef6 -> 00bf4ef6`): replaces `beq #0xa9e74c` with `nop`, forcing the Roll IBIS filter (`0x00a9e678`) to execute its reset block (`0x00a9e68e..0x00a9e748`) and exit cleanly via `b.w #0x00a9efac`.
- `0x00a9f1b4` (`12880280 -> 00220280`): replaces `ldrh r2, [r2]` with `movs r2, #0` in `get_roll_xy`.
- `0x00a9f1c0` (`00880880 -> 00200880`): replaces `ldrh r0, [r0]` with `movs r0, #0` in `get_roll_xy`.
- `0x00a9f1cc` (`a010b0f9 -> a0100020`): replaces hi16 of `ldrsh.w r0, [r0]` with `movs r0, #0` before `0000; bx lr` in `get_roll_angle_1`.
- `0x00a9f1dc` (`b0f90000 -> 4ff00000`): replaces `ldrsh.w r0, [r0]` with `mov.w r0, #0` in `get_roll_angle_2`.

Protected by 7 non-overlapping guards (`0x00a9e67c`, `0x00a9e690`, `0x00a9f1a4`, `0x00a9f1b8`, `0x00a9f1c4`, `0x00a9f1d0`, `0x00a9f1e0`).

## Steps

- `B16` (`libJit_a6700_ibis16.so`, `LEVEL=2116`): apply (`ibis-roll-lock`).
- `B17` (`libJit_a6700_ibis17.so`, `LEVEL=2117`): put back (`ibis-roll-lock-putback`).

Also supported with open-gate forms via `--ibis-roll-lock`.

## Verification

- Compiled via `helper/readcheck.c` `-DLEVEL=16|17` linked against `libsencore.so` (`-Wall -Wextra -Werror`).
- Full AArch64 ELF emulation (apply, idempotency, putback, guard/site refusals, readback rollbacks) and ARM32 Thumb-2 behavioral Unicorn emulation (`tests/test_ibisroll_a6700.py`): all checks passed.
- Physical hardware testing: **NOT YET RUN ON PHYSICAL HARDWARE**.
