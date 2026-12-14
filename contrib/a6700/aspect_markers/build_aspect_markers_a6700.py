#!/usr/bin/env python3
"""Generate aspect15_a6700_v1 and aspect_bkclamp_a6700_v1 designs, PB headers, and libJit_a6700_{AS,AB}{36,37,38}.so.

100% volatile RAM-only appFw.so step modules for Sony A6700 (ILCE-6700) firmware 2.00:
  1. aspect_bkclamp_a6700_v1 (AB36/AB37/AB38): hooks Backup_write@PLT + 8 (0x0176B6D8) using dead
     .rela.dyn ABS64 cave 0x01752010..0x017520E8 and private .bss slots 0x148E8F80/0x148E8F88.
     Clamps un-stock BKID_APP_SETTING_CENTER / BKID_APP_MR_SETTING_CENTER (0x02CF0323/0x02CF0324)
     values {1,2,3,8,11,12,14} (mask 0x590E) and >= 15 -> 0 (OFF) before reaching Backup.bin.
  2. aspect15_a6700_v1 (AS36/AS37/AS38): unlocks all 7 stock-gated Aspect Marker options
     (val=1,2,3,8,11,12,14: 9:16, 4:5, 1:1, 17:9, 1.91:1, 2:1, 2.39:1) across menu row c13
     (0x4B68808 + i*0xa0 + 0x2e) and per-row +0x80 inh callbacks (inheriting row[4] 4:3
     availability [ASP_obj + 0xd]).

Stock parity notes:
  - A6700 2.00 defines 15 Aspect Marker options (val=0..14: Off + 14 ratios; 16:9 val=15 is absent
    from menu leaf 0x4B51F90 and OSD renderer 0x03132850 / 0x03F3F050). This module unlocks all 14
    ratios present in firmware (15/15 total options).
  - Variable Shutter (HIGH_RES_SS) is already 100% enabled in stock A6700 2.00 firmware.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
S3 = CT6 / "helper_a6700"
DESIGNS = REPO / "windows/tools/modding/designs"
PB_C = HERE / "aspect_pb.c"

APPFW_SHA256 = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
SEG1_VA_START = 0x04499AA0
SEG1_FOFF_START = 0x04489AA0
SEG1_DELTA = SEG1_VA_START - SEG1_FOFF_START

STUB = 0x0176B6D0
HOOK_VA = STUB + 8
STUB_PAGE = 0x04F1F000
STUB_GOT = 0x04F1FC60
GOT_LO12 = 0xC60
THREAD_RET = 0x0356EE94
WRAPPER = 0x0356EED0
WRAPPER_RETS = (0x031EC3D4, 0x031EC790, 0x031ECFAC)

CAVE_START = 0x01752010
CAVE_SIZE = 0xD8  # 216 B = 9 contiguous 24-byte dead .rela.dyn ABS64 entries
SLOT_PAGE = 0x148E8000
SLOT_WRK = 0xF80
SLOT_THR = 0xF88
BKID_CENTER = 0x02CF0323
BKID_MR_CENTER = 0x02CF0324
UNSTOCK_MASK = 0x590E  # bits {1,2,3,8,11,12,14}

GATED_INDICES = (1, 2, 3, 8, 11, 12, 14)
LEAF_RPTR = 0x04B68808
ROW_STRIDE = 0xA0


def va_to_foff(va: int) -> int:
    return va if va < SEG1_VA_START else va - SEG1_DELTA


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def adr(rd: int, pc: int, to: int) -> int:
    d = to - pc
    assert -(1 << 20) <= d < (1 << 20)
    return 0x10000000 | ((d & 3) << 29) | (((d >> 2) & 0x7FFFF) << 5) | rd


def adrp(rd: int, pc: int, to_page: int) -> int:
    assert (to_page & 0xFFF) == 0
    d = (to_page - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= d < (1 << 20)
    return 0x90000000 | ((d & 3) << 29) | (((d >> 2) & 0x7FFFF) << 5) | rd


def b(pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x14000000 | (d & 0x3FFFFFF)


def bcond(pc: int, to: int, cond: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x54000000 | ((d & 0x7FFFF) << 5) | cond


def cbz(rt: int, pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0xB4000000 | ((d & 0x7FFFF) << 5) | rt


def tbz_w(rt: int, bit: int, pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 13) <= d < (1 << 13)
    return 0x36000000 | ((bit >> 5) << 31) | ((bit & 0x1F) << 19) | ((d & 0x3FFF) << 5) | rt


def movz_w(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x52800000 | (imm << 5) | rd


def movk_w16(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x72A00000 | (imm << 5) | rd


def add_x(rd: int, rn: int, imm: int) -> int:
    assert 0 <= imm < 0x1000
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def sub_w_imm(rd: int, rn: int, imm: int) -> int:
    assert 0 <= imm < 0x1000
    return 0x51000000 | (imm << 10) | (rn << 5) | rd


def cmp_w_imm(rn: int, imm: int) -> int:
    assert 0 <= imm < 0x1000
    return 0x7100001F | (imm << 10) | (rn << 5)


def ldr_x(rt: int, rn: int, off: int = 0) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt


def str_x(rt: int, rn: int, off: int = 0) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9000000 | ((off // 8) << 10) | (rn << 5) | rt


CC_EQ, CC_NE, CC_HS, CC_HI = 0, 1, 2, 8


def assemble_bkclamp_island(base: int) -> list[int]:
    """Assemble Backup_write@PLT + 8 clamp using x14..x17 + NZCV only."""
    w: list[int] = []
    fix: dict[int, tuple[str, int | None, int | None, int | None]] = {}
    lab: dict[str, int] = {}
    pc = lambda: base + 4 * len(w)

    def br(name: str, cond: int | None = None, rt: int | None = None, tbz_bit: int | None = None) -> None:
        fix[len(w)] = (name, cond, rt, tbz_bit)
        w.append(0)

    br("END", rt=2)                                # cbz x2, END
    w.append(0x53107C00 | (1 << 5) | 14)           # lsr w14, w1, #16
    w.append(movz_w(15, 0x02CF))                   # movz w15, #0x02cf
    w.append(0x6B0F01DF)                           # cmp w14, w15
    br("END", CC_NE)

    # Check BKID low 16 bits in {0x0323, 0x0324}
    w.append(0x53003C00 | (1 << 5) | 14)           # uxth w14, w1
    w.append(sub_w_imm(15, 14, 0x0323))            # sub w15, w14, #0x323
    w.append(cmp_w_imm(15, 1))                     # cmp w15, #1
    br("END", CC_HI)

    # Clamp un-stock mask {1,2,3,8,11,12,14} and >= 15 -> 0 (OFF)
    w.append(0x3940004E)                           # ldrb w14, [x2]
    w.append(cmp_w_imm(14, 15))                    # cmp w14, #15
    br("CHK_CALLER", CC_HS)
    w.append(movz_w(15, UNSTOCK_MASK))             # movz w15, #0x590e
    w.append(0x1ACE25EE)                           # lsr w14, w15, w14
    br("END", rt=14, tbz_bit=0)                    # tbz w14, #0, END

    lab["CHK_CALLER"] = len(w)
    link = pc()
    w.append(adr(15, link, link))
    w.append(movz_w(14, link & 0xFFFF))
    w.append(movk_w16(14, link >> 16))
    w.append(0xCB0E01EF)                           # sub x15, x15, x14 (appFw base)
    w.append(0xCB0F03CE)                           # sub x14, x30, x15 (caller offset)

    w.append(movz_w(16, SLOT_WRK))
    for ret_va in WRAPPER_RETS:
        w.append(movz_w(15, ret_va & 0xFFFF))
        w.append(movk_w16(15, ret_va >> 16))
        w.append(0xEB0F01DF)                       # cmp x14, x15
        br("DO_CLAMP", CC_EQ)

    w.append(movz_w(15, THREAD_RET & 0xFFFF))
    w.append(movk_w16(15, THREAD_RET >> 16))
    w.append(0xEB0F01DF)                           # cmp x14, x15
    br("END", CC_NE)
    w.append(movz_w(16, SLOT_THR))

    lab["DO_CLAMP"] = len(w)
    w.append(adrp(15, pc(), SLOT_PAGE))
    w.append(0x8B1001F0)                           # add x16, x15, x16
    w.append(ldr_x(14, 2, 0))                      # ldr x14, [x2]
    w.append(0xD348FC00 | (14 << 5) | 14)          # lsr x14, x14, #8
    w.append(0xD378DC00 | (14 << 5) | 14)          # lsl x14, x14, #8
    w.append(str_x(14, 16, 0))                     # str x14, [x16]
    w.append(0xAA1003E2)                           # mov x2, x16

    lab["END"] = len(w)
    w.append(adrp(16, pc(), STUB_PAGE))
    w.append(ldr_x(17, 16, GOT_LO12))
    w.append(add_x(16, 16, GOT_LO12))
    w.append(b(pc(), STUB + 12))

    for k, (name, cond, rt, tbz_bit) in fix.items():
        to = base + 4 * lab[name]
        if tbz_bit is not None and rt is not None:
            w[k] = tbz_w(rt, tbz_bit, base + 4 * k, to)
        elif rt is not None:
            w[k] = cbz(rt, base + 4 * k, to)
        elif cond is None:
            w[k] = b(base + 4 * k, to)
        else:
            w[k] = bcond(base + 4 * k, to, cond)

    assert len(w) * 4 <= CAVE_SIZE, f"{len(w) * 4} > {CAVE_SIZE}"
    return w


def build_bkclamp_spec(raw: bytes) -> tuple[list[tuple], list[tuple]]:
    elf = ELFFile(io.BytesIO(raw))
    rela = elf.get_section_by_name(".rela.dyn")
    assert rela["sh_addr"] == rela["sh_offset"]
    for va in range(CAVE_START, CAVE_START + CAVE_SIZE, 24):
        r_info, r_add = struct.unpack_from("<Qq", raw, va + 8)
        assert (r_info & 0xFFFFFFFF) == 0x101 and r_add == 0, f"non-dead rela at {va:#x}"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    stub_dis = [(i.mnemonic, i.op_str) for i in md.disasm(raw[STUB:STUB + 16], STUB)]
    assert stub_dis == [
        ("adrp", f"x16, #{STUB_PAGE:#x}"),
        ("ldr", f"x17, [x16, #{GOT_LO12:#x}]"),
        ("add", f"x16, x16, #{GOT_LO12:#x}"),
        ("br", "x17"),
    ], stub_dis
    for rva in (THREAD_RET,) + WRAPPER_RETS:
        ins = list(md.disasm(raw[rva - 4:rva], rva - 4))[0]
        exp = STUB if rva == THREAD_RET else WRAPPER
        assert ins.mnemonic == "bl" and ins.op_str == f"#{exp:#x}", (hex(rva), ins)

    words = assemble_bkclamp_island(CAVE_START)
    island = struct.pack(f"<{len(words)}I", *words)
    patches = []
    for off in range(0, len(island), 16):
        chunk = island[off:off + 16]
        va = CAVE_START + off
        patches.append((f"ABK-cave-{off // 16}", va, raw[va:va + len(chunk)].hex(), chunk.hex(),
                        "Backup_write@PLT+8 clamp island", f"dead .rela.dyn ABS64 cave +{off:#x}"))
    hook_bytes = struct.pack("<I", b(HOOK_VA, CAVE_START))
    patches.append(("ABK-hook-plt8", HOOK_VA, raw[HOOK_VA:HOOK_VA + 4].hex(), hook_bytes.hex(),
                    "Backup_write@PLT+8", "add x16, x16, #0xc60 -> b aspect_bkclamp cave"))
    guards = [
        (0x00000000, 16, raw[0:16].hex(), "ELF64 header magic"),
        (STUB + 12, 4, raw[STUB + 12:STUB + 16].hex(), "Backup_write@PLT + 12 (br x17)"),
        (CAVE_START - 16, 16, raw[CAVE_START - 16:CAVE_START].hex(), "pre-guard before .rela.dyn cave"),
        (CAVE_START + CAVE_SIZE, 16, raw[CAVE_START + CAVE_SIZE:CAVE_START + CAVE_SIZE + 16].hex(), "post-guard after .rela.dyn cave"),
    ]
    return patches, guards


def build_aspect15_spec(raw: bytes) -> tuple[list[tuple], list[tuple]]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    patches = []
    guards = [(0x00000000, 16, raw[0:16].hex(), "ELF64 header magic")]

    # New instruction: ldrb w20, [x0, #0xd] (row[4] 4:3 ASP_obj live availability)
    new_ldrb = struct.pack("<I", 0x39403414)

    for idx in GATED_INDICES:
        rva = LEAF_RPTR + idx * ROW_STRIDE
        c13_va = rva + 0x2E
        c13_fo = va_to_foff(c13_va)
        assert raw[c13_fo:c13_fo + 2] == b"\x00\x00", hex(c13_va)
        patches.append((f"ASP-row-{idx}-c13", c13_va, "0000", "0100", f"menu_row[{idx}].c13",
                        f"row[{idx}] (val={idx}) c13 +0x2e: 0 -> 1 (.data.rel.ro)"))
        guards.append((c13_va - 16, 16, raw[c13_fo - 16:c13_fo].hex(), f"row[{idx}] c13 pre-guard"))
        guards.append((c13_va + 2, 16, raw[c13_fo + 2:c13_fo + 18].hex(), f"row[{idx}] c13 post-guard"))

        inh_fn = struct.unpack_from("<Q", raw, va_to_foff(rva + 0x80))[0]
        ldrb_va = inh_fn + 0x1C
        ins = list(md.disasm(raw[ldrb_va:ldrb_va + 4], ldrb_va))[0]
        assert ins.mnemonic == "ldrb" and ins.op_str.startswith("w20, [x0"), (hex(ldrb_va), ins)
        old_ldrb = raw[ldrb_va:ldrb_va + 4]
        assert old_ldrb != new_ldrb
        patches.append((f"ASP-row-{idx}-inh", ldrb_va, old_ldrb.hex(), new_ldrb.hex(), f"inh_{inh_fn:#x}",
                        f"row[{idx}] +0x80 inh: read [ASP_obj + #{9 + idx}] -> [ASP_obj + #0xd] (4:3 avail)"))
        guards.append((ldrb_va - 16, 16, raw[ldrb_va - 16:ldrb_va].hex(), f"row[{idx}] inh pre-guard"))
        guards.append((ldrb_va + 4, 16, raw[ldrb_va + 4:ldrb_va + 20].hex(), f"row[{idx}] inh post-guard"))

    return patches, guards


def emit_design(design_name: str, title: str, patches: list[tuple], guards: list[tuple], extra: dict) -> str:
    covered: set[int] = set()
    for pid, va, old_h, new_h, _, _ in patches:
        foff = va_to_foff(va)
        old_b, new_b = bytes.fromhex(old_h), bytes.fromhex(new_h)
        assert len(old_b) == len(new_b) and 1 <= len(old_b) <= 16 and old_b != new_b, pid
        for byte_off in range(foff, foff + len(old_b)):
            assert byte_off not in covered, f"overlapping patch at {byte_off:#x}"
            covered.add(byte_off)
    for va, ln, exp_h, note in guards:
        foff = va_to_foff(va)
        assert 1 <= ln <= 16 and len(bytes.fromhex(exp_h)) == ln, note
        for byte_off in range(foff, foff + ln):
            assert byte_off not in covered, f"guard {note} overlaps patch at {byte_off:#x}"

    design = {
        "schema_version": 1,
        "design": design_name,
        "build": "a6700_200",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "title": title,
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "persistent_writes": False,
        **extra,
        "target_library": "appFw.so",
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code" if va < SEG1_VA_START else "data.rel.ro",
                "function": fn,
                "file_off": f"0x{va_to_foff(va):x}",
                "va": f"0x{va:x}",
                "len": len(bytes.fromhex(old_h)),
                "old": old_h,
                "new": new_h,
                "code": va < SEG1_VA_START,
                "note": note,
            }
            for pid, va, old_h, new_h, fn, note in patches
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{va_to_foff(va):x}",
                "va": f"0x{va:x}",
                "len": ln,
                "expected": exp_h,
                "note": note,
            }
            for va, ln, exp_h, note in guards
        ],
    }
    txt = json.dumps(design, indent=1) + "\n"
    (DESIGNS / f"{design_name}.json").write_text(txt, encoding="utf8")
    (HERE / f"{design_name}.json").write_text(txt, encoding="utf8")
    build_id = hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    s0_entries = [
        f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_h))}, {{ 0 }} }}, /* guard: {note} */"
        for va, ln, exp_h, note in guards if va < SEG1_VA_START
    ] + [
        f"    {{ 0x{va:x}, {len(bytes.fromhex(old_h))}, 1, {fmt_c_bytes(bytes.fromhex(old_h))}, {fmt_c_bytes(bytes.fromhex(new_h))} }}, /* {pid} */"
        for pid, va, old_h, new_h, _, _ in patches if va < SEG1_VA_START
    ]
    ds_items = [
        (va, ln, 0, exp_h, "00" * ln, f"guard: {note}")
        for va, ln, exp_h, note in guards if va >= SEG1_VA_START
    ] + [
        (va, len(bytes.fromhex(old_h)), 1, old_h, new_h, pid)
        for pid, va, old_h, new_h, _, _ in patches if va >= SEG1_VA_START
    ]
    ds_entries = [
        f"    {{ 0x{va:x}, {ln}, {kind}, {fmt_c_bytes(bytes.fromhex(old_h))}, {fmt_c_bytes(bytes.fromhex(new_h))} }}, /* {note} */"
        for va, ln, kind, old_h, new_h, note in ds_items
    ]
    ds_foffs = [f"    0x{va_to_foff(va):x}, /* 0x{va:x} */" for va, *_ in ds_items]
    pb_max = max(64, len(s0_entries) + 8, len(ds_entries) + 8)
    hdr = "\n".join([
        "/* Generated by contrib/a6700/aspect_markers/build_aspect_markers_a6700.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (A6700, firmware 2.00). */",
        f'#define PB_DESIGN "{design_name}"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        f"#define PB_N_DS {len(ds_entries)}",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"#define PB_MAX {pb_max}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        *(
            ["static const struct pb_site pb_ds[PB_N_DS] = {", *ds_entries, "};",
             "static const u32 pb_ds_foff[PB_N_DS] = {", *ds_foffs, "};"]
            if ds_entries else
            ["static const struct pb_site pb_ds[1] = { { 0 } };", "static const u32 pb_ds_foff[1] = { 0 };"]
        ),
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    (HERE / f"expected_pb_{design_name}.h").write_text(hdr, encoding="utf8")
    return build_id


def compile_libs(design_name: str, prefix: str, build_id: str) -> None:
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = S3 / f"libJit_a6700_{prefix}{lvl}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                f'-DPB_H="expected_pb_{design_name}.h"',
                f'-DPB_BUILD_ID="{build_id}"',
                "-I", str(HERE),
                str(PB_C),
                "-o", str(out_so),
            ],
            check=True,
        )
        sz = out_so.stat().st_size
        assert sz <= 65520, f"{out_so} exceeds 65520 B: {sz}"
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{prefix}{lvl} size={sz} sha={sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build aspect_bkclamp_a6700_v1 and aspect15_a6700_v1.")
    ap.add_argument("--appfw", type=Path, required=True, help="path to unpacked A6700 2.00 appFw.so")
    ap.add_argument("--compile", action="store_true")
    args = ap.parse_args()

    raw = args.appfw.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: {sha} != {APPFW_SHA256}")

    bk_patches, bk_guards = build_bkclamp_spec(raw)
    asp_patches, asp_guards = build_aspect15_spec(raw)

    bid_ab = emit_design(
        "aspect_bkclamp_a6700_v1",
        "Backup_write@PLT+8 safety clamp for Aspect Markers (0x02CF0323/0x02CF0324 mask 0x590E & >=15 -> 0, volatile RAM)",
        bk_patches, bk_guards,
        {
            "bkids": [hex(BKID_CENTER), hex(BKID_MR_CENTER)],
            "unstock_mask": hex(UNSTOCK_MASK),
            "rx_cave": f"0x{CAVE_START:x}..0x{CAVE_START + CAVE_SIZE:x}",
            "rw_slots": [f"0x{SLOT_PAGE + SLOT_WRK:x}", f"0x{SLOT_PAGE + SLOT_THR:x}"],
        },
    )
    bid_as = emit_design(
        "aspect15_a6700_v1",
        "Unlock all 14 Aspect Marker ratios (7 gated values 1,2,3,8,11,12,14) in appFw.so RAM; Variable Shutter already stock",
        asp_patches, asp_guards,
        {
            "stock_parity_note": (
                "A6700 2.00 defines 15 Aspect Marker options (val=0..14; 16:9 val=15 is absent from firmware). "
                "Variable Shutter (HIGH_RES_SS) is already 100% enabled in stock A6700 2.00 firmware."
            ),
        },
    )
    print(f"aspect_bkclamp_a6700_v1 build_id={bid_ab}")
    print(f"aspect15_a6700_v1 build_id={bid_as}")
    if args.compile:
        compile_libs("aspect_bkclamp_a6700_v1", "AB", bid_ab)
        compile_libs("aspect15_a6700_v1", "AS", bid_as)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
