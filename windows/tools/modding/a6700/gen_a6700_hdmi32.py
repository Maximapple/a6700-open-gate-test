"""Generate verified 4-byte-aligned A6700 (ILCE-6700) 2.00 HDMI 3:2 & Cinema OSD designs (offline-emulated only).

Outputs:
  - windows/tools/modding/designs/hdmi32_a6700_v1.json (J43 check, J44 apply, J45 putback)
  - windows/tools/modding/designs/hdmi32_pro_a6700_v1.json (O46 check, O47 apply, O48 putback)
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_hdmi32_a6700_v1.h
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_hdmi32_pro_a6700_v1.h

Status: OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only.
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

CP_BASE = 0x108000
CP_SHA256 = "61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559"
# sensor control (0x17fad98) + 0x534: current drive mode ID (0x820, 0x880, 0x890, 0x8c0, 0x8d0, etc.)
DRV_GLOBAL = 0x017FB2CC
# Strictly inside executable .text dead-zero tail 0xC12D68..0xC13000 (< .rodata),
# leaving >= 0xC12E40 free for desqueeze_af and >= 0xC12F30 free for ddxbase.
PRO_PRE_GUARD = 0x00C12D68
PRO_CAVE_WINDOW = (0x00C12D78, 0x00C12E60)

REPO = Path(__file__).resolve().parents[4]
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
HELPER_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper"
MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def default_cpapp() -> Path:
    for var in ("A6700_CPAPP_B", "A6700_CPAPP"):
        env = os.environ.get(var)
        if env:
            return Path(env)
    fw_dir = os.environ.get("A6700_FW_DIR")
    if fw_dir:
        for rel in ("nflasha8_unpacked/cpapp-b.bin", "nflasha8/cpapp-b.bin", "cpapp-b.bin"):
            cand = Path(fw_dir) / rel
            if cand.is_file():
                return cand
    p1 = REPO / "windows/work/extracted/a6700_200/0700_part_image/dev/nflasha8/cpapp-b.bin"
    if p1.is_file():
        return p1
    return REPO / "windows/work/extracted/a6700_200/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin"


def find_zig_cc():
    r = subprocess.run([sys.executable, "-c", "import ziglang"], capture_output=True)
    if r.returncode == 0:
        return [sys.executable, "-m", "ziglang", "cc"]
    for name in ("python-zig", "zig"):
        exe = shutil.which(name)
        if exe:
            return [exe, "cc"]
    raise RuntimeError("No zig compiler found")


def hx(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}" for x in b)


def disasm_list(code: bytes, addr: int):
    return [(i.address, i.bytes, i.mnemonic, i.op_str) for i in MD.disasm(code, addr)]


def assert_disasm_full(code: bytes, addr: int, expected_mnemonics=None):
    insns = disasm_list(code, addr)
    covered = sum(len(b) for _, b, _, _ in insns)
    assert covered == len(code), f"disassembly incomplete at {addr:#x}: {covered}/{len(code)}"
    if expected_mnemonics is not None:
        got = [f"{m} {o}".strip() for _, _, m, o in insns]
        assert got == expected_mnemonics, f"at {addr:#x}: got {got}, expected {expected_mnemonics}"
    return insns


def encode_thumb_b(pc_addr: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -2048 <= diff <= 2046, f"b out of range: {pc_addr:#x} -> {target:#x}"
    return struct.pack("<H", 0xE000 | ((diff >> 1) & 0x7FF))


def encode_thumb_bcc(pc_addr: int, cond: int, target: int) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -256 <= diff <= 254, f"bcc out of range: {pc_addr:#x} -> {target:#x}"
    return struct.pack("<H", 0xD000 | (cond << 8) | ((diff >> 1) & 0xFF))


def encode_thumb2_branch(pc_addr: int, target: int, link: bool) -> bytes:
    diff = target - (pc_addr + 4)
    assert diff % 2 == 0 and -(1 << 24) <= diff < (1 << 24), f"b/bl out of range: {pc_addr:#x} -> {target:#x}"
    s = (diff >> 24) & 1
    i1 = (diff >> 23) & 1
    i2 = (diff >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (diff >> 12) & 0x3FF
    imm11 = (diff >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def encode_thumb2_b_w(pc_addr: int, target: int) -> bytes:
    return encode_thumb2_branch(pc_addr, target, link=False)


def encode_thumb2_bl(pc_addr: int, target: int) -> bytes:
    return encode_thumb2_branch(pc_addr, target, link=True)


def check_no_straddling_32bit(code: bytes, base_addr: int):
    for addr, b, mnem, op in disasm_list(code, base_addr):
        if len(b) == 4:
            assert addr % 4 == 0, f"32-bit Thumb-2 '{mnem} {op}' at {addr:#x} crosses 4-byte boundary"


def _read_cstr(blob: bytes, start: int) -> str:
    end = blob.find(b"\x00", start)
    assert end >= start and end - start < 256, f"unterminated cstr at {start:#x}"
    return blob[start:end].decode("ascii", "ignore")


def assemble_thumb2(zig_cc, asm_src: str, base_addr: int, syms: dict) -> tuple:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        s_path = td_p / "cave.S"
        ld_path = td_p / "cave.ld"
        elf_path = td_p / "cave.elf"
        s_path.write_text(asm_src, encoding="ascii")
        ld_lines = [f"{k} = {v:#x};" for k, v in syms.items()]
        ld_lines.append(f"SECTIONS {{ . = {base_addr:#x}; .text : {{ *(.text*) }} }}")
        ld_path.write_text("\n".join(ld_lines) + "\n", encoding="ascii")
        subprocess.run(
            zig_cc
            + [
                "-target",
                "arm-linux-gnueabihf",
                "-mthumb",
                "-mcpu=cortex_a9",
                "-nostdlib",
                f"-Wl,-T,{ld_path}",
                "-Wl,-e,0",
                str(s_path),
                "-o",
                str(elf_path),
            ],
            check=True,
        )
        elf = elf_path.read_bytes()

    e_shoff = struct.unpack_from("<I", elf, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 46)
    shdrs = [struct.unpack_from("<10I", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]
    text_bytes = symtab = strtab_off = None
    for sh in shdrs:
        name = _read_cstr(elf, shstr_off + sh[0])
        if name == ".text":
            assert sh[3] == base_addr
            text_bytes = elf[sh[4] : sh[4] + sh[5]]
        elif sh[1] == 2:
            symtab = sh
        elif name == ".strtab":
            strtab_off = sh[4]
    assert text_bytes is not None and symtab is not None and strtab_off is not None
    sym_map = {}
    for off in range(0, symtab[5], symtab[9]):
        st_name, st_value = struct.unpack_from("<II", elf, symtab[4] + off)
        if st_name:
            sym_map[_read_cstr(elf, strtab_off + st_name)] = st_value
    return text_bytes, sym_map


def build_hdmi32_a6700_v1(img: bytes):
    """Build 4B-aligned sites and guards for hdmi32_a6700_v1 (zero overlap with lcdfill_a6700_v2 S16/S17)."""
    rd = lambda a, n: img[a - CP_BASE : a - CP_BASE + n]

    # 1. picture_ratio (0x1f6170): 0x1f61e4..0x1f61fc (6 aligned 4B words).
    #    Keep 0x1f61e4 `2dd2` (bhs #0x1f6242) untouched; patch 0x1f61e6..0x1f61fc.
    #    Disjoint from lcdfill_a6700_v2 (0x1f5f9c, 0xe99e68/6c, 0xe99ec8/cc).
    stock_pict = rd(0x1F61E4, 24)
    assert_disasm_full(
        stock_pict,
        0x1F61E4,
        [
            "bhs #0x1f6242",
            "movs r0, #0",
            "strh.w r1, [ip, #4]",
            "b #0x1f624a",
            "movs r0, #0",
            "strh.w r0, [ip]",
            "strh.w r0, [ip, #2]",
            "lsrs r0, r1, #0x10",
            "b #0x1f6238",
        ],
    )
    assert_disasm_full(rd(0x1F6178, 4), 0x1F6178, ["cmp r3, #5", "bhi #0x1f61ee"])
    assert_disasm_full(rd(0x1F61C4, 4), 0x1F61C4, ["cmp r3, #2", "bne #0x1f61ee"])
    assert_disasm_full(
        rd(0x1F622E, 18),
        0x1F622E,
        ["movs r2, #0", "strh.w r2, [ip]", "strh.w r2, [ip, #2]", "strh.w r1, [ip, #4]", "strh.w r0, [ip, #6]"],
    )

    new_pict = (
        stock_pict[:2]
        + bytes.fromhex("080c")
        + encode_thumb_b(0x1F61E8, 0x1F622E)
        + bytes.fromhex("0320")
        + encode_thumb_b(0x1F61EC, 0x1F61C8)
        + bytes.fromhex("022a")
        + encode_thumb_bcc(0x1F61F0, 1, 0x1F61E6)
        + bytes.fromhex("002b")
        + bytes.fromhex("4ff0020e")
        + encode_thumb_bcc(0x1F61F8, 0, 0x1F61EA)
        + encode_thumb_b(0x1F61FA, 0x1F61E6)
    )
    assert len(new_pict) == 24
    assert_disasm_full(
        new_pict,
        0x1F61E4,
        [
            "bhs #0x1f6242",
            "lsrs r0, r1, #0x10",
            "b #0x1f622e",
            "movs r0, #3",
            "b #0x1f61c8",
            "cmp r2, #2",
            "bne #0x1f61e6",
            "cmp r3, #0",
            "mov.w lr, #2",
            "beq #0x1f61ea",
            "b #0x1f61e6",
        ],
    )
    check_no_straddling_32bit(new_pict, 0x1F61E4)
    # Two-phase chained write at 0x1f61e8 and 0x1f61ec so every intermediate state is valid:
    # Phase 1 replaces stock `strh.w r1, [ip, #4]` at 0x1f61e8 (which would write x=1080 after 0x1f61e4 writes lsrs r0,r1,#16)
    # with `lsrs r0, r1, #0x10; b #0x1f622e` (cleanly writes full 0,0,w,h via 0x1f622e) BEFORE 0x1f61e4 runs.
    # Phase 1 guard at 0x1f61ec (`b #0x1f624a; b #0x1f61e6`) isolates 0x1f61f0..0x1f61fc while those words are patched.
    # Phase 2 arms 0x1f61e8 with final `b #0x1f622e; movs r0, #3` and atomically commits 0x1f61ec (`b #0x1f61c8; cmp r2, #2`).
    phase1_0x1f61e8 = bytes.fromhex("080c") + encode_thumb_b(0x1F61EA, 0x1F622E)
    assert_disasm_full(phase1_0x1f61e8, 0x1F61E8, ["lsrs r0, r1, #0x10", "b #0x1f622e"])
    phase1_0x1f61ec = stock_pict[8:10] + encode_thumb_b(0x1F61EE, 0x1F61E6)
    assert_disasm_full(phase1_0x1f61ec, 0x1F61EC, ["b #0x1f624a", "b #0x1f61e6"])
    pict_entries = [
        (0x1F61E8, stock_pict[4:8], phase1_0x1f61e8, "phase-1 safe fallback (full frame via 0x1f622e) before 0x1f61e4"),
        (0x1F61E4, stock_pict[0:4], new_pict[0:4], "picture_ratio 3:2 HDMI pillarbox word"),
        (0x1F61EC, stock_pict[8:12], phase1_0x1f61ec, "phase-1 guard (0x1f61ee -> 0x1f61e6 full frame) isolating 0x1f61f0..0x1f61fc"),
        (0x1F61F8, stock_pict[20:24], new_pict[20:24], "picture_ratio 3:2 HDMI pillarbox word"),
        (0x1F61F4, stock_pict[16:20], new_pict[16:20], "picture_ratio 3:2 HDMI pillarbox word"),
        (0x1F61F0, stock_pict[12:16], new_pict[12:16], "picture_ratio 3:2 HDMI pillarbox word"),
        (0x1F61E8, phase1_0x1f61e8, new_pict[4:8], "phase-2 arm (b #0x1f622e; movs r0, #3) before atomic commit"),
        (0x1F61EC, phase1_0x1f61ec, new_pict[8:12], "phase-2 commit (b #0x1f61c8; cmp r2, #2)"),
    ]

    # 2. hdmi_desqueeze_ratio (0x1f6564) — A6700 supports 1.3x (r0==1) and 2.0x (r0==2):
    #    2.0x (code 2): 0x1f6584..0x1f658c (3/8 -> 1/3 for 3:2 x 2.0x = 3:1 whole frame)
    stock_hd20 = rd(0x1F6584, 8)
    assert_disasm_full(stock_hd20, 0x1F6584, ["bne #0x1f6628", "movs r4, #3", "movs r5, #8", "b #0x1f65c8"])
    new_hd20 = stock_hd20[:2] + bytes.fromhex("01240325") + stock_hd20[6:8]
    assert_disasm_full(new_hd20, 0x1F6584, ["bne #0x1f6628", "movs r4, #1", "movs r5, #3", "b #0x1f65c8"])

    #    1.3x (code 1): 0x1f6598..0x1f65a0 (45/104 -> 20/39; keep trailing `dfe8` halfword of `tbb [pc, r0]`)
    stock_hd13a = rd(0x1F6598, 8)
    assert_disasm_full(stock_hd13a[:-2], 0x1F6598, ["bhi #0x1f65aa", "movs r4, #0x2d", "movs r5, #0x68"])
    assert_disasm_full(rd(0x1F659E, 4), 0x1F659E, ["tbb [pc, r0]"])
    new_hd13a = stock_hd13a[:2] + bytes.fromhex("14242725") + stock_hd13a[6:8]
    assert_disasm_full(new_hd13a[:-2], 0x1F6598, ["bhi #0x1f65aa", "movs r4, #0x14", "movs r5, #0x27"])

    #    1.3x alternate path: 0x1f662c..0x1f6634 (45/104 -> 20/39; keep leading `f0bd` pop epilogue)
    stock_hd13b = rd(0x1F662C, 8)
    assert_disasm_full(stock_hd13b, 0x1F662C, ["pop {r4, r5, r6, r7, pc}", "movs r4, #0x2d", "movs r5, #0x68", "b #0x1f65c8"])
    new_hd13b = stock_hd13b[:2] + bytes.fromhex("14242725") + stock_hd13b[6:8]
    assert_disasm_full(new_hd13b, 0x1F662C, ["pop {r4, r5, r6, r7, pc}", "movs r4, #0x14", "movs r5, #0x27", "b #0x1f65c8"])

    # 3. Disable 2.0x 4:3 centre crop cleanly on HDMI path (0x6bbf54 % 4 == 0, r6 == 1 HDMI):
    stock_crop = rd(0x6BBF54, 4)
    assert_disasm_full(rd(0x6BBF4E, 6), 0x6BBF4E, ["cmp r6, #1", "bne #0x6bbf86", "cmp r0, #2"])
    assert_disasm_full(stock_crop, 0x6BBF54, ["bne #0x6bc052", "ldrb r0, [r4, #0x1e]"])
    new_crop = encode_thumb_b(0x6BBF54, 0x6BC052) + stock_crop[2:]
    assert_disasm_full(new_crop, 0x6BBF54, ["b #0x6bc052", "ldrb r0, [r4, #0x1e]"])

    sites = []
    for base, stock_b, new_b, label in (
        (0x1F6584, stock_hd20, new_hd20, "hdmi_desqueeze_ratio 2.0x (code 2): 3/8 -> 1/3 (3:1 whole frame)"),
        (0x1F6598, stock_hd13a, new_hd13a, "hdmi_desqueeze_ratio 1.3x (code 1): 45/104 -> 20/39"),
        (0x1F662C, stock_hd13b, new_hd13b, "hdmi_desqueeze_ratio 1.3x alt path: 45/104 -> 20/39"),
        (0x6BBF54, stock_crop, new_crop, "desqueeze 2.0x 4:3 HDMI centre crop disabled (0x6bbf54 bne->b)"),
    ):
        for off in range(0, len(stock_b), 4):
            a = base + off
            sites.append({
                "ram_address": hex(a),
                "old": stock_b[off : off + 4].hex(),
                "new": new_b[off : off + 4].hex(),
                "note": f"{label} @ {a:#x}",
            })
    for a, old_b, new_b, label in pict_entries:
        sites.append({
            "ram_address": hex(a),
            "old": old_b.hex(),
            "new": new_b.hex(),
            "note": f"{label} @ {a:#x} (4B aligned)",
        })

    guard_specs = [
        (0x1F61D4, 16, "picture_ratio rounding before 0x1f61e4"),
        (0x1F61FC, 16, "picture_ratio panel aspect 16:9/3:2 after 0x1f61f8"),
        (0x1F6574, 16, "hdmi_desqueeze_ratio dispatch before 0x1f6584"),
        (0x1F658C, 12, "hdmi_desqueeze_ratio 1.3x lookup before 0x1f6598"),
        (0x1F65A0, 16, "hdmi_desqueeze_ratio tbb table after 0x1f659c"),
        (0x1F661C, 16, "hdmi_desqueeze_ratio centering epilogue before 0x1f662c"),
        (0x6BBF44, 16, "desqueeze 2.0x crop HDMI check immediately before 0x6bbf54"),
        (0x6BBF58, 12, "desqueeze 2.0x crop body immediately after 0x6bbf54"),
    ]
    guards = [{"ram_address": hex(a), "bytes": rd(a, n).hex(), "note": note} for a, n, note in guard_specs]

    return {
        "schema_version": 1,
        "design": "hdmi32_a6700_v1",
        "build": "a6700_200",
        "kind": "ram_words",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "title": "Clean 3:2 pillarboxed HDMI (1620x1080 / 3240x2160) & uncropped 3:2 anamorphic HDMI de-squeeze (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "windows/tools/modding/a6700/gen_a6700_hdmi32.py",
        "persistent_writes": False,
        "ordered": True,
        "compatible_with": [
            "ogsq_a6700_v1",
            "ogsq32_a6700_v1",
            "outsz2560_a6700_v1",
            "ogfile2560_hs_s_a6700_v1",
            "ogfile2560_hs_s_a6700_v2",
            "ogfile2560_full_a6700_v1",
            "lcdfill_a6700_v2",
            "ddxbase_a6700_v1",
            "hdmi32_pro_a6700_v1",
            "desqueeze_af_a6700_v1",
        ],
        "summary": {
            "sites": len(sites),
            "bytes": len(sites) * 4,
            "guards": len(guards),
            "all_words_4byte_aligned": True,
            "zero_torn_thumb2_halfwords": True,
        },
        "sites": sites,
        "guards": guards,
    }


def build_hdmi32_pro_a6700_v1(img: bytes, zig_cc):
    """Build 4B-aligned cave + hooks for hdmi32_pro_a6700_v1 (Cinema OSD on HDMI)."""
    rd = lambda a, n: img[a - CP_BASE : a - CP_BASE + n]
    cave_addr = PRO_CAVE_WINDOW[0]
    drv_lo = DRV_GLOBAL & 0xFFFF
    drv_hi = (DRV_GLOBAL >> 16) & 0xFFFF

    syms_in = {
        "fn_is_dsq": 0x6CED2E + 1,
        "ret_vdf_dsq": 0x1F641A + 1,
        "ret_vdf_stock": 0x1F6390 + 1,
        "ret_vdf_end": 0x1F6440 + 1,
    }
    asm = f"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* pillarbox_rect_3x2(u16 *rect = r0): enforce 3:2 aspect inside rect {{x, y, w, h}} without upscaling */
.global pillarbox_rect_3x2
.thumb_func
pillarbox_rect_3x2:
    ldrh r1, [r0, #4]
    ldrh r2, [r0, #6]
    cbz r1, 9f
    cbz r2, 9f
    lsls r3, r1, #1
    add.w ip, r2, r2, lsl #1
    cmp r3, ip
    beq 9f
    bhi 1f
    movw ip, #0xaaab
    movt ip, #0xaaaa
    umull ip, r3, r3, ip
    lsrs r3, r3, #1
    bic r3, r3, #1
    subs.w ip, r2, r3
    ldrh r2, [r0, #2]
    add.w r2, r2, ip, lsr #1
    bic r2, r2, #1
    strh r2, [r0, #2]
    strh r3, [r0, #6]
9:
    bx lr
1:
    lsrs.w r3, ip, #1
    bic r3, r3, #3
    subs.w ip, r1, r3
    ldrh r1, [r0]
    add.w r1, r1, ip, lsr #1
    bic r1, r1, #1
    strh r1, [r0]
    strh r3, [r0, #4]
    bx lr

/* should_apply_3x2() -> r0 in {{0, 1}}: checks *(u8*)0x1f61ea == 0x03 (hdmi32_a6700_v1; stock 0x04), else open-gate drive mode */
.global should_apply_3x2
.thumb_func
should_apply_3x2:
    movw r0, #0x61ea
    movt r0, #0x001f
    ldrb r0, [r0]
    cmp r0, #3
    beq 2f
    movw r0, #{drv_lo:#x}
    movt r0, #{drv_hi:#x}
    ldrh r0, [r0]
    ubfx r0, r0, #0, #13
    cmp.w r0, #0x820
    beq 2f
    bic r0, r0, #0x50
    cmp.w r0, #0x880
    beq 2f
    movs r0, #0
    bx lr
2:
    movs r0, #1
    bx lr

/* Hook 1 @ 0x1f638c (cmp r0, #0; bne #0x1f6440, r0 == *(u16*)(orig_sp + 0x40)): HDMI VDF OSD rect at orig_sp + 0x48 */
.global h1_vdf_osd
.thumb_func
h1_vdf_osd:
    push {{r0, r1, r2, r3, lr}}
    cbnz r0, 2f
    bl should_apply_3x2
    cbz r0, 3f
    mov r0, sl
    bl fn_is_dsq
    cmp r0, #1
    beq 1f
    add r0, sp, #0x5c
    bl pillarbox_rect_3x2
2:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_end
1:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_dsq
3:
    pop.w {{r0, r1, r2, r3, lr}}
    b.w ret_vdf_stock

/* Hook 2 @ 0x6ba26c (mov r0, r4; blx r2): chunk 0x17 HDMI OSD rect preservation; [orig_sp + 0x20] = panel_aspect */
.global h2_chunk17_osd
.thumb_func
h2_chunk17_osd:
    push {{r1, r2, r3, lr}}
    ldr r0, [sp, #0x30]
    cmp r0, #2
    bne 1f
    bl should_apply_3x2
    cbz r0, 1f
    mov r0, r4
    bl fn_is_dsq
    cmp r0, #1
    beq 1f
    ldr r0, [sp]
    bl pillarbox_rect_3x2
1:
    pop {{r1, r2, r3, lr}}
    mov r0, r4
    bx r2
.balign 4
"""
    cave, syms = assemble_thumb2(zig_cc, asm, cave_addr, syms_in)
    assert len(cave) % 4 == 0
    assert cave_addr + len(cave) <= PRO_CAVE_WINDOW[1], f"cave overflow: {cave_addr + len(cave):#x} > {PRO_CAVE_WINDOW[1]:#x}"
    assert rd(PRO_PRE_GUARD, 16 + len(cave) + 16) == b"\x00" * (16 + len(cave) + 16), "cave region not dead zeros"
    assert_disasm_full(cave, cave_addr)

    old_h1 = rd(0x1F638C, 4)
    assert_disasm_full(old_h1, 0x1F638C, ["cmp r0, #0", "bne #0x1f6440"])
    new_h1 = encode_thumb2_b_w(0x1F638C, syms["h1_vdf_osd"] & ~1)
    assert_disasm_full(new_h1, 0x1F638C, [f"b.w #{syms['h1_vdf_osd'] & ~1:#x}"])

    old_h2 = rd(0x6BA26C, 4)
    assert_disasm_full(old_h2, 0x6BA26C, ["mov r0, r4", "blx r2"])
    new_h2 = encode_thumb2_bl(0x6BA26C, syms["h2_chunk17_osd"] & ~1)
    assert_disasm_full(new_h2, 0x6BA26C, [f"bl #{syms['h2_chunk17_osd'] & ~1:#x}"])

    assert_disasm_full(rd(0x6CED2E, 10), 0x6CED2E, ["push {r4, r5, r6, r7, lr}", "add r7, sp, #0xc", "str fp, [sp, #-0x4]!", "sub sp, #8"])
    assert_disasm_full(rd(0x1F641A, 6), 0x1F641A, ["mov r0, sl", "bl #0x6ced2e"])
    assert_disasm_full(rd(0x1F6440, 10), 0x1F6440, ["ldr.w r0, [sl]", "movs r1, #1", "ldr.w r2, [r0, #0x4dc]"])

    sites = [
        {
            "ram_address": hex(cave_addr + off),
            "old": "00000000",
            "new": cave[off : off + 4].hex(),
            "note": f"hdmi32_pro_a6700_v1 cave word +{off:#x}",
        }
        for off in range(0, len(cave), 4)
    ]
    sites.append({"ram_address": "0x6ba26c", "old": old_h2.hex(), "new": new_h2.hex(), "note": "Hook 2 chunk 0x17: preserve 3:2 HDMI OSD rect when panel_aspect==2 & !dsq"})
    sites.append({"ram_address": "0x1f638c", "old": old_h1.hex(), "new": new_h1.hex(), "note": "Hook 1 VDF HDMI OSD: preserve 3:2 rect when !dsq, else allow de-squeeze"})

    guard_specs = [
        (PRO_PRE_GUARD, "zero guard immediately before pro cave"),
        (cave_addr + len(cave), "zero guard immediately after pro cave (disjoint from desqueeze_af & ddxbase)"),
        (0x1F637C, "VDF HDMI OSD cmp sb,#4 & ldrh [sp,#0x40] before 0x1f638c hook"),
        (0x1F6390, "VDF HDMI OSD ratio lookup after 0x1f638c hook"),
        (0x6BA11C, "chunk 0x17 panel_aspect store [sp, #0x20] + vtable+0x468"),
        (0x6BA25C, "chunk 0x17 osd even-align before 0x6ba26c hook"),
        (0x6BA270, "chunk 0x17 post-call register loads after 0x6ba26c hook"),
        (0x6CED2E, "is_desqueeze_enabled entry called by pro cave"),
    ]
    guards = [{"ram_address": hex(a), "bytes": rd(a, 16).hex(), "note": note} for a, note in guard_specs]

    return {
        "schema_version": 1,
        "design": "hdmi32_pro_a6700_v1",
        "build": "a6700_200",
        "kind": "ram_words",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "title": "HDMI Cinema OSD / VDF & chunk 0x17 3:2 OSD rect preservation (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "windows/tools/modding/a6700/gen_a6700_hdmi32.py",
        "persistent_writes": False,
        "ordered": True,
        "compatible_with": [
            "ogsq_a6700_v1",
            "ogsq32_a6700_v1",
            "outsz2560_a6700_v1",
            "ogfile2560_hs_s_a6700_v1",
            "ogfile2560_hs_s_a6700_v2",
            "ogfile2560_full_a6700_v1",
            "lcdfill_a6700_v2",
            "ddxbase_a6700_v1",
            "hdmi32_a6700_v1",
            "desqueeze_af_a6700_v1",
        ],
        "summary": {
            "sites": len(sites),
            "bytes": len(sites) * 4,
            "guards": len(guards),
            "cave_range": [hex(cave_addr), hex(cave_addr + len(cave))],
            "cave_bytes": len(cave),
            "hook_1_vdf": "0x1f638c",
            "hook_2_chunk17": "0x6ba26c",
        },
        "sites": sites,
        "guards": guards,
    }


def write_expected_header(design: dict, out_path: Path):
    name = design["design"]
    sites = design["sites"]
    guards = design["guards"]
    lines = [
        f"/* Auto-generated by {design['generated_by']} for {name}. DO NOT EDIT. */",
        f"/* Status: {design['status']} */",
        "",
        f'#define WORDS_DESIGN "{name}"',
        "#define WORDS_ORDERED 1",
        "",
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "",
        "static const struct ram_word ram_words[] = {",
    ]
    first_val, seen_tail = {}, {}
    for s in sites:
        a = int(s["ram_address"], 16)
        old_b = bytes.fromhex(s["old"])
        new_b = bytes.fromhex(s["new"])
        assert a % 4 == 0 and len(old_b) == 4 and len(new_b) == 4 and old_b != new_b
        if a in seen_tail:
            assert old_b == seen_tail[a], f"broken chain at {a:#x}: expected old={seen_tail[a].hex()}, got {old_b.hex()}"
        else:
            first_val[a] = old_b
        seen_tail[a] = new_b
        lines.append(f"    {{ 0x{a:08x}U, {{ {hx(old_b)} }}, {{ {hx(new_b)} }} }}, /* {s['note']} */")
    assert all(first_val[a] != seen_tail[a] for a in first_val), "chained writes cancel out"
    lines += ["};", "", "static const struct ram_guard ram_guards[] = {"]
    for g in guards:
        a = int(g["ram_address"], 16)
        gb = bytes.fromhex(g["bytes"])
        assert len(gb) <= 16
        pad = gb + b"\x00" * (16 - len(gb))
        lines.append(f"    {{ 0x{a:08x}U, {len(gb)}U, {{ {hx(pad)} }} }}, /* {g['note']} */")
    lines += ["};", ""]
    out_path.write_text("\n".join(lines), encoding="utf8")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", type=Path, default=default_cpapp())
    a = ap.parse_args()

    img = a.cpapp.read_bytes()
    assert hashlib.sha256(img).hexdigest() == CP_SHA256, f"cpapp-b.bin sha256 mismatch: {a.cpapp}"
    zig_cc = find_zig_cc()

    DESIGNS_DIR.mkdir(parents=True, exist_ok=True)
    for design in (build_hdmi32_a6700_v1(img), build_hdmi32_pro_a6700_v1(img, zig_cc)):
        out_json = DESIGNS_DIR / f"{design['design']}.json"
        out_h = HELPER_DIR / f"expected_words_{design['design']}.h"
        out_json.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")
        write_expected_header(design, out_h)
        print(f"Wrote {out_json} ({design['summary']['sites']} sites, {design['summary']['guards']} guards) and {out_h}")


if __name__ == "__main__":
    main()
