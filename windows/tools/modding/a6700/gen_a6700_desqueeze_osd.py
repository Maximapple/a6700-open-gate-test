"""Generate verified 4-byte-aligned A6700 (ILCE-6700) 2.00 De-Squeeze AF & Tracking Box Fix (offline-emulated only).

Outputs:
  - windows/tools/modding/designs/desqueeze_af_a6700_v1.json (U49 check, U50 apply, U51 putback)
  - windows/tools/camera_tests/CT6_memory_read_check/helper/expected_words_desqueeze_af_a6700_v1.h

Why anamorphic_17_18x is NOT included for A6700 (2.00):
  A6700 2.00 firmware only exposes 3 de-squeeze menu values in appFw.so
  (EXTERN_VAL_DE_SQUEEZE_DISP_OFF_1_0X=0, _1_3X=1, _2_0X=2) and cpapp-b.bin's
  desqueeze_ratio (0x6ba392) / hdmi_desqueeze_ratio (0x1f6564) only handle codes 1 and 2,
  with no 1.5x/1.6x/2.0x table entries or spare UI enum slots for 1.7x/1.8x.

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

# Strictly inside executable .text dead-zero tail (< 0xC13000 .rodata),
# strictly after hdmi32_pro (<= 0xC12E5C + 16B post-guard 0xC12E6C) and strictly before ddxbase (>= 0xC12F30).
D_PRE_GUARD_VA = 0x00C12E5C
D_CODE_VA = 0x00C12E6C
D_LIMIT = 0x00C12F20

AF_ENTRY_VA = 0x0012854C
AF_INLINE_VA = 0x00128550
AF_INLINE_LIMIT = 0x001285F4  # leaves >= 16B untouched before 0x128606 exit
AF_EXIT_VA = 0x00128606

TRK_ENTRY_VA = 0x001293BC
TRK_INLINE_VA = 0x001293C0
TRK_INLINE_LIMIT = 0x00129466  # leaves >= 16B untouched before 0x129478 exit
TRK_EXIT_VA = 0x00129478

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


def read_cp(cp: bytes, va: int, n: int) -> bytes:
    off = va - CP_BASE
    assert 0 <= off and off + n <= len(cp)
    return cp[off : off + n]


def _read_cstr(blob: bytes, start: int) -> str:
    end = blob.find(b"\x00", start)
    assert end >= start and end - start < 256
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
                "-mfpu=vfpv3-d16",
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


def pad4_thumb(code: bytes, start_va: int) -> bytes:
    assert len(code) % 2 == 0 and start_va % 4 == 0
    if len(code) % 4 != 0:
        code += b"\x00\xbf"  # nop
    insns = list(MD.disasm(code, start_va))
    assert sum(i.size for i in insns) == len(code), f"bad disasm in cave at {start_va:#x}"
    # Verify no 32-bit instruction ends/straddles on an odd halfword differently when padded
    pos = start_va
    for ins in insns:
        assert pos == ins.address
        pos += ins.size
    return code


def build_desqueeze_af_a6700(cp: bytes, zig_cc) -> dict:
    assert all(b == 0 for b in read_cp(cp, D_PRE_GUARD_VA, D_LIMIT - D_PRE_GUARD_VA + 16)), "D cave not zero"
    assert [struct.unpack_from("<I", read_cp(cp, 0xCAE880 + 4 * i, 4))[0] for i in range(8)] == [2, 1, 0, 3, 0, 3, 0, 0]
    assert [struct.unpack_from("<I", read_cp(cp, 0xCAE9C0 + 4 * i, 4))[0] for i in range(8)] == [2, 1, 0, 3, 0, 3, 0, 0]
    assert struct.unpack("<d", read_cp(cp, 0x128618, 8))[0] == 480.0
    assert struct.unpack("<d", read_cp(cp, 0x128620, 8))[0] == 640.0
    assert struct.unpack("<d", read_cp(cp, 0x129488, 8))[0] == 480.0
    assert struct.unpack("<d", read_cp(cp, 0x129490, 8))[0] == 640.0

    # 1. Assemble shared d_check_bounds into the .text tail cave (0xC12E6C..0xC12F20).
    cave_asm = r"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* d_check_bounds(r0=&rect[panel][col], r6=panel_out_idx, r1=X, r2=Y, r3=W, ip=H) -> r0 in {0, 1} */
.global d_check_bounds
.thumb_func
d_check_bounds:
    push {r4, r5, lr}
    cmp r6, #2
    beq a6700_check_hdmi

    ldrsh r4, [r0, #0]
    subs r4, r1, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi a6700_check_2b

    ldrsh r4, [r0, #4]
    subs r4, r3, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi a6700_check_2b

    cmn r2, #5
    blt a6700_fail
    cmp ip, #160
    blt a6700_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble a6700_ok
    b a6700_fail

a6700_check_hdmi:
    cmn r1, #5
    blt a6700_fail
    cmn r2, #5
    blt a6700_fail
    cmp r3, #160
    blt a6700_fail
    cmp ip, #160
    blt a6700_fail
    add r4, r1, r3
    movw r5, #645
    cmp r4, r5
    bgt a6700_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble a6700_ok
    b a6700_fail

a6700_check_2b:
    subs r4, r1, #60
    cmp r4, #60
    bhi a6700_fail
    movw r5, #430
    subs r4, r3, r5
    cmp r4, #70
    bhi a6700_fail
    add r4, r3, r1, lsl #1
    subw r4, r4, #632
    cmp r4, #16
    bhi a6700_fail
    cmp r2, #100
    blt a6700_fail
    cmp ip, #200
    blt a6700_fail
    add r4, r2, ip
    movw r5, #380
    cmp r4, r5
    bgt a6700_fail

a6700_ok:
    movs r0, #1
    pop {r4, r5, pc}
a6700_fail:
    movs r0, #0
    pop {r4, r5, pc}
.balign 4
"""
    cave_code, cave_syms = assemble_thumb2(zig_cc, cave_asm, D_CODE_VA, {})
    cave_code = pad4_thumb(cave_code, D_CODE_VA)
    assert D_CODE_VA + len(cave_code) <= D_LIMIT, f"cave overflow: {len(cave_code)}"
    d_check_bounds_va = cave_syms["d_check_bounds"] & ~1

    # 2. Inline body inside cpActAfWindow (0x128550.. -> b.w 0x128606).
    # Entry state at 0x12854c: r0=table_idx, r1=col, r6=panel_out_idx,
    # d0=640.0, d1=box_w/osd_w, d2=X, d8=osd_h, d9=box_h, d10=y1.
    af_asm = r"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text
.global af_inline
.thumb_func
af_inline:
    movw r2, #0x9e30
    movt r2, #0xe9
    add.w r0, r2, r0, lsl #5
    add.w r0, r0, r1, lsl #3
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d8
    vmul.f64 d3, d1, d0
    vmul.f64 d4, d7, d10
    vmul.f64 d5, d7, d9
    vcvtr.s32.f64 s0, d2
    vcvtr.s32.f64 s2, d4
    vcvtr.s32.f64 s4, d3
    vcvtr.s32.f64 s6, d5
    vmov r1, s0
    vmov r2, s2
    vmov r3, s4
    vmov ip, s6
    bl d_check_bounds
    b.w af_exit
.balign 4
"""
    af_code, _ = assemble_thumb2(
        zig_cc, af_asm, AF_INLINE_VA, {"d_check_bounds": d_check_bounds_va | 1, "af_exit": AF_EXIT_VA | 1}
    )
    af_code = pad4_thumb(af_code, AF_INLINE_VA)
    assert AF_INLINE_VA + len(af_code) <= AF_INLINE_LIMIT, f"af_inline overflow: {len(af_code)}"

    # 3. Inline body inside cpActTrackingFrame (0x1293c0.. -> b.w 0x129478).
    # Entry state at 0x1293bc: r0=col, r5=table_idx, r8=this+0x4d0,
    # d8=640.0, d10=box_w/osd_w, d11=osd_h, d12=y1, d14=box_h, d15=X.
    trk_asm = r"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text
.global trk_inline
.thumb_func
trk_inline:
    sub.w r4, r8, #0x4d0
    ldrh r4, [r4, #0x1e]
    and r4, r4, #11
    cmp r4, #8
    ite eq
    moveq r6, #2
    movne r6, #0
    movw r2, #0x9e90
    movt r2, #0xe9
    add.w r2, r2, r5, lsl #5
    add.w r0, r2, r0, lsl #3
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d11
    vmul.f64 d3, d10, d8
    vmul.f64 d4, d7, d12
    vmul.f64 d5, d7, d14
    vcvtr.s32.f64 s0, d15
    vcvtr.s32.f64 s2, d4
    vcvtr.s32.f64 s4, d3
    vcvtr.s32.f64 s6, d5
    vmov r1, s0
    vmov r2, s2
    vmov r3, s4
    vmov ip, s6
    bl d_check_bounds
    b.w trk_exit
.balign 4
"""
    trk_code, _ = assemble_thumb2(
        zig_cc, trk_asm, TRK_INLINE_VA, {"d_check_bounds": d_check_bounds_va | 1, "trk_exit": TRK_EXIT_VA | 1}
    )
    trk_code = pad4_thumb(trk_code, TRK_INLINE_VA)
    assert TRK_INLINE_VA + len(trk_code) <= TRK_INLINE_LIMIT, f"trk_inline overflow: {len(trk_code)}"

    af_entry_old = read_cp(cp, AF_ENTRY_VA, 4)
    assert af_entry_old == bytes.fromhex("49f63062"), af_entry_old.hex()
    af_entry_new = bytes.fromhex("00bf00bf")  # nop; nop -> falls into 0x128550

    trk_entry_old = read_cp(cp, TRK_ENTRY_VA, 4)
    assert trk_entry_old == bytes.fromhex("002049f6"), trk_entry_old.hex()
    trk_entry_new = bytes.fromhex("002000bf")  # movs r0, #0; nop -> falls into 0x1293c0

    # Ordered sites: bodies/cave BEFORE entry words on apply; reverse on putback.
    sites = []
    for off in range(0, len(cave_code), 4):
        sites.append({
            "ram_address": hex(D_CODE_VA + off),
            "old": "00000000",
            "new": cave_code[off : off + 4].hex(),
            "note": f"desqueeze_af_a6700_v1 d_check_bounds cave word +{off:#x}",
        })
    for off in range(0, len(af_code), 4):
        va = AF_INLINE_VA + off
        sites.append({
            "ram_address": hex(va),
            "old": read_cp(cp, va, 4).hex(),
            "new": af_code[off : off + 4].hex(),
            "note": f"cpActAfWindow inline bounds check +{off:#x}",
        })
    sites.append({
        "ram_address": hex(AF_ENTRY_VA),
        "old": af_entry_old.hex(),
        "new": af_entry_new.hex(),
        "note": "cpActAfWindow entry word: nop; nop into inline bounds check",
    })
    for off in range(0, len(trk_code), 4):
        va = TRK_INLINE_VA + off
        sites.append({
            "ram_address": hex(va),
            "old": read_cp(cp, va, 4).hex(),
            "new": trk_code[off : off + 4].hex(),
            "note": f"cpActTrackingFrame inline bounds check +{off:#x}",
        })
    sites.append({
        "ram_address": hex(TRK_ENTRY_VA),
        "old": trk_entry_old.hex(),
        "new": trk_entry_new.hex(),
        "note": "cpActTrackingFrame entry word: movs r0, #0; nop into inline bounds check",
    })

    guard_specs = [
        (D_PRE_GUARD_VA, "zero padding before d_check_bounds cave (shared boundary after hdmi32_pro)"),
        (D_CODE_VA + len(cave_code), "zero padding after d_check_bounds cave (disjoint from ddxbase)"),
        (0x12853C, "cpActAfWindow col lookup before 0x12854c entry"),
        (AF_INLINE_VA + len(af_code), "cpActAfWindow untouched stock bytes after inline check"),
        (0x1293AC, "cpActTrackingFrame col lookup before 0x1293bc entry"),
        (TRK_INLINE_VA + len(trk_code), "cpActTrackingFrame untouched stock bytes after inline check"),
    ]
    guards = [{"ram_address": hex(a), "bytes": read_cp(cp, a, 16).hex(), "note": note} for a, note in guard_specs]

    return {
        "schema_version": 1,
        "design": "desqueeze_af_a6700_v1",
        "build": "a6700_200",
        "kind": "ram_words",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "title": "De-Squeeze AF & Tracking Box Fix + HDMI / Cinema OSD Bounds (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "windows/tools/modding/a6700/gen_a6700_desqueeze_osd.py",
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
            "hdmi32_a6700_v1",
            "hdmi32_pro_a6700_v1",
        ],
        "summary": {
            "sites": len(sites),
            "bytes": len(sites) * 4,
            "guards": len(guards),
            "cave_range": [hex(D_CODE_VA), hex(D_CODE_VA + len(cave_code))],
            "cave_bytes": len(cave_code),
            "af_range": [hex(AF_ENTRY_VA), hex(AF_INLINE_VA + len(af_code))],
            "af_bytes": 4 + len(af_code),
            "trk_range": [hex(TRK_ENTRY_VA), hex(TRK_INLINE_VA + len(trk_code))],
            "trk_bytes": 4 + len(trk_code),
        },
        "sites": sites,
        "guards": guards,
    }


def write_expected_header(design: dict, out_path: Path):
    name = design["design"]
    hx = lambda b: ", ".join(f"0x{x:02x}" for x in b)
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
    for s in design["sites"]:
        a = int(s["ram_address"], 16)
        old_b = bytes.fromhex(s["old"])
        new_b = bytes.fromhex(s["new"])
        assert a % 4 == 0 and len(old_b) == 4 and len(new_b) == 4
        lines.append(f"    {{ 0x{a:08x}U, {{ {hx(old_b)} }}, {{ {hx(new_b)} }} }}, /* {s['note']} */")
    lines += ["};", "", "static const struct ram_guard ram_guards[] = {"]
    for g in design["guards"]:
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
    design = build_desqueeze_af_a6700(img, zig_cc)
    out_json = DESIGNS_DIR / f"{design['design']}.json"
    out_h = HELPER_DIR / f"expected_words_{design['design']}.h"
    out_json.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")
    write_expected_header(design, out_h)
    print(f"Wrote {out_json} ({design['summary']}) and {out_h}")


if __name__ == "__main__":
    main()
