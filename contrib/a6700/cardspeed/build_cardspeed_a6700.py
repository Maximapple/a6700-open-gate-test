"""Generate cardspeed_off_a6700_v1.json and expected_cardspeed_a6700_v1.h from A6700 2.00 libmpr.so,
compile W36/W37/W38, and run full Unicorn ARM64 semantic + ELF lifecycle verification.

OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only.

Usage:
  A6700_LIBMPR=/path/to/libmpr.so python build_cardspeed_a6700.py [--verify-only]
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
)

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_A6700 = CT6 / "helper_a6700"
DESIGNS = REPO / "windows/tools/modding/designs"

DESIGN = "cardspeed_off_a6700_v1"
LIBMPR_SHA256 = "95756ae25a7ca0fbf226918cba37409e0b8c619d28fba8a11e3c73c4800eb99d"
LOAD0 = 0x291484
DATA_DELTA = 0x10000
PAGE = 0x1000

COMPARE_HELPER = 0xE3EEC
FUNC_VA = 0xE3F0C
FUNC_SIZE = 592
GUARD_VA = COMPARE_HELPER
GUARD_LEN = (FUNC_VA + FUNC_SIZE) - COMPARE_HELPER  # 624 bytes

STOCK_STR = "600200b9"   # str w0, [x19]
NOP_HEX = "1f2003d5"     # nop
SITES = [
    (0xE404C, STOCK_STR, NOP_HEX, "str w0, [x19] -> nop (low-tier inhibit bits 0x800/0x1000: Class 10, V30, VPG200)"),
    (0xE40E0, STOCK_STR, NOP_HEX, "str w0, [x19] -> nop (high-tier inhibit bits 0x2000/0x4000/0x8000: V60, V90, VPG400)"),
]


def c_rows(b, indent="    "):
    return [indent + ", ".join("0x%02x" % x for x in b[k:k + 16]) + "," for k in range(0, len(b), 16)]


def find_libmpr(fw_dir: Path) -> Path:
    if os.environ.get("A6700_LIBMPR"):
        p = Path(os.environ["A6700_LIBMPR"])
        if p.is_file():
            return p
    for rel in ("nflasha15_unpacked/lib/libmpr.so", "nflasha15/lib/libmpr.so", "libmpr.so"):
        p = fw_dir / rel
        if p.is_file():
            return p
    raise FileNotFoundError(f"libmpr.so not found under {fw_dir} (set A6700_LIBMPR)")


def load_libmpr_into_unicorn(raw: bytes, elf: ELFFile, patched_sites=None):
    IMG = 0x10000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(IMG, 0x500000)

    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    for s in loads:
        mu.mem_write(IMG + s["p_vaddr"], raw[s["p_offset"]:s["p_offset"] + s["p_filesz"]])

    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 1027:
            mu.mem_write(IMG + r["r_offset"], struct.pack("<Q", IMG + r["r_addend"]))

    symtab = list(elf.get_section_by_name(".dynsym").iter_symbols())
    plt_hooks = {}
    for r in elf.get_section_by_name(".rela.plt").iter_relocations():
        sym = symtab[r["r_info_sym"]]
        if sym["st_value"]:
            mu.mem_write(IMG + r["r_offset"], struct.pack("<Q", IMG + sym["st_value"]))
        else:
            plt_hooks[sym.name] = r["r_offset"]

    TRAMP = 0x18000000
    mu.mem_map(TRAMP, 0x10000, UC_PROT_READ | UC_PROT_EXEC)
    ret_insn = bytes.fromhex("c0035fd6")
    fsys_tramp = TRAMP + 0x1000
    memcpy_tramp = TRAMP + 0x2000
    mu.mem_write(fsys_tramp, ret_insn)
    mu.mem_write(memcpy_tramp, ret_insn)
    mu.mem_write(IMG + plt_hooks["Fsys_GetDriveInfo"], struct.pack("<Q", fsys_tramp))
    mu.mem_write(IMG + plt_hooks["memcpy"], struct.pack("<Q", memcpy_tramp))
    mu.mem_write(IMG + 0xE3468, bytes.fromhex("00008052c0035fd6"))

    for va, new_b in (patched_sites or ()):
        mu.mem_write(IMG + va, new_b)

    rodata = elf.get_section_by_name(".rodata")
    ro_lo = (rodata["sh_addr"] + PAGE - 1) & ~(PAGE - 1)
    ro_hi = (rodata["sh_addr"] + rodata["sh_size"] + PAGE - 1) & ~(PAGE - 1)
    mu.mem_protect(IMG, ro_lo, UC_PROT_READ | UC_PROT_EXEC)
    mu.mem_protect(IMG + ro_lo, ro_hi - ro_lo, UC_PROT_READ)
    rw_lo = loads[1]["p_vaddr"] & ~(PAGE - 1)
    mu.mem_protect(IMG + rw_lo, 0x500000 - rw_lo, UC_PROT_READ | UC_PROT_WRITE)

    mu.mem_map(0x20000000, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    mu.mem_map(0x30000000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    return mu, IMG, fsys_tramp, memcpy_tramp


def eval_rate_check(mu, IMG, fsys_tramp, memcpy_tramp, card_rate, card_type, capture_type, codec_type, vquality, frame_rate, dual_rec=0, snq_fps=6):
    def hook_code(u, addr, size, _):
        if addr == fsys_tramp:
            buf = u.reg_read(UC_ARM64_REG_X1)
            u.mem_write(buf + 0x58, struct.pack("<I", card_rate))
            u.mem_write(buf + 0x5C, struct.pack("<H", card_type))
            u.reg_write(UC_ARM64_REG_W0, 0)
        elif addr == memcpy_tramp:
            dst = u.reg_read(UC_ARM64_REG_X0)
            src = u.reg_read(UC_ARM64_REG_X1)
            n = u.reg_read(UC_ARM64_REG_X2)
            u.mem_write(dst, bytes(u.mem_read(src, n)))

    hk = mu.hook_add(UC_HOOK_CODE, hook_code)
    try:
        param = 0x20010000
        ok_ptr = 0x20020000
        inh_ptr = 0x20020010
        mu.mem_write(param, b"\x00" * 0x1D8)
        mu.mem_write(param + 0x3C, struct.pack("<I", capture_type))
        mu.mem_write(param + 0x174, struct.pack("<I", codec_type))
        mu.mem_write(param + 0x178, struct.pack("<I", vquality))
        mu.mem_write(param + 0x17C, struct.pack("<I", frame_rate))
        mu.mem_write(param + 0x194, struct.pack("<I", snq_fps))
        mu.mem_write(param + 0x1A2, struct.pack("<B", dual_rec))
        mu.mem_write(ok_ptr, b"\x00")
        mu.mem_write(inh_ptr, struct.pack("<I", 0xFFFFFFFF))

        mu.reg_write(UC_ARM64_REG_SP, 0x20080000)
        mu.reg_write(UC_ARM64_REG_LR, 0x30000000)
        mu.reg_write(UC_ARM64_REG_X0, ord("A"))
        mu.reg_write(UC_ARM64_REG_X1, param)
        mu.reg_write(UC_ARM64_REG_X2, ok_ptr)
        mu.reg_write(UC_ARM64_REG_X3, inh_ptr)
        mu.emu_start(IMG + FUNC_VA, 0x30000000, count=20000)
        inh = struct.unpack("<I", bytes(mu.mem_read(inh_ptr, 4)))[0]
        ok = mu.mem_read(ok_ptr, 1)[0]
        return inh, ok
    finally:
        mu.hook_del(hk)


def build_design(mpr_path: Path) -> dict:
    b = mpr_path.read_bytes()
    sha = hashlib.sha256(b).hexdigest()
    assert sha == LIBMPR_SHA256, f"libmpr.so sha mismatch: {sha}"
    with mpr_path.open("rb") as f:
        elf = ELFFile(f)
        sym = next(
            s
            for sec in (".dynsym", ".symtab")
            if elf.get_section_by_name(sec)
            for s in elf.get_section_by_name(sec).iter_symbols()
            if "GetMediaTransferRateInh" in s.name
        )
        assert sym["st_value"] == FUNC_VA and sym["st_size"] == FUNC_SIZE
        loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        assert loads[0]["p_offset"] == 0 and loads[0]["p_vaddr"] == 0 and loads[0]["p_filesz"] == LOAD0
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            assert not (GUARD_VA <= r["r_offset"] < GUARD_VA + GUARD_LEN)

        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        ins = {i.address: i for i in md.disasm(b[FUNC_VA:FUNC_VA + FUNC_SIZE], FUNC_VA)}
        for va, st, nw, _ in SITES:
            assert b[va:va + 4].hex() == st
            assert ins[va].mnemonic == "str" and ins[va].op_str == "w0, [x19]"

        # Semantic verification: stock vs patched in Unicorn
        mu_s, img_s, fs_s, mc_s = load_libmpr_into_unicorn(b, elf, patched_sites=None)
        mu_p, img_p, fs_p, mc_p = load_libmpr_into_unicorn(
            b, elf, patched_sites=[(va, bytes.fromhex(nw)) for va, _, nw, _ in SITES]
        )

    # Stock blocks slow cards; patched passes all table-known tiers even at rate=1 Mbps on FAT32/exFAT,
    # while unknown capture_type=0 still returns 0x400.
    semantic_cases = [
        # (crate, ctype, cap, codec, vq, fps, dual, snq_fps, want_stock, want_patched)
        (80, 3, 0, 9, 15, 1, 0, 6, 0x4000, 0x0),     # All-Intra 24p 240M on V10 exFAT
        (80, 4, 0, 9, 15, 1, 0, 6, 0x4000, 0x0),     # All-Intra 24p 240M on FAT32
        (1, 3, 0, 9, 17, 7, 0, 6, 0x4000, 0x0),      # All-Intra 600M on 1 Mbps card
        (1, 3, 0, 0, 10, 1, 0, 6, 0x800, 0x0),       # Long-GOP Class 10 tier on 1 Mbps card
        (1, 3, 0, 0, 12, 1, 0, 6, 0x1000, 0x0),      # Long-GOP V30 tier on 1 Mbps card
        (1, 3, 0, 5, 46, 9, 0, 6, 0x2000, 0x0),      # HEVC Long-GOP V60 tier on 1 Mbps card
        (480, 4, 1, 9, 15, 1, 0, 120, 0x8000, 0x0),  # S&Q high tier VPG400
        (800, 4, 2, 0, 0, 0, 0, 0, 0x400, 0x400),    # Unknown/missing capture_type still blocked (0x400)
    ]
    for crate, ctype, cap, codec, vq, fps, dual, snq_fps, want_s, want_p in semantic_cases:
        got_s, _ = eval_rate_check(mu_s, img_s, fs_s, mc_s, crate, ctype, cap, codec, vq, fps, dual, snq_fps)
        got_p, _ = eval_rate_check(mu_p, img_p, fs_p, mc_p, crate, ctype, cap, codec, vq, fps, dual, snq_fps)
        assert got_s == want_s, f"stock mismatch ({crate}, {codec}, {vq}): got {got_s:#x} != {want_s:#x}"
        assert got_p == want_p, f"patched mismatch ({crate}, {codec}, {vq}): got {got_p:#x} != {want_p:#x}"

    return {
        "design": DESIGN,
        "build": "a6700_200",
        "camera": "ILCE-6700 (A6700) firmware 2.00",
        "title": "Full card-speed check off in libmpr.so RateCheck::GetMediaTransferRateInh (0x400 unknown-setting block kept)",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only",
        "generated_by": "contrib/a6700/cardspeed/build_cardspeed_a6700.py",
        "artifact_sha256": {"libmpr.so": sha},
        "function": {"va": f"0x{FUNC_VA:x}", "size": FUNC_SIZE, "file_off": f"0x{FUNC_VA:x}"},
        "compare_helper": f"0x{COMPARE_HELPER:x}",
        "elf_header": {"stock": b[:64].hex()},
        "guard": {"va": f"0x{GUARD_VA:x}", "file_off": f"0x{GUARD_VA:x}", "len": GUARD_LEN, "stock": b[GUARD_VA:GUARD_VA + GUARD_LEN].hex()},
        "sites": [
            {"va": f"0x{va:x}", "file_off": f"0x{va:x}", "len": 4, "stock": st, "new": nw, "label": lbl}
            for va, st, nw, lbl in SITES
        ],
        "verify": {"ok": True, "semantic_cases": len(semantic_cases)},
    }


def write_header(d: dict, out_path: Path):
    elf = bytes.fromhex(d["elf_header"]["stock"])
    g_va, g_len = int(d["guard"]["va"], 16), d["guard"]["len"]
    guard = bytes.fromhex(d["guard"]["stock"])
    rows = []
    for s in d["sites"]:
        va, stock, new = int(s["va"], 16), bytes.fromhex(s["stock"]), bytes.fromhex(s["new"])
        assert g_va <= va and va + 4 <= g_va + g_len and va % 4 == 0
        rows.append("    { 0x%xUL, { %s }, { %s } },   /* %s */" % (
            va, ", ".join("0x%02x" % x for x in stock), ", ".join("0x%02x" % x for x in new), s["label"].replace("*/", "")
        ))
    fn = d["function"]
    text = "\n".join([
        "/* Generated by contrib/a6700/cardspeed/build_cardspeed_a6700.py from cardspeed_off_a6700_v1.json (ILCE-6700 2.00). Do not edit. */",
        "/* OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only. */",
        '#define CS_DESIGN "%s"' % d["design"],
        "#define CS_FUNC 0x%sUL" % fn["va"][2:],
        "#define CS_GUARD_VA 0x%xUL" % g_va,
        "#define CS_GUARD_LEN %dU" % g_len,
        "struct cs_site { u64 va; u8 stock[4]; u8 changed[4]; };",
        "static const struct cs_site cs_sites[] = {",
        *rows, "};",
        "static const u8 cs_elf[64] = {",
        *c_rows(elf), "};",
        "static const u8 cs_guard[%d] = {" % g_len,
        *c_rows(guard), "};",
        "",
    ])
    out_path.write_bytes(text.encode("utf8"))


def compile_libs():
    cc = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1",
        "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    env = dict(os.environ, LC_ALL="C", SOURCE_DATE_EPOCH="0")
    built = {}
    for level, step in ((36, "W36"), (37, "W37"), (38, "W38")):
        out = HELPER_A6700 / f"libJit_a6700_{step}.so"
        subprocess.run(cc + [f"-DLEVEL={level}", str(HERE / "a6700cardspeed.c"), "-o", str(out)],
                       cwd=HERE, check=True, env=env)
        raw = out.read_bytes()
        assert len(raw) <= 65520
        built[step] = (out, hashlib.sha256(raw).hexdigest(), len(raw))
    return built


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--fw-dir", type=Path, default=Path(os.environ.get("A6700_FW_DIR") or (REPO / "work/extracted/a6700_200/0700_part_image/dev")))
    args = ap.parse_args()

    mpr_path = find_libmpr(args.fw_dir)
    design = build_design(mpr_path)
    if not args.verify_only:
        txt = json.dumps(design, indent=1) + "\n"
        (DESIGNS / f"{DESIGN}.json").write_bytes(txt.encode("utf8"))
        (HERE / f"{DESIGN}.json").write_bytes(txt.encode("utf8"))
        write_header(design, HERE / "expected_cardspeed_a6700_v1.h")
        built = compile_libs()
        for step, (p, sha, sz) in built.items():
            print(f"BUILT {p.name}: {sz} bytes, sha256={sha}")

    import emu_cardspeed_a6700
    emu_cardspeed_a6700.run_all(mpr_path=mpr_path, write_log=not args.verify_only)


if __name__ == "__main__":
    main()
