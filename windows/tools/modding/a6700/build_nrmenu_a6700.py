#!/usr/bin/env python3
"""Build nrmenu_a6700_v1 design JSON and expected_pb_nrmenu_a6700_v1.h for ILCE-6700 (A6700) 2.00."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
SRC_C = HERE / "nr_menu_a6700.c"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"
DESIGN_OUT = DESIGNS_DIR / "nrmenu_a6700_v1.json"
HEADER_OUT = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/expected_pb_nrmenu_a6700_v1.h"

RW_DELTA = 0x10000
APPFW_SHA256 = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
PB_BUILD = "a6700200nrmenua6700v1async00000001"
FORBIDDEN_U32 = (0x0230D20C, 0x023636B4, 0x0236F844, 0x0230D084)
FORBIDDEN_STRINGS = (b"/setting/mode", b"Backup.bin", b"Backup_write", b"ld.so.preload", b"/dev/pcidma")

# ---------------------------------------------------------------------------
# A6700 2.00 verified seg0 (VA == file offset) & seg1 (VA == file offset + 0x10000)
# ---------------------------------------------------------------------------
S0_GUARDS = [
    (0x0000000, "7f454c46020101030000000000000000", "appFw.so ELF64 header magic"),
    (0x2CA9B04, "00e001511fdc1f71e0879f1ac0035fd6", "2560p fn1 guard before 0x2ca9b14"),
    (0x2CA9B24, "e10982521f00016be0879f1ac0035fd6", "2560p fn1 guard after 0x2ca9b20"),
    (0x30DBE94, "e3df81522080437a2000805209010054", "2560p fn2 guard before 0x30dbea4"),
    (0x30DBEB0, "e0079f1a00080011c0035fd660008052", "2560p fn2 guard after 0x30dbeac"),
    (0x376AC5C, "030000002f620002",                 "Custom Key Shooting grp 3 gid=3 guard"),
]

S0_PATCHES = [
    (0x2CA9B14, "1fc02171", "00c02151", "2560p fn1: cmp w0,#0x870 -> sub w0,w0,#0x870"),
    (0x2CA9B18, "e0179f1a", "1f400671", "2560p fn1: cset -> cmp w0,#0x190 (<=2560)"),
    (0x2CA9B1C, "c0035fd6", "fcffff17", "2560p fn1: ret -> b 0x2ca9b0c"),
    (0x2CA9B20, "00c42151", "00042851", "2560p fn1: sub w0,w0,#0x871 -> sub w0,w0,#0xa01"),
    (0x30DBEA4, "5fc02171", "5f002871", "2560p fn2: cmp w2,#0x870 -> cmp w2,#0xa00"),
    (0x30DBEAC, "2000407a", "2090407a", "2560p fn2: ccmp eq -> ccmp ls"),
    (0x376AF38, "00000000", "9f030000", "Custom Key Shooting grp 3 slot 5 = leaf 0x39f (927)"),
    (0x376AFBA, "0000000000000000000000000000", "0101000000010101000000010000", "Custom Key slot 5 col-9 key types"),
    (0x376AC64, "05000000", "06000000", "Custom Key Shooting grp 3 count 5 -> 6 (last)"),
]

DS_GUARDS = [
    (0x4BB3BD0, "7000160271001602", "leaf 927 +0x18 ev=(0x2160070, 0x2160071) guard"),
    (0x4BB3C0C, "9c060000",         "leaf 927 +0x54 setting 0x69c guard"),
    (0x4BB6728, "000000009c060000", "row 2756 +0x48 val=0, setting=0x69c"),
    (0x4BB67C8, "010000009c060000", "row 2757 +0x48 val=1, setting=0x69c"),
    (0x4BB6868, "020000009c060000", "row 2758 +0x48 val=2, setting=0x69c"),
    (0x4BB6908, "030000009c060000", "row 2759 +0x48 val=3, setting=0x69c"),
    (0x4BB69A8, "040000009c060000", "row 2760 +0x48 val=4, setting=0x69c"),
]

DS_PATCHES = [
    (0x4BB670E, "0000", "0100", "row 2756 +0x2e col-9 flag 0 -> 1"),
    (0x4BB67AE, "0000", "0100", "row 2757 +0x2e col-9 flag 0 -> 1"),
    (0x4BB684E, "0000", "0100", "row 2758 +0x2e col-9 flag 0 -> 1"),
    (0x4BB68EE, "0000", "0100", "row 2759 +0x2e col-9 flag 0 -> 1"),
    (0x4BB698E, "0000", "0100", "row 2760 +0x2e col-9 flag 0 -> 1"),
    (0x4BB3BDC, "2b040000", "d4000000", "leaf 927 key selector screen 0x42b -> 0xd4"),
    (0x4BB3BF6, "0000",     "0100",     "leaf 927 +0x3e col-9 flag 0 -> 1"),
    (0x4BB3BF8, "06000000", "05000000", "leaf 927 row count 6 -> 5 (last)"),
]

DS_LABELS = [
    (0x4BB3BB8, "746e1c02", "leaf 927 +0x0 (title) -> Video NR"),
    (0x4BB66E4, "6be80402", "row 2756 +0x4 (text) -> Stock NR"),
    (0x4BB6784, "5ee00402", "row 2757 +0x4 (text) -> NR Off"),
    (0x4BB6824, "5de00402", "row 2758 +0x4 (text) -> NR+LIM Off"),
    (0x4BB68C4, "77e70402", "row 2759 +0x4 (text) -> 3DNR Off"),
    (0x4BB6964, "78e70402", "row 2760 +0x4 (text) -> Spatial Off"),
]

PTR_SPECS = [
    (0x4BB3C20, 0x230D20C, "nr_get",    "leaf 927 +0x68 getter"),
    (0x4BB3C28, 0x23636B4, "nr_set",    "leaf 927 +0x70 setter"),
    (0x4BB3C30, 0x236F844, "nr_commit", "leaf 927 +0x78 commit"),
    (0x4BB3C50, 0x230D084, "nr_avail",  "leaf 927 +0x98 availability"),
    (0x4BB6760, 0x230D1D4, "nr_avail",  "row 2756 +0x80 inhibit"),
    (0x4BB6800, 0x230D19C, "nr_avail",  "row 2757 +0x80 inhibit"),
    (0x4BB68A0, 0x230D164, "nr_avail",  "row 2758 +0x80 inhibit"),
    (0x4BB6940, 0x230D12C, "nr_avail",  "row 2759 +0x80 inhibit"),
    (0x4BB69E0, 0x230D0F4, "nr_avail",  "row 2760 +0x80 inhibit"),
]

TREES = [
    (0x8394B50, 927, 0x39, 3, "ckey_grp: leaf 927 (0x39f) -> Shooting grp 3"),
]


def _zig_cmd() -> list[str]:
    win_py = ROOT / "windows/work/venv_zig/Scripts/python.exe"
    if win_py.is_file():
        return [str(win_py), "-m", "ziglang"]
    return [sys.executable, "-m", "ziglang"]


def compile_block() -> tuple[bytes, dict[str, int]]:
    zig = _zig_cmd()
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        lds = td_p / "pb.lds"
        lds.write_text(
            "SECTIONS {\n"
            "  . = 0;\n"
            "  .text : { *(.text.0hdr) *(.text*) *(.rodata*) }\n"
            "  /DISCARD/ : { *(.comment) *(.note*) *(.ARM*) *(.eh_frame*) }\n"
            "}\n",
            encoding="utf8",
        )
        obj1 = td_p / "nr_menu_1.o"
        elf1 = td_p / "nr_menu_1.elf"
        obj2 = td_p / "nr_menu_2.o"
        elf2 = td_p / "nr_menu_2.elf"
        bin2 = td_p / "nr_menu.bin"

        base_flags = [
            *zig, "cc", "-target", "aarch64-linux-gnu", "-std=gnu11", "-Oz",
            "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-nostdlib",
            "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
            "-fpie", "-c", str(SRC_C),
        ]
        link_flags = [*zig, "ld.lld", "-nostdlib", "-T", str(lds), "--omagic"]

        subprocess.run(
            [*base_flags, "-DNR_E_AVAIL=0", "-DNR_E_GET=0", "-DNR_E_SET=0", "-DNR_E_COMMIT=0", "-DNR_E_COND=0", "-o", str(obj1)],
            check=True,
        )
        subprocess.run([*link_flags, str(obj1), "-o", str(elf1)], check=True)
        sym1 = _parse_elf_symbols(elf1)

        subprocess.run(
            [
                *base_flags,
                f"-DNR_E_AVAIL={sym1['nr_avail']}",
                f"-DNR_E_GET={sym1['nr_get']}",
                f"-DNR_E_SET={sym1['nr_set']}",
                f"-DNR_E_COMMIT={sym1['nr_commit']}",
                f"-DNR_E_COND={sym1['nr_cond']}",
                "-o", str(obj2),
            ],
            check=True,
        )
        subprocess.run([*link_flags, str(obj2), "-o", str(elf2)], check=True)
        sym2 = _parse_elf_symbols(elf2)
        if sym1 != sym2:
            raise SystemExit(f"Symbol shift between pass 1 and pass 2: {sym1} != {sym2}")

        from elftools.elf.elffile import ELFFile
        with elf2.open("rb") as f:
            ef = ELFFile(f)
            text_sec = ef.get_section_by_name(".text")
            blob = text_sec.data()
        bin2.write_bytes(blob)

    for u in FORBIDDEN_U32:
        if struct.pack("<I", u) in blob:
            raise SystemExit(f"Forbidden native address 0x{u:08x} found in compiled PB_BLOCK")
    for s in FORBIDDEN_STRINGS:
        if s in blob:
            raise SystemExit(f"Forbidden string {s!r} found in compiled PB_BLOCK")

    return blob, sym2


def _parse_elf_symbols(elf_path: Path) -> dict[str, int]:
    from elftools.elf.elffile import ELFFile
    out: dict[str, int] = {}
    with elf_path.open("rb") as f:
        ef = ELFFile(f)
        symtab = ef.get_section_by_name(".symtab")
        for s in symtab.iter_symbols():
            if s.name in ("nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond"):
                out[s.name] = int(s["st_value"])
    if len(out) != 5:
        raise SystemExit(f"Missing symbols in {elf_path}: {out}")
    return out


def verify_appfw(appfw_path: Path) -> None:
    from elftools.elf.elffile import ELFFile
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: {sha} != {APPFW_SHA256}")

    for off, hx, note in S0_GUARDS:
        exp = bytes.fromhex(hx)
        if raw[off:off + len(exp)] != exp:
            raise SystemExit(f"seg0 guard mismatch at {off:#x} ({note}): got {raw[off:off+len(exp)].hex()}")
    for off, old_h, _, note in S0_PATCHES:
        exp = bytes.fromhex(old_h)
        if raw[off:off + len(exp)] != exp:
            raise SystemExit(f"seg0 site mismatch at {off:#x} ({note}): got {raw[off:off+len(exp)].hex()}")

    for va, hx, note in DS_GUARDS:
        fo = va - RW_DELTA
        exp = bytes.fromhex(hx)
        if raw[fo:fo + len(exp)] != exp:
            raise SystemExit(f"DS guard mismatch at VA {va:#x} ({note}): got {raw[fo:fo+len(exp)].hex()}")
    for va, old_h, _, note in DS_PATCHES:
        fo = va - RW_DELTA
        exp = bytes.fromhex(old_h)
        if raw[fo:fo + len(exp)] != exp:
            raise SystemExit(f"DS site mismatch at VA {va:#x} ({note}): got {raw[fo:fo+len(exp)].hex()}")
    for va, old_h, note in DS_LABELS:
        fo = va - RW_DELTA
        exp = bytes.fromhex(old_h)
        if raw[fo:fo + len(exp)] != exp:
            raise SystemExit(f"DS label mismatch at VA {va:#x} ({note}): got {raw[fo:fo+len(exp)].hex()}")
    for va, old_t, _, note in PTR_SPECS:
        fo = va - RW_DELTA
        val = struct.unpack_from("<Q", raw, fo)[0]
        if val != old_t:
            raise SystemExit(f"PTR mismatch at VA {va:#x} ({note}): got {val:#x} != {old_t:#x}")

    ef = ELFFile(io.BytesIO(raw))
    relro = next(s for s in ef.iter_segments() if s["p_type"] == "PT_GNU_RELRO")
    relocated, relative = set(), {}
    for sname in (".rela.dyn", ".rela.plt"):
        for r in ef.get_section_by_name(sname).iter_relocations():
            off = r["r_offset"]
            relocated.update(range(off, off + 8))
            if r["r_info_type"] == 1027:
                relative[off] = r["r_addend"]
    for va, old_h, note in [(v, o, n) for v, o, _, n in DS_PATCHES] + list(DS_LABELS):
        ln = len(bytes.fromhex(old_h))
        assert relro["p_vaddr"] <= va and va + ln <= relro["p_vaddr"] + relro["p_memsz"], note
        assert not (relocated & set(range(va, va + ln))), f"DS overlaps relocation at {va:#x} ({note})"
    for va, old_t, _, note in PTR_SPECS:
        assert relro["p_vaddr"] <= va and va + 8 <= relro["p_vaddr"] + relro["p_memsz"], note
        assert va in relative and relative[va] == old_t, f"PTR not R_AARCH64_RELATIVE at {va:#x} ({note})"


def _pad16(b: bytes) -> str:
    arr = list(b) + [0] * (16 - len(b))
    return "{ " + ", ".join(f"0x{x:02x}" for x in arr) + " }"


def write_outputs(blob: bytes, syms: dict[str, int]) -> None:
    design = {
        "schema_version": 1,
        "design": "nrmenu_a6700_v1",
        "build": "a6700_200",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "architecture": "v2_async",
        "persistent_writes": False,
        "target_library": "appFw.so",
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "custom_key_slot": {"tab": "Shooting", "group_va": "0x376ac5c", "gid": 3, "slot": 5, "leaf": 927},
        "block": {
            "bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "symbols": {k: hex(v) for k, v in syms.items()},
        },
        "s0_guards": [{"va": hex(o), "file_off": hex(o), "bytes": h, "note": n} for o, h, n in S0_GUARDS],
        "s0_patches": [{"va": hex(o), "file_off": hex(o), "old": old_h, "new": new_h, "note": n} for o, old_h, new_h, n in S0_PATCHES],
        "ds_guards": [{"va": hex(va), "file_off": hex(va - RW_DELTA), "bytes": h, "note": n} for va, h, n in DS_GUARDS],
        "ds_patches": [{"va": hex(va), "file_off": hex(va - RW_DELTA), "old": old_h, "new": new_h, "note": n} for va, old_h, new_h, n in DS_PATCHES],
        "ds_labels": [{"va": hex(va), "file_off": hex(va - RW_DELTA), "old": old_h, "note": n} for va, old_h, n in DS_LABELS],
        "ptrs": [{"va": hex(va), "file_off": hex(va - RW_DELTA), "old_target": hex(ot), "symbol": s, "new_off": hex(syms[s]), "note": n} for va, ot, s, n in PTR_SPECS],
        "trees": [{"va": hex(va), "key": k, "old": o, "new": nw, "note": n} for va, k, o, nw, n in TREES],
    }
    DESIGN_OUT.parent.mkdir(parents=True, exist_ok=True)
    DESIGN_OUT.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")

    s0_rows = [
        f"    {{ 0x{o:x}, {len(bytes.fromhex(h))}, 0, {_pad16(bytes.fromhex(h))}, {_pad16(b'')} }}, /* {n} */"
        for o, h, n in S0_GUARDS
    ] + [
        f"    {{ 0x{o:x}, {len(bytes.fromhex(old_h))}, 1, {_pad16(bytes.fromhex(old_h))}, {_pad16(bytes.fromhex(new_h))} }}, /* {n} */"
        for o, old_h, new_h, n in S0_PATCHES
    ]

    ds_entries = [
        (va, len(bytes.fromhex(h)), 0, bytes.fromhex(h), b"", n)
        for va, h, n in DS_GUARDS
    ] + [
        (va, len(bytes.fromhex(old_h)), 2, bytes.fromhex(old_h), bytes.fromhex(old_h), n)
        for va, old_h, n in DS_LABELS
    ] + [
        (va, len(bytes.fromhex(old_h)), 1, bytes.fromhex(old_h), bytes.fromhex(new_h), n)
        for va, old_h, new_h, n in DS_PATCHES
    ]
    ds_rows = [
        f"    {{ 0x{va:x}, {ln}, {kind}, {_pad16(old_b)}, {_pad16(new_b)} }}, /* {n} */"
        for va, ln, kind, old_b, new_b, n in ds_entries
    ]
    ds_foffs = ", ".join(f"0x{va - RW_DELTA:x}" for va, *_ in ds_entries)

    ptr_rows = [
        f"    {{ 0x{va:x}, 0x{va - RW_DELTA:x}, 0x{ot:x}, 0x{syms[sym]:x} }}, /* {n} */"
        for va, ot, sym, n in PTR_SPECS
    ]
    tree_rows = [
        f"    {{ 0x{va:x}, {k}, {old_v}, {new_v} }}, /* {n} */"
        for va, k, old_v, new_v, n in TREES
    ]
    block_rows = []
    for i in range(0, len(blob), 16):
        chunk = blob[i:i + 16]
        block_rows.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")

    pb_max = max(len(s0_rows), len(ds_rows), len(ptr_rows), len(tree_rows), 32)
    lines = [
        "/* Generated by windows/tools/modding/a6700/build_nrmenu_a6700.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILCE-6700 2.00). PB_BLOCK={len(blob)} B. */",
        '#define PB_DESIGN "nrmenu_a6700_v1"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD "{PB_BUILD}"',
        f"#define PB_N_S0 {len(s0_rows)}",
        f"#define PB_N_DS {len(ds_rows)}",
        f"#define PB_N_PTR {len(ptr_rows)}",
        f"#define PB_N_TREE {len(tree_rows)}",
        f"#define PB_MAX {pb_max}",
        f"static const struct pb_site pb_s0[{len(s0_rows)}] = {{",
        *s0_rows,
        "};",
        f"static const struct pb_site pb_ds[{len(ds_rows)}] = {{",
        *ds_rows,
        "};",
        f"static const volatile u32 pb_ds_foff[{len(ds_entries)}] = {{ {ds_foffs} }};",
        f"static const struct pb_ptr pb_ptr[{len(ptr_rows)}] = {{",
        *ptr_rows,
        "};",
        f"static const volatile struct pb_treev pb_trees[{len(tree_rows)}] = {{",
        *tree_rows,
        "};",
        f"#define PB_BLOCK_BYTES {len(blob)}UL",
        f"static const u8 pb_block[{len(blob)}] = {{",
        *block_rows,
        "};",
        "",
    ]
    HEADER_OUT.write_text("\n".join(lines), encoding="utf8")


def main() -> int:
    ap = argparse.ArgumentParser()
    cands = []
    if "A6700_APPFW" in os.environ:
        cands.append(Path(os.environ["A6700_APPFW"]))
    for env in ("A6700_FW_DIR", "A6700_FW_DEV", "A6700_FW"):
        if env in os.environ:
            cands.append(Path(os.environ[env]) / "nflasha15_unpacked/lib/appFw.so")
            cands.append(Path(os.environ[env]) / "nflasha15/lib/appFw.so")
    default_appfw = next((p for p in cands if p.is_file()), None)
    ap.add_argument("--appfw", type=Path, default=default_appfw)
    args = ap.parse_args()
    if args.appfw is not None:
        verify_appfw(args.appfw)
    blob, syms = compile_block()
    write_outputs(blob, syms)
    print(f"Wrote {DESIGN_OUT} and {HEADER_OUT} (PB_BLOCK={len(blob)} B, syms={syms})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
