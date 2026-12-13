#!/usr/bin/env python3
"""Generate hs10bit_a6700_v1 and ntscpal_a6700_v1 design JSONs, PB_H headers, and libJit_a6700_{HS,NP}{36,37,38}.so for ILCE-6700 2.00.

Implements Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  1. hs10bit_a6700_v1 (HS36/HS37/HS38, 68 sites, 272 bytes: 55 seg0 + 13 .data.rel.ro): suppresses XAVC HS 4:2:2 10bit
     playback environment caution 0x3e1 -> 0x42b (CAUTION_ID_NO_CAUTION_DISPLAY). Takes effect immediately in RAM.
  2. ntscpal_a6700_v1 (NP36/NP37/NP38, 2 sites, 8 bytes): skips "Running on NTSC." (0x325) / "Running on PAL." (0x32d)
     modal checks in rep_boot_controller::init. Applies to warm standby/resume cycles only (not cold boot).

Zero flash, NAND, Backup.bin, or sdboot-loader writes.
OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.

Usage:
  python build_suppress_popups_a6700.py [--appfw PATH] [--compile]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"
PB_C = HERE / "suppress_popups_pb.c"

APPFW_SHA256 = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
SEG1_DELTA = 0x10000
RODATA_START = 0x3632CD0

NTSCPAL_PATCHES = [
    ("NTSCPAL-boot-1", 0x02883B48, 0x02883B48, "15070034", "38000014", "rep_boot_controller::init", "cbz w21, #0x2883c28 -> b #0x2883c28 (skip NTSC/PAL modal 1)"),
    ("NTSCPAL-boot-2", 0x02883FD0, 0x02883FD0, "55040034", "22000014", "rep_boot_controller::init", "cbz w21, #0x2884058 -> b #0x2884058 (skip NTSC/PAL modal 2)"),
]

NTSCPAL_GUARDS = [
    (0x00000000, 0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x02883B3C, 0x02883B3C, 12, "150040b9e00313aa96ce2294", "rep_boot_controller::init NTSC/PAL site 1 pre-guard"),
    (0x02883B4C, 0x02883B4C, 16, "f90400343f070071e0040054147c00f0", "rep_boot_controller::init NTSC/PAL site 1 post-guard"),
    (0x02883FC4, 0x02883FC4, 12, "150040b9e00313aa74cd2294", "rep_boot_controller::init NTSC/PAL site 2 pre-guard"),
    (0x02883FD4, 0x02883FD4, 16, "790300343f070071a0030054147c00f0", "rep_boot_controller::init NTSC/PAL site 2 post-guard"),
]

HS10BIT_OPROW_CODE_OFFS = (
    0x02579A20, 0x02579A44, 0x02579A64, 0x02579A84, 0x02579AA4, 0x02579AC4,
    0x02579AE4, 0x02579B04, 0x02579B24, 0x02579B44, 0x02579B64, 0x02579B84,
    0x02579BA0, 0x02579BC0, 0x02579BE0, 0x02579C00, 0x02579C20, 0x02579C44,
    0x02579C64, 0x02579C84, 0x02579CA4, 0x02579CC4, 0x02579CE4, 0x02579D04,
    0x02579D24, 0x02579D44, 0x02579D64, 0x02579D84, 0x02579DA0, 0x02579DC0,
    0x02579DDC, 0x02579DF8, 0x02579E14, 0x02579E34, 0x02579E54, 0x02579E74,
    0x02579E94, 0x02579EB4, 0x02579ED4, 0x02579EF4, 0x02579F14, 0x02579F34,
    0x02579F54,
)

HS10BIT_OPTION_ROW_DATA = [
    (0x04C38D5C, "f1820002ffffffff"),
    (0x04C38E9C, "25840002ffffffff"),
    (0x04C3FEBC, "f1820002ffffffff"),
    (0x04C3FFFC, "25840002ffffffff"),
    (0x04C453AC, "ca8e0002ffffffff"),
    (0x04C454EC, "f1820002ffffffff"),
    (0x04C4A66C, "ca8e0002ffffffff"),
    (0x04C4A7AC, "f1820002ffffffff"),
    (0x04C4E49C, "2d890002ffffffff"),
    (0x04C5239C, "f1820002ffffffff"),
    (0x04C524DC, "25840002ffffffff"),
    (0x04C5602C, "ca8e0002ffffffff"),
    (0x04C5616C, "f1820002ffffffff"),
]

HS10BIT_PATCHES = [
    ("HS10-rec-branch", 0x021BA988, 0x021BA988, "e1020054", "17000014", "RecSettingSelect", "b.ne #0x21ba9e4 -> b #0x21ba9e4 (skip 0x3e1 push on 0xc0)"),
    ("HS10-fmt-branch", 0x021C9798, 0x021C9798, "61040054", "23000014", "FileFormatSelect", "b.ne #0x21c9824 -> b #0x21c9824 (skip 0x3e1 push on 0xc0)"),
    ("HS10-get-1", 0x02377238, 0x02377238, "347c8052", "74858052", "caution_getter_1", "mov w20, #0x3e1 -> mov w20, #0x42b"),
    ("HS10-get-2", 0x02377334, 0x02377334, "347c8052", "74858052", "caution_getter_2", "mov w20, #0x3e1 -> mov w20, #0x42b"),
    ("HS10-get-3", 0x023773BC, 0x023773BC, "207c8052", "60858052", "caution_getter_3", "mov w0, #0x3e1 -> mov w0, #0x42b"),
    ("HS10-get-4", 0x0237740C, 0x0237740C, "207c8052", "60858052", "caution_getter_4", "mov w0, #0x3e1 -> mov w0, #0x42b"),
    ("HS10-get-5", 0x02377448, 0x02377448, "217c8052", "61858052", "caution_getter_5", "mov w1, #0x3e1 -> mov w1, #0x42b"),
    ("HS10-get-6", 0x02377490, 0x02377490, "207c8052", "60858052", "caution_getter_6", "mov w0, #0x3e1 -> mov w0, #0x42b"),
    ("HS10-get-7", 0x02377548, 0x02377548, "207c8052", "60858052", "caution_getter_7", "mov w0, #0x3e1 -> mov w0, #0x42b"),
    ("HS10-get-8", 0x02377598, 0x02377598, "207c8052", "60858052", "caution_getter_8", "mov w0, #0x3e1 -> mov w0, #0x42b"),
    ("HS10-get-9", 0x023775D4, 0x023775D4, "217c8052", "61858052", "caution_getter_9", "mov w1, #0x3e1 -> mov w1, #0x42b"),
    ("HS10-opt-top", 0x0257A14C, 0x0257A14C, "257c8052", "65858052", "fileformat_row_init_wrapper", "mov w5, #0x3e1 -> mov w5, #0x42b"),
] + [
    (f"HS10-optc-{i:02d}", va, va, "237c8052", "63858052", "fileformat_rows_init", "mov w3, #0x3e1 -> mov w3, #0x42b")
    for i, va in enumerate(HS10BIT_OPROW_CODE_OFFS, 1)
] + [
    (f"HS10-optd-{i:02d}", foff + SEG1_DELTA, foff, "e1030000", "2b040000", "option_row_table", "option row caution_id 0x3e1 -> 0x42b")
    for i, (foff, _pre) in enumerate(HS10BIT_OPTION_ROW_DATA, 1)
]

HS10BIT_GUARDS = [
    (0x00000000, 0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x021BA978, 0x021BA978, 16, "9c682f94e00314aad3812d94ff020371", "RecSettingSelect 0xc0 pre-guard"),
    (0x021C9788, 0x021C9788, 16, "182d2f94e00313aa4f462d94df020371", "FileFormatSelect 0xc0 pre-guard"),
    (0x02377230, 0x02377230,  8, "9f12007140528052", "caution_getter_1 pre-guard"),
    (0x0237732C, 0x0237732C,  8, "bf32007181f8ff54", "caution_getter_2 pre-guard"),
    (0x023773B4, 0x023773B4,  8, "6085805241000054", "caution_getter_3 pre-guard"),
    (0x02377404, 0x02377404,  8, "6085805241000054", "caution_getter_4 pre-guard"),
    (0x02377440, 0x02377440,  8, "570037949f120071", "caution_getter_5 pre-guard"),
    (0x02377488, 0x02377488,  8, "000040b91f000071", "caution_getter_6 pre-guard"),
    (0x02377540, 0x02377540,  8, "6085805241000054", "caution_getter_7 pre-guard"),
    (0x02377590, 0x02377590,  8, "6085805241000054", "caution_getter_8 pre-guard"),
    (0x023775CC, 0x023775CC,  8, "f4ff36949f120071", "caution_getter_9 pre-guard"),
    (0x02579A10, 0x02579A10, 16, "e50315aae40314aa62ae00f9e20316aa", "fileformat_rows_init pre-guard"),
    (0x02579F58, 0x02579F58, 16, "69faf497404c0190009844f901400091", "fileformat_rows_init post-guard"),
    (0x0257A138, 0x0257A138, 16, "fd7bbea9fd030091f30b00f9f30300aa", "fileformat_row_init_wrapper pre-guard"),
    (0x0257A150, 0x0257A150, 16, "aefdff97e00313aaf30b40f9fd7bc2a8", "fileformat_row_init_wrapper post-guard"),
] + [
    (foff - 8 + SEG1_DELTA, foff - 8, 8, pre, f"option_row_table pre-guard {i:02d}")
    for i, (foff, pre) in enumerate(HS10BIT_OPTION_ROW_DATA, 1)
]

SPECS = {
    "hs10bit_a6700_v1": {
        "prefix": "HS",
        "title": "A6700 2.00 XAVC HS 4:2:2 10bit caution suppression (0x3e1 -> 0x42b)",
        "timing_note": "Takes effect immediately in RAM (live in appFw.so memory; cold boot reverts to stock).",
        "caution_ids": {"old": "0x3e1", "new_no_caution": "0x42b"},
        "patches": HS10BIT_PATCHES,
        "guards": HS10BIT_GUARDS,
    },
    "ntscpal_a6700_v1": {
        "prefix": "NP",
        "title": "A6700 2.00 NTSC/PAL boot caution suppression (0x325/0x32d)",
        "timing_note": "Applies to warm standby/resume cycles only (not cold boot). Cold boot runs rep_boot_controller::init before USB upload.",
        "caution_ids": {"ntsc": "0x325", "pal": "0x32d", "no_caution": "0x42b"},
        "patches": NTSCPAL_PATCHES,
        "guards": NTSCPAL_GUARDS,
    },
}


def fmt_c_bytes(data: bytes) -> str:
    return "{ " + ", ".join(f"0x{b:02x}" for b in data) + " }"


def verify_layout_and_binary(design_name: str, appfw_path: Path | None) -> None:
    spec = SPECS[design_name]
    patch_spans = [(foff, foff + 4, pid) for pid, _va, foff, _o, _n, _fn, _note in spec["patches"]]
    for i, (s1, e1, n1) in enumerate(patch_spans):
        for s2, e2, n2 in patch_spans[i + 1:]:
            if s1 < e2 and s2 < e1:
                raise SystemExit(f"{design_name}: overlapping patches {n1} and {n2}")
    for va, foff, ln, exp_hex, note in spec["guards"]:
        if len(bytes.fromhex(exp_hex)) != ln:
            raise SystemExit(f"{design_name}: guard length mismatch for {note}")
        for s1, e1, n1 in patch_spans:
            if s1 < foff + ln and foff < e1:
                raise SystemExit(f"{design_name}: guard {note} overlaps patch {n1}")

    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: {sha} != {APPFW_SHA256}")
    for va, foff, ln, exp_hex, note in spec["guards"]:
        got = raw[foff:foff + ln].hex()
        if got != exp_hex:
            raise SystemExit(f"{design_name} guard mismatch @ {foff:#x} ({note}): {got} != {exp_hex}")
    for pid, va, foff, old_hex, _new_hex, _fn, _note in spec["patches"]:
        got = raw[foff:foff + 4].hex()
        if got != old_hex:
            raise SystemExit(f"{design_name} old bytes mismatch @ {foff:#x} ({pid}): {got} != {old_hex}")


def write_design(design_name: str) -> str:
    spec = SPECS[design_name]
    design = {
        "schema_version": 1,
        "design": design_name,
        "build": "a6700_200",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "title": spec["title"],
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "timing_note": spec["timing_note"],
        "target_library": "appFw.so",
        "persistent_writes": False,
        "caution_ids": spec["caution_ids"],
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code" if va < RODATA_START else ("data_rel_ro" if va != foff else "rodata"),
                "function": fn,
                "file_off": f"0x{foff:x}",
                "va": f"0x{va:x}",
                "old": old_hex,
                "new": new_hex,
                "code": va < RODATA_START,
                "note": note,
            }
            for pid, va, foff, old_hex, new_hex, fn, note in spec["patches"]
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{foff:x}",
                "va": f"0x{va:x}",
                "len": ln,
                "expected": exp_hex,
                "note": note,
            }
            for va, foff, ln, exp_hex, note in spec["guards"]
        ],
    }
    txt = json.dumps(design, indent=1) + "\n"
    DESIGNS_DIR.mkdir(parents=True, exist_ok=True)
    (DESIGNS_DIR / f"{design_name}.json").write_text(txt, encoding="utf8")
    (HERE / f"{design_name}.json").write_text(txt, encoding="utf8")
    build_id = hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    s0_entries = [
        f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_hex))}, {{ 0 }} }}, /* guard: {note} */"
        for va, foff, ln, exp_hex, note in spec["guards"] if va == foff
    ] + [
        f"    {{ 0x{va:x}, 4, 1, {fmt_c_bytes(bytes.fromhex(old_hex))}, {fmt_c_bytes(bytes.fromhex(new_hex))} }}, /* {pid} */"
        for pid, va, foff, old_hex, new_hex, _, _ in spec["patches"] if va == foff
    ]

    ds_entries = [
        (foff, f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_hex))}, {{ 0 }} }}, /* data guard: {note} */")
        for va, foff, ln, exp_hex, note in spec["guards"] if va != foff
    ] + [
        (foff, f"    {{ 0x{va:x}, 4, 1, {fmt_c_bytes(bytes.fromhex(old_hex))}, {fmt_c_bytes(bytes.fromhex(new_hex))} }}, /* {pid} */")
        for pid, va, foff, old_hex, new_hex, _, _ in spec["patches"] if va != foff
    ]

    pb_max = max(64, len(s0_entries) + 8, len(ds_entries) + 8)
    ds_block = (
        [
            f"#define PB_N_DS {len(ds_entries)}",
            "static const struct pb_site pb_ds[PB_N_DS] = {",
            *[line for _, line in ds_entries],
            "};",
            "static const u32 pb_ds_foff[PB_N_DS] = { " + ", ".join(f"0x{foff:x}" for foff, _ in ds_entries) + " };",
        ]
        if ds_entries
        else [
            "#define PB_N_DS 0",
            "static const struct pb_site pb_ds[1] = { { 0 } };",
            "static const u32 pb_ds_foff[1] = { 0 };",
        ]
    )

    hdr = "\n".join([
        "/* Generated by contrib/a6700/suppress_popups/build_suppress_popups_a6700.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILCE-6700 / A6700, firmware 2.00). */",
        f'#define PB_DESIGN "{design_name}"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        ds_block[0],
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"#define PB_MAX {pb_max}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        *ds_block[1:],
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    (HERE / f"expected_pb_{design_name}.h").write_text(hdr, encoding="utf8")
    return build_id


def compile_libs(design_name: str, build_id: str) -> None:
    prefix = SPECS[design_name]["prefix"]
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = CT6 / "helper_a6700" / f"libJit_a6700_{prefix}{lvl}.so"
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
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{design_name} {prefix}{lvl} size={out_so.stat().st_size} sha={sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build hs10bit_a6700_v1 and ntscpal_a6700_v1 designs and .so helpers.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional A6700 2.00 appFw.so path for verification")
    ap.add_argument("--compile", action="store_true", help="Compile libJit_a6700_{HS,NP}{36,37,38}.so via ziglang")
    args = ap.parse_args()

    appfw_path = args.appfw or (Path(os.environ["A6700_APPFW"]) if os.environ.get("A6700_APPFW") else None)
    for design_name in SPECS:
        verify_layout_and_binary(design_name, appfw_path)
        build_id = write_design(design_name)
        print(f"wrote {design_name} build_id={build_id}")
        if args.compile:
            compile_libs(design_name, build_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
