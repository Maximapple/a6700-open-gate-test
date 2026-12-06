#!/usr/bin/env python3
"""Generate battpct_a6700_v1 design JSON, PB_H C header, and B36/B37/B38 ELF helpers for A6700 2.00.

Unlocks third-party / non-InfoLITHIUM battery percentage display and skips repeated
caution popups (#0x3e7 / #0x2fc) by patching the 10 local NG-dependent percentage
suppression checks and 4 accepted-caution reads in appFw.so PT_LOAD[0] (volatile RAM only,
OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
DESIGN_OUT = ROOT / "windows/tools/modding/designs/battpct_a6700_v1.json"
CT6_DIR = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_DIR = CT6_DIR / "helper"
HELPER_A6700_DIR = CT6_DIR / "helper_a6700"
HEADER_OUT = HELPER_DIR / "expected_pb_battpct_a6700_v1.h"
HEADER_PATH_NAME = HEADER_OUT.name

APPFW_SHA256 = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"

# 14 sites in appFw.so PT_LOAD[0] (file offset == virtual address):
# - 10 percentage display sites (translator_battery_using, translator_battery_sub,
#   translator_battery_total_amount): force NG flag read -> mov wN, #0
# - 4 accepted-caution reads (after bl #0x2f72878, is_3rd_party_battery_caution_accepted): force -> mov wN, #1
PATCHES = [
    ("PCT-using-1", 0x02C64808, "81924039", "01008052", "translator_battery_using::translate", "percentage_display: ldrb w1, [x20, #0x24] -> mov w1, #0"),
    ("PCT-using-2", 0x02C64AE4, "80924039", "00008052", "translator_battery_using::translate", "percentage_display: ldrb w0, [x20, #0x24] -> mov w0, #0"),
    ("PCT-sub-1",   0x02C64B78, "81924039", "01008052", "translator_battery_sub::translate", "percentage_display: ldrb w1, [x20, #0x24] -> mov w1, #0"),
    ("PCT-sub-2",   0x02C64E54, "80924039", "00008052", "translator_battery_sub::translate", "percentage_display: ldrb w0, [x20, #0x24] -> mov w0, #0"),
    ("PCT-tot-1",   0x02C64FC8, "80924039", "00008052", "translator_battery_total_amount::translate", "percentage_display: ldrb w0, [x20, #0x24] -> mov w0, #0"),
    ("PCT-tot-2",   0x02C64FD0, "80424139", "00008052", "translator_battery_total_amount::translate", "percentage_display: ldrb w0, [x20, #0x50] -> mov w0, #0"),
    ("PCT-tot-3",   0x02C64FEC, "80924039", "00008052", "translator_battery_total_amount::translate", "percentage_display: ldrb w0, [x20, #0x24] -> mov w0, #0"),
    ("PCT-tot-4",   0x02C64FF4, "81424139", "01008052", "translator_battery_total_amount::translate", "percentage_display: ldrb w1, [x20, #0x50] -> mov w1, #0"),
    ("PCT-tot-5",   0x02C650C4, "80924039", "00008052", "translator_battery_total_amount::translate", "percentage_display: ldrb w0, [x20, #0x24] -> mov w0, #0"),
    ("PCT-tot-6",   0x02C65128, "80924039", "00008052", "translator_battery_total_amount::translate", "percentage_display: ldrb w0, [x20, #0x24] -> mov w0, #0"),
    ("CTN-using",   0x02216260, "00004039", "20008052", "0x2216234", "using battery caution #0x3e7: ldrb w0, [x0] -> mov w0, #1"),
    ("CTN-sub",     0x022162D4, "00004039", "20008052", "0x22162a8", "secondary battery caution #0x3e7: ldrb w0, [x0] -> mov w0, #1"),
    ("CTN-start-A", 0x0288389C, "16004039", "36008052", "0x288387c", "startup caution path A: ldrb w22, [x0] -> mov w22, #1"),
    ("CTN-start-B", 0x02883D04, "1C004039", "3C008052", "0x2883ce4", "startup caution path B: ldrb w28, [x0] -> mov w28, #1"),
]

# Verification guards in appFw.so PT_LOAD[0] (strictly non-overlapping with PATCHES):
GUARDS = [
    (0x0000000, 16, bytes.fromhex("7f454c46020101030000000000000000"), "ELF64 header magic"),
    (0x221624C, 16, bytes.fromhex("d1853c94f0a9359400004039c0010034"), "using battery caution pre-site guard"),
    (0x22162C0, 16, bytes.fromhex("b4853c94dda9359400004039c0010034"), "secondary battery caution pre-site guard"),
    (0x2883884, 16, bytes.fromhex("63f41b941600403956010034e00313aa"), "startup caution path A pre-site guard"),
    (0x2883CEC, 16, bytes.fromhex("49f31b941c0040391c010034e00313aa"), "startup caution path B pre-site guard"),
    (0x2C647F4, 16, bytes.fromhex("60320139803241396036013900008052"), "translator_battery_using pre-site guard"),
    (0x2C64B64, 16, bytes.fromhex("3f000071803241396036013900008052"), "translator_battery_sub pre-site guard"),
    (0x2C64FB4, 16, bytes.fromhex("0008611e0000681e604a00b980008052"), "translator_battery_total_amount pre-site guard"),
]


def verify_layout_and_binary(appfw_path: Path | None) -> None:
    for go, gl, _, note in GUARDS:
        for pid, off, *_ in PATCHES:
            if go < off + 4 and off < go + gl:
                raise SystemExit(f"Guard 0x{go:x} ({note}) overlaps patch {pid} 0x{off:x}")
    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    for off, length, expected, note in GUARDS:
        actual = raw[off:off + length]
        if actual != expected:
            raise SystemExit(f"Guard mismatch at 0x{off:x} ({note}): got {actual.hex()}, expected {expected.hex()}")
    for pid, off, old_h, _, _, _ in PATCHES:
        old_b = bytes.fromhex(old_h)
        actual = raw[off:off + len(old_b)]
        if actual != old_b:
            raise SystemExit(f"Site mismatch at 0x{off:x} ({pid}): got {actual.hex()}, expected {old_h}")


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def write_outputs(compile_so: bool = True) -> dict:
    design = {
        "schema_version": 1,
        "design": "battpct_a6700_v1",
        "build": "a6700_200",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "title": "Non-InfoLITHIUM battery percentage and caution bypass (volatile RAM)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE",
        "persistence": "volatile RAM only; cold boot returns to stock",
        "scope": "Local NG-dependent percentage suppression and four accepted-caution reads only. No authentication, charging, temperature or shutdown patch.",
        "target_library": "appFw.so",
        "persistent_writes": False,
        "artifact_sha256": {
            "appFw.so": APPFW_SHA256,
        },
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code",
                "function": fn,
                "file_off": f"0x{off:x}",
                "va": f"0x{off:x}",
                "length": 4,
                "old": old_h.lower(),
                "new": new_h.lower(),
                "note": note,
            }
            for pid, off, old_h, new_h, fn, note in PATCHES
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{off:x}",
                "va": f"0x{off:x}",
                "length": length,
                "bytes": expected.hex(),
                "note": note,
            }
            for off, length, expected, note in GUARDS
        ],
    }
    build_id = hashlib.sha256(json.dumps(design, sort_keys=True).encode("utf-8")).hexdigest()[:32]
    design["build_id"] = build_id
    DESIGN_OUT.parent.mkdir(parents=True, exist_ok=True)
    DESIGN_OUT.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")

    s0_entries = [
        f'    {{ 0x{off:x}, {length}, 0, {fmt_c_bytes(expected)}, {fmt_c_bytes(b"")} }}, /* {note} */'
        for off, length, expected, note in GUARDS
    ]
    for pid, off, old_h, new_h, _, _ in PATCHES:
        old_b = bytes.fromhex(old_h)
        new_b = bytes.fromhex(new_h)
        s0_entries.append(
            f"    {{ 0x{off:x}, {len(old_b)}, 1, {fmt_c_bytes(old_b)}, {fmt_c_bytes(new_b)} }}, /* {pid} */"
        )

    header = "\n".join([
        "/* Generated by windows/tools/modding/a6700/build_battpct_a6700.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILCE-6700 A6700, firmware 2.00). */",
        "/* OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE. */",
        '#define PB_DESIGN "battpct_a6700_v1"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        "#define PB_MAX 32",
        f"static const struct pb_site pb_s0[{len(s0_entries)}] = {{",
        *s0_entries,
        "};",
        "static const struct pb_site pb_ds[1] = { { 0 } };",
        "static const u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    HEADER_OUT.write_text(header, encoding="utf8")

    pins = {}
    if compile_so:
        cc = [
            sys.executable,
            "-m",
            "ziglang",
            "cc",
            "-target",
            "aarch64-linux-gnu",
            "-std=gnu11",
            "-O1",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-shared",
            "-nostdlib",
            "-ffreestanding",
            "-fno-stack-protector",
            "-fno-builtin",
            "-fno-asynchronous-unwind-tables",
            "-Wl,-soname,libJit.so",
            "-Wl,--no-undefined",
            "-Wl,-z,now",
            "-g0",
            "-s",
            "-Wl,-z,max-page-size=4096",
        ]
        for lvl in (36, 37, 38):
            out = HELPER_A6700_DIR / f"libJit_a6700_B{lvl}.so"
            subprocess.run(
                cc + [f"-DLEVEL={lvl}", f'-DPB_H="{HEADER_PATH_NAME}"', "readcheck.c", "-o", str(out)],
                cwd=str(HELPER_DIR),
                check=True,
            )
            b = out.read_bytes()
            pins[f"B{lvl}"] = {"file": out.name, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)}
    return {"build_id": build_id, "pins": pins}


def main() -> int:
    ap = argparse.ArgumentParser(description="Build battpct_a6700_v1 design JSON, PB_H header, and B36/B37/B38 .so helpers.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional unpacked A6700 2.00 appFw.so path for byte verification")
    ap.add_argument("--no-compile", action="store_true", help="Skip ziglang compilation of libJit_a6700_B{36,37,38}.so")
    args = ap.parse_args()

    appfw_path = args.appfw or (Path(os.environ["A6700_APPFW"]) if os.environ.get("A6700_APPFW") else None)
    verify_layout_and_binary(appfw_path)
    res = write_outputs(compile_so=not args.no_compile)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
