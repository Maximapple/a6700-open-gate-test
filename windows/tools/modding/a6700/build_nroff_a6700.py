#!/usr/bin/env python3
"""Build nroff_a6700_v1 (nrvoff, nrsoff, lim28off, nrslim28off) designs, headers, and ELF helpers for A6700 2.00.

All patch sites and verification guards reside strictly in cpapp-b.bin .text
(< 0xc13000); .rodata (>= 0xc13000) and BSS are never modified.
OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.arm_const import (
    UC_ARM_REG_FP,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_SB,
    UC_ARM_REG_SP,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
CT6_DIR = REPO_ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_DIR = CT6_DIR / "helper"
HELPER_A6700_DIR = CT6_DIR / "helper_a6700"
DESIGNS_DIR = REPO_ROOT / "windows/tools/modding/designs"

CPAPP_B_SHA256 = "61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559"
BASE = 0x108000
RODATA_SPLIT = 0x00C13000

SITE_NRV = (
    0x004B2A0C,
    "022a0ad0",
    "03e000bf",
    "ImageParam_Sync CamNrv bypass: cmp r2,#2; beq #0x4b2a26 -> b #0x4b2a16; nop (forces acm=0, dnr2=0, dnr3=0 -> CamNrv mode 1)",
)
SITE_NRS = (
    0x00380DA8,
    "7911f1b1",
    "7911f6e7",
    "CAMNRS::job_YC_CalcParam: ldrb.w r1,[sb,#0x179]; cbz r1,#0x380dea -> ldrb.w r1,[sb,#0x179]; b #0x380d9a (forces spatial NR zero output)",
)
SITE_LIM28 = (
    0x0038B1C0,
    "012801d1",
    "012800bf",
    "LIM28_ONOFF clamp gate: cmp r0,#1; bne #0x38b1c8 -> cmp r0,#1; nop (forces *r5 = 0)",
)

GUARDS_NRV = [
    (0x004B29FC, 16, "ImageParam_Sync pre-site guard reading [0x199eea0 + 0xad] debug flag and cmp r2,#3"),
    (0x004B2A10, 16, "ImageParam_Sync post-site switch and zero-NR case 1 guard"),
]
GUARDS_NRS = [
    (0x00380D98, 16, "CAMNRS::job_YC_CalcParam pre-site zero-output block and [sb, #0x179] load guard"),
    (0x00380DAC, 16, "CAMNRS::job_YC_CalcParam post-site branch guard"),
]
GUARDS_LIM28 = [
    (0x0038B1B0, 16, "LIM28 pre-site store and [r1, #0x17b] load guard"),
    (0x0038B1C4, 16, "LIM28 post-site zero store and adjacent [r1, #0x182] guard"),
]

VARIANTS = [
    ("V", "nrvoff_a6700_v1", "Temporal 3DNR bypass (CamNrv mode 1) in video", [SITE_NRV], GUARDS_NRV),
    ("Y", "nrsoff_a6700_v1", "Spatial NR bypass (CAMNRS::job_YC_CalcParam) in video", [SITE_NRS], GUARDS_NRS),
    ("H", "lim28off_a6700_v1", "High-ISO LIM28 spatial clamping limiter bypass in video", [SITE_LIM28], GUARDS_LIM28),
    (
        "Z",
        "nrslim28off_a6700_v1",
        "Spatial NR (CAMNRS) + high-ISO LIM28 bypass together in video",
        [SITE_NRS, SITE_LIM28],
        GUARDS_NRS + GUARDS_LIM28,
    ),
]


def setup_cpapp_unicorn(raw: bytes, sites: tuple[tuple[int, str, str, str], ...] = ()) -> Uc:
    """Map cpapp-b.bin in ARM Thumb-2 Unicorn with XN=0 (< 0xc13000) and UC_PROT_READ ONLY on >= 0xc13000."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    text_len = RODATA_SPLIT - BASE
    ro_len = ((len(raw) - text_len) + 0xFFF) & ~0xFFF

    mu.mem_map(BASE, text_len, UC_PROT_READ | UC_PROT_WRITE)
    mu.mem_write(BASE, raw[:text_len])
    mu.mem_map(RODATA_SPLIT, ro_len, UC_PROT_READ | UC_PROT_WRITE)
    mu.mem_write(RODATA_SPLIT, raw[text_len:])

    for addr, _, new_hex, _ in sites:
        assert BASE <= addr and addr + 4 <= RODATA_SPLIT
        mu.mem_write(addr, bytes.fromhex(new_hex))

    mu.mem_protect(BASE, text_len, UC_PROT_READ | UC_PROT_EXEC)
    mu.mem_protect(RODATA_SPLIT, ro_len, UC_PROT_READ)

    mu.mem_map(0x01800000, 0x00400000, UC_PROT_READ | UC_PROT_WRITE)  # BSS globals (0x0199eea0, etc.)
    mu.mem_map(0x20000000, 0x00100000, UC_PROT_READ | UC_PROT_WRITE)  # structs / stack
    mu.mem_map(0x30000000, 0x00001000, UC_PROT_READ | UC_PROT_EXEC)   # stop sentinel
    return mu


def verify_cpapp_unicorn(raw: bytes) -> dict:
    """Verify nrvoff, nrsoff, and lim28off in Thumb-2 Unicorn with .rodata >= 0xc13000 mapped UC_PROT_READ ONLY."""
    STOP = 0x30000000

    # 1. nrvoff: ImageParam_Sync (0x4b29ba -> 0x4b27f0) feeding CamNrv::SetMode (0x76cee0)
    def run_nrv(patched: bool) -> tuple[tuple[int, int, int], int]:
        mu = setup_cpapp_unicorn(raw, (SITE_NRV,) if patched else ())
        fp_obj = 0x20010000
        r6_obj = 0x20030000
        camnrv_obj = 0x20020000
        mu.mem_write(0x0199EEA0 + 0xAD, b"\x00")
        mu.reg_write(UC_ARM_REG_SP, 0x20080000)
        mu.reg_write(UC_ARM_REG_FP, fp_obj)
        mu.reg_write(UC_ARM_REG_R6, r6_obj)
        mu.reg_write(UC_ARM_REG_SB, 0)
        mu.emu_start(0x004B29BA | 1, 0x004B27F0, count=100)
        acm, dnr2, dnr3 = bytes(mu.mem_read(fp_obj + 0x1904, 3))

        mode_arg = acm | (dnr2 << 8) | (dnr3 << 16)
        mu.reg_write(UC_ARM_REG_SP, 0x20080000)
        mu.reg_write(UC_ARM_REG_LR, STOP | 1)
        mu.reg_write(UC_ARM_REG_R0, camnrv_obj)
        mu.reg_write(UC_ARM_REG_R1, mode_arg)
        mu.emu_start(0x0076CEE0 | 1, STOP, count=200)
        mode_val = struct.unpack("<I", bytes(mu.mem_read(camnrv_obj + 0x20, 4)))[0]
        return (acm, dnr2, dnr3), mode_val

    nrv_stock = run_nrv(patched=False)
    nrv_patch = run_nrv(patched=True)
    assert nrv_stock == ((1, 1, 0), 4), nrv_stock
    assert nrv_patch == ((0, 0, 0), 1), nrv_patch

    # 2. nrsoff: CAMNRS::job_YC_CalcParam (0x380da6 -> 0x380dea or 0x380f8a)
    def run_nrs(patched: bool) -> tuple[int, list[int]]:
        mu = setup_cpapp_unicorn(raw, (SITE_NRS,) if patched else ())
        sb_obj = 0x20010000
        out_r6 = 0x20020000
        mu.mem_write(sb_obj + 0x179, b"\x00")
        mu.mem_write(out_r6, struct.pack("<5I", 0x11, 0x22, 0x33, 0x44, 0x55667788))
        stopped_at = [0]

        def on_code(uc, addr, _sz, _ud):
            if addr in (0x00380DEA, 0x00380F8A):
                stopped_at[0] = addr
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, on_code)
        mu.reg_write(UC_ARM_REG_SP, 0x20080000)
        mu.reg_write(UC_ARM_REG_SB, sb_obj)
        mu.reg_write(UC_ARM_REG_R6, out_r6)
        mu.emu_start(0x00380DA6 | 1, 0x00380F90, count=100)
        return stopped_at[0], list(struct.unpack("<5I", bytes(mu.mem_read(out_r6, 20))))

    nrs_stock = run_nrs(patched=False)
    nrs_patch = run_nrs(patched=True)
    assert nrs_stock == (0x00380DEA, [0x11, 0x22, 0x33, 0x44, 0x55667788]), nrs_stock
    assert nrs_patch == (0x00380F8A, [0, 0, 0, 0x44, 0x00007788]), nrs_patch

    # 3. lim28off: LIM28 clamp check (0x38b1bc -> 0x38b1c8)
    def run_lim28(patched: bool) -> int:
        mu = setup_cpapp_unicorn(raw, (SITE_LIM28,) if patched else ())
        r1_obj = 0x20010000
        r5_out = 0x20020000
        mu.mem_write(r1_obj + 0x17B, b"\x00")
        mu.mem_write(r5_out, struct.pack("<I", 7))
        mu.reg_write(UC_ARM_REG_SP, 0x20080000)
        mu.reg_write(UC_ARM_REG_R1, r1_obj)
        mu.reg_write(UC_ARM_REG_R5, r5_out)
        mu.emu_start(0x0038B1BC | 1, 0x0038B1C8, count=50)
        return struct.unpack("<I", bytes(mu.mem_read(r5_out, 4)))[0]

    lim_stock = run_lim28(patched=False)
    lim_patch = run_lim28(patched=True)
    assert lim_stock == 7, lim_stock
    assert lim_patch == 0, lim_patch

    return {
        "nrv_stock": {"acm_dnr2_dnr3": list(nrv_stock[0]), "camnrv_mode": nrv_stock[1]},
        "nrv_patched": {"acm_dnr2_dnr3": list(nrv_patch[0]), "camnrv_mode": nrv_patch[1]},
        "nrs_stock_stop": hex(nrs_stock[0]),
        "nrs_patched_stop": hex(nrs_patch[0]),
        "lim28_stock": lim_stock,
        "lim28_patched": lim_patch,
    }


def build_artifacts(
    cpapp_path: Path | None,
    sencore_path: Path | None,
    skip_unicorn: bool = False,
    compile_so: bool = True,
) -> dict:
    raw = cpapp_path.read_bytes() if cpapp_path is not None else None
    if raw is not None:
        sha = hashlib.sha256(raw).hexdigest()
        if sha != CPAPP_B_SHA256:
            raise SystemExit(f"cpapp-b.bin SHA-256 mismatch: {sha} != {CPAPP_B_SHA256}")

    emu = verify_cpapp_unicorn(raw) if (raw is not None and not skip_unicorn) else {}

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
    hx = lambda b: ", ".join(f"0x{x:02x}" for x in b)
    pins = {}
    DESIGNS_DIR.mkdir(parents=True, exist_ok=True)

    for letter, name, title, site_specs, guard_specs in VARIANTS:
        sites = []
        for addr, old_hex, new_hex, what in site_specs:
            ob = bytes.fromhex(old_hex)
            nb = bytes.fromhex(new_hex)
            assert BASE <= addr and addr + 4 <= RODATA_SPLIT
            assert addr % 4 == 0 and (addr & 63) <= 60
            assert len(ob) == len(nb) == 4 and ob != nb
            if raw is not None:
                actual = raw[addr - BASE : addr - BASE + 4]
                assert actual == ob, f"{name} {addr:#x}: got {actual.hex()}, expected {old_hex}"
            sites.append({"ram_address": hex(addr), "old": old_hex, "new": new_hex, "what": what})

        guards = []
        for gaddr, glen, gwhat in guard_specs:
            assert BASE <= gaddr and gaddr + glen <= RODATA_SPLIT
            assert 0 < glen <= 16
            for s_addr, _, _, _ in site_specs:
                assert not (gaddr < s_addr + 4 and s_addr < gaddr + glen), f"guard {gaddr:#x} overlaps site {s_addr:#x}"
            if raw is not None:
                gb = raw[gaddr - BASE : gaddr - BASE + glen]
            else:
                raise SystemExit(f"Need A6700_CPAPP_B to extract guard bytes for {name}")
            guards.append({"ram_address": hex(gaddr), "bytes": gb.hex(), "what": gwhat})

        design = {
            "design": name,
            "build": "a6700_200",
            "camera": "ILCE-6700 (A6700), firmware 2.00",
            "kind": "ram_words",
            "title": title,
            "artifact_sha256": CPAPP_B_SHA256,
            "generated_by": "windows/tools/modding/a6700/build_nroff_a6700.py",
            "status": "OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE",
            "persistence": "volatile RAM only; cold boot returns to stock",
            "sites": sites,
            "guards": guards,
            "restore": f"put back ({letter}17), or cold boot (battery out for 10 seconds)",
        }
        design_path = DESIGNS_DIR / f"{name}.json"
        design_path.write_text(json.dumps(design, indent=1) + "\n", encoding="utf-8")

        header_name = f"expected_words_{name}.h"
        header_path = HELPER_DIR / header_name
        hdr = [
            f"/* Generated by windows/tools/modding/a6700/build_nroff_a6700.py from modding/designs/{name}.json (A6700 2.00). Do not edit. */",
            f"/* Words of the coprocessor's RAM code (cpapp-b.bin 2.00): {len(sites)} site(s), {len(guards)} guard(s). */",
            f'#define WORDS_DESIGN "{name}"',
            "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
            "static const struct ram_word ram_words[] = {",
        ]
        for s in sites:
            s_addr = s["ram_address"]
            s_old = hx(bytes.fromhex(s["old"]))
            s_new = hx(bytes.fromhex(s["new"]))
            hdr.append(f"    {{ {s_addr}, {{ {s_old} }}, {{ {s_new} }} }},")
        hdr += [
            "};",
            "/* bytes beside the sites that must be as listed before anything is written */",
            "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
            "static const struct ram_guard ram_guards[] = {",
        ]
        for g in guards:
            gb = bytes.fromhex(g["bytes"])
            padded = gb + bytes(16 - len(gb))
            g_addr = g["ram_address"]
            g_hex = hx(padded)
            hdr.append(f"    {{ {g_addr}, {len(gb)}, {{ {g_hex} }} }},")
        hdr.append("};")
        header_path.write_text("\n".join(hdr) + "\n", encoding="utf-8")

        if compile_so:
            if sencore_path is None or not sencore_path.is_file():
                raise SystemExit("Need --libsencore / A6700_LIBSENCORE to compile libJit_a6700_{V,Y,H,Z}{16,17}.so")
            for lvl in (16, 17):
                out = HELPER_A6700_DIR / f"libJit_a6700_{letter}{lvl}.so"
                subprocess.run(
                    cc
                    + [
                        f"-DLEVEL={lvl}",
                        f'-DWORDS_H="{header_name}"',
                        "readcheck.c",
                        str(sencore_path),
                        "-o",
                        str(out),
                    ],
                    cwd=str(HELPER_DIR),
                    check=True,
                )
                b = out.read_bytes()
                pins[f"{letter}{lvl}"] = {"file": out.name, "sha256": hashlib.sha256(b).hexdigest(), "size": len(b)}

    return {"emu": emu, "pins": pins}


def main() -> int:
    ap = argparse.ArgumentParser(description="Build nroff_a6700_v1 (V/Y/H/Z) designs, headers, and ELF helpers.")
    ap.add_argument("--cpapp", type=Path, default=None, help="Path to A6700 2.00 cpapp-b.bin")
    ap.add_argument("--libsencore", type=Path, default=None, help="Path to A6700 2.00 libsencore.so")
    ap.add_argument("--skip-unicorn", action="store_true", help="Skip Thumb-2 Unicorn verification")
    ap.add_argument("--no-compile", action="store_true", help="Skip .so compilation")
    args = ap.parse_args()

    cp = args.cpapp or (Path(os.environ["A6700_CPAPP_B"]) if os.environ.get("A6700_CPAPP_B") else None)
    sen = args.libsencore or (Path(os.environ["A6700_LIBSENCORE"]) if os.environ.get("A6700_LIBSENCORE") else None)
    res = build_artifacts(cp, sen, skip_unicorn=args.skip_unicorn, compile_so=not args.no_compile)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
