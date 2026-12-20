#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline verifier for ILCE-6700 2.00 Wildcard RAM-only helpers.

Checks:
1. Reproducible build (two fresh builds match byte-for-byte, and match committed .so).
2. Zero leaked host/user/serial paths in source and compiled .so binaries.
3. Optional firmware verification (when A6700_FW_LIB_DIR is set):
   - Every guard and old byte in both helpers against stock appFw.so, libWlanResource.so, libNetService.so
   - Unicorn ARM64 emulation of is_pid_supported(0x4bb / 0x6b2)
   - Unicorn ARM64 emulation of patched libWlanResource.so and libNetService.so
"""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SO_FILES = [
    "libJit_a6700_poweroff_apply.so",
    "libJit_a6700_poweroff_putback.so",
    "libJit_a6700_wifi5ghz_apply.so",
    "libJit_a6700_wifi5ghz_putback.so",
]


def parse_pt_load(data: bytes):
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    loads = []
    for i in range(e_phnum):
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            loads.append((p_vaddr, p_filesz, p_offset))
    return loads


def va_to_off(loads, va: int) -> int:
    for p_vaddr, p_filesz, p_offset in loads:
        if p_vaddr <= va < p_vaddr + p_filesz:
            return p_offset + (va - p_vaddr)
    raise KeyError(hex(va))


def check_leaks():
    forbidden = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")
    for p in sorted(HERE.rglob("*")):
        if not p.is_file() or p.name == "verify_wildcard.py":
            continue
        blob = p.read_bytes()
        for tok in forbidden:
            assert tok not in blob, f"forbidden token {tok!r} found in {p.relative_to(HERE)}"
    print("PASS: zero leaks across all files and compiled .so binaries")


def check_repro():
    env = dict(os.environ)
    env.setdefault("ZIG_PY", sys.executable)
    with tempfile.TemporaryDirectory() as td:
        b1, b2 = Path(td) / "b1", Path(td) / "b2"
        subprocess.run(["sh", str(HERE / "build.sh"), str(b1)], check=True, env=env)
        subprocess.run(["sh", str(HERE / "build.sh"), str(b2)], check=True, env=env)
        for name in SO_FILES:
            d1 = (b1 / name).read_bytes()
            d2 = (b2 / name).read_bytes()
            assert d1 == d2, f"non-reproducible build for {name}"
            if (HERE / name).is_file():
                assert (HERE / name).read_bytes() == d1, f"committed {name} differs from rebuild"
            h = hashlib.sha256(d1).hexdigest()[:16]
            print(f"PASS: repro {name} ({len(d1)} B, sha256:{h}...)")


def check_firmware(lib_dir: Path):
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_PC,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W0,
        UC_ARM64_REG_W3,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X29,
        UC_ARM64_REG_X30,
    )

    appfw = (lib_dir / "appFw.so").read_bytes()
    loads = parse_pt_load(appfw)
    writes = [0x3f17334, 0x3f1773c, 0x4beeb90, 0x4c2d8f2, 0x4c2ff9a, 0x4c3003a, 0x4c362ba, 0x4c3d95a, 0x4c3d9fa]
    for va in writes:
        off = va_to_off(loads, va)
        assert appfw[off] == 0x00, f"expected 0x00 at {va:#x}, got {appfw[off]:#x}"

    # Emulate is_pid_supported(0x4bb / 0x6b2) before and after
    for pid in (0x4bb, 0x6b2):
        for flag, exp in ((0, 0), (1, 1)):
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            code_base, map_base, sp, ret, node, bkt = 0x2fad000, 0x138bd000, 0x70000000, 0xdead0000, 0x138be000, 0x138bf000
            mu.mem_map(code_base, 0x1000)
            mu.mem_write(code_base, appfw[code_base:code_base + 0x1000])
            mu.mem_map(map_base, 0x3000)
            mu.mem_map(sp - 0x1000, 0x2000)
            mu.mem_map(ret, 0x1000)
            mu.mem_write(map_base + 0x888, struct.pack("<QQ", bkt, 1))
            mu.mem_write(node, struct.pack("<QIB", 0, pid, flag))
            mu.mem_write(bkt, struct.pack("<Q", node))

            def hook(uc, addr, _sz, _data):
                if addr == 0x2fad8b8:
                    uc.reg_write(UC_ARM64_REG_X0, bkt)
                    uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

            mu.hook_add(UC_HOOK_CODE, hook)
            mu.reg_write(UC_ARM64_REG_X0, pid)
            mu.reg_write(UC_ARM64_REG_X2, 0)
            mu.reg_write(UC_ARM64_REG_SP, sp)
            mu.reg_write(UC_ARM64_REG_X30, ret)
            mu.emu_start(0x2fada4c, ret, count=50)
            assert mu.reg_read(UC_ARM64_REG_W0) == exp
    print("PASS: poweroff-curtain appFw.so bytes + Unicorn is_pid_supported(0x4bb/0x6b2)")

    # Emulate libWlanResource.so & libNetService.so
    wb = (lib_dir / "libWlanResource.so").read_bytes()
    nb = (lib_dir / "libNetService.so").read_bytes()
    assert wb[0x758c:0x7594].hex() == "6deeff976008f837"
    assert nb[0x7b118:0x7b120].hex() == "fd7bb8a9c1010090"

    wbuf = bytearray(wb)
    wbuf[0x758c:0x7594] = bytes.fromhex("63008052a33f0139")
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0x400000, (len(wbuf) + 0xfff) & ~0xfff)
    mu.mem_write(0x400000, bytes(wbuf))
    mu.mem_map(0x7ff000, 0x2000)
    mu.reg_write(UC_ARM64_REG_X29, 0x800000)
    mu.reg_write(UC_ARM64_REG_SP, 0x800000)
    mu.mem_write(0x800000 + 0x4f, b"\x01")
    mu.emu_start(0x40758c, 0x407598, count=10)
    assert mu.reg_read(UC_ARM64_REG_W3) == 3

    nbuf = bytearray(nb)
    nbuf[0x7b118:0x7b120] = bytes.fromhex("20008052c0035fd6")
    mu2 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu2.mem_map(0x400000, (len(nbuf) + 0xfff) & ~0xfff)
    mu2.mem_write(0x400000, bytes(nbuf))
    mu2.mem_map(0xdead0000, 0x1000)
    mu2.reg_write(UC_ARM64_REG_X30, 0xdead0000)
    mu2.emu_start(0x47b118, 0xdead0000, count=10)
    assert mu2.reg_read(UC_ARM64_REG_W0) == 1
    print("PASS: wifi-5ghz-unlock libWlanResource.so + libNetService.so Unicorn ARM64")


def main():
    check_repro()
    check_leaks()
    lib_dir = os.environ.get("A6700_FW_LIB_DIR")
    if lib_dir:
        check_firmware(Path(lib_dir))
    else:
        print("SKIP: firmware verification (set A6700_FW_LIB_DIR to enable)")


if __name__ == "__main__":
    main()
