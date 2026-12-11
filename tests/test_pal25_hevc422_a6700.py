"""Offline Unicorn tests for pal25_hevc_422_a6700_v1 (A6700 2.00)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import struct
from pathlib import Path

import unicorn as U
import unicorn.arm64_const as A64
from elftools.elf.elffile import ELFFile

REPO = Path(__file__).resolve().parents[1]
HDIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_a6700"
DES = REPO / "windows/tools/modding/designs/pal25_hevc_422_a6700_v1.json"

APPFW_VA = 0x7F10000000
LIB_VA = 0x7F00000000
RET_VA = 0x7000003000
STACK_VA = 0x7000200000
LEAK_PATTERNS = [re.compile(p) for p in ("/U" + "sers/", r"\." + "para" + "dev", "camera" + "_private", "D08D60" + "1F53D9", "/t" + "mp/(?!jiritsu|jbusy)")]


def _appfw_path() -> Path:
    env = os.environ.get("A6700_APPFW")
    if env and Path(env).is_file():
        return Path(env)
    for k in ("A6700_FW_DIR", "A6700_FW_DEV", "A6700_FW"):
        v = os.environ.get(k)
        if v:
            for rel in ("nflasha15_unpacked/lib/appFw.so", "nflasha15/lib/appFw.so"):
                p = Path(v) / rel
                if p.is_file():
                    return p
    raise AssertionError("Set A6700_APPFW or A6700_FW_DIR")


def _run_pal25(so_bytes: bytes, appfw_seg0: bytearray, allow_mprotect: bool = True) -> tuple[str, list[tuple[int, int, int]]]:
    mu = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)

    # Sparse map of appFw.so PT_LOAD[0] (0x0..0x2000 for header + 0x3526000..0x352c000 for target pages)
    hdr_page = bytes(appfw_seg0[:0x1000])
    page_a = bytearray(appfw_seg0[0x3526000:0x3527000])
    page_b = bytearray(appfw_seg0[0x352A000:0x352B000])

    mu.mem_map(APPFW_VA, 0x1000, U.UC_PROT_READ | U.UC_PROT_EXEC)
    mu.mem_write(APPFW_VA, hdr_page)
    mu.mem_map(APPFW_VA + 0x3526000, 0x1000, U.UC_PROT_READ | U.UC_PROT_EXEC)
    mu.mem_write(APPFW_VA + 0x3526000, bytes(page_a))
    mu.mem_map(APPFW_VA + 0x352A000, 0x1000, U.UC_PROT_READ | U.UC_PROT_EXEC)
    mu.mem_write(APPFW_VA + 0x352A000, bytes(page_b))

    ef = ELFFile(io.BytesIO(so_bytes))
    max_end = max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
    span = (max_end + 0xFFF) & ~0xFFF
    mu.mem_map(LIB_VA, max(span, 0x20000))
    for seg in ef.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            mu.mem_write(LIB_VA + seg["p_vaddr"], so_bytes[seg["p_offset"] : seg["p_offset"] + seg["p_filesz"]])
    for sname in (".rela.dyn", ".rela.plt"):
        sec = ef.get_section_by_name(sname)
        if not sec:
            continue
        for r in sec.iter_relocations():
            if r["r_info_type"] == 1027:
                mu.mem_write(LIB_VA + r["r_offset"], struct.pack("<Q", LIB_VA + r["r_addend"]))

    mu.mem_map(0x7000000000, 0x10000)
    mu.mem_map(STACK_VA - 0x40000, 0x50000)

    maps_bytes = (
        f"{APPFW_VA:x}-{APPFW_VA + 0x4480000:x} r-xp 00000000 00:01 100 /usr/lib/appFw.so\n"
    ).encode()
    files_out: dict[int, bytearray] = {}
    maps_pos = [0]
    mprotect_calls: list[tuple[int, int, int]] = []

    def on_intr(uc, intno, user_data):
        x8 = uc.reg_read(A64.UC_ARM64_REG_X8)
        x0 = uc.reg_read(A64.UC_ARM64_REG_X0)
        x1 = uc.reg_read(A64.UC_ARM64_REG_X1)
        x2 = uc.reg_read(A64.UC_ARM64_REG_X2)
        if x8 == 56:  # openat
            p = uc.mem_read(x1, 128).split(b"\x00", 1)[0].decode("ascii", "replace")
            if p == "/tmp_wbshd/readcheck_result.txt":
                if 10 in files_out and (x2 & 0xC0):
                    uc.reg_write(A64.UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
                    return
                files_out[10] = bytearray()
                uc.reg_write(A64.UC_ARM64_REG_X0, 10)
            elif p == "/proc/self/maps":
                maps_pos[0] = 0
                uc.reg_write(A64.UC_ARM64_REG_X0, 8)
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif x8 == 63:  # read
            if x0 == 8:
                chunk = maps_bytes[maps_pos[0] : maps_pos[0] + x2]
                maps_pos[0] += len(chunk)
                uc.mem_write(x1, chunk)
                uc.reg_write(A64.UC_ARM64_REG_X0, len(chunk))
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif x8 == 64:
            if x0 in files_out:
                files_out[x0].extend(uc.mem_read(x1, x2))
                uc.reg_write(A64.UC_ARM64_REG_X0, x2)
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif x8 == 57:
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif x8 == 175:
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif x8 == 226:  # mprotect
            assert allow_mprotect, "mprotect called during read-only check"
            mprotect_calls.append((x0, x1, x2))
            uc_prot = 0
            if x2 & 1: uc_prot |= U.UC_PROT_READ
            if x2 & 2: uc_prot |= U.UC_PROT_WRITE
            if x2 & 4: uc_prot |= U.UC_PROT_EXEC
            uc.mem_protect(x0, x1, uc_prot)
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(A64.UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(U.UC_HOOK_INTR, on_intr)

    init_arr = ef.get_section_by_name(".init_array")
    ctors = struct.unpack("<" + "Q" * (init_arr["sh_size"] // 8), mu.mem_read(LIB_VA + init_arr["sh_addr"], init_arr["sh_size"]))
    for caddr in ctors:
        if caddr == 0:
            continue
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK_VA)
        mu.reg_write(A64.UC_ARM64_REG_X30, RET_VA)
        mu.emu_start(caddr, RET_VA)

    appfw_seg0[0x3526000:0x3527000] = mu.mem_read(APPFW_VA + 0x3526000, 0x1000)
    appfw_seg0[0x352A000:0x352B000] = mu.mem_read(APPFW_VA + 0x352A000, 0x1000)
    return bytes(files_out.get(10, b"")).decode("utf8", "replace"), mprotect_calls


def test_design_and_binaries_clean():
    des = json.loads(DES.read_text(encoding="utf8"))
    assert des["design"] == "pal25_hevc_422_a6700_v1"
    assert des["build"] == "a6700_200"
    assert des["persistent_writes"] is False
    for step in ("pal25hevc36", "pal25hevc37", "pal25hevc38"):
        p = HDIR / f"libJit_a6700_{step}.so"
        raw = p.read_bytes()
        assert len(raw) <= 65520, (step, len(raw))
        txt = raw.decode("latin1")
        for pat in LEAK_PATTERNS:
            assert not pat.search(txt), f"Leak {pat.pattern} in {p.name}"


def test_unicorn_pal25hevc_36_37_38_lifecycle():
    raw = _appfw_path().read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
    seg0 = bytearray(raw[:0x3530000])
    seg0_orig = bytes(seg0)

    so36 = (HDIR / "libJit_a6700_pal25hevc36.so").read_bytes()
    so37 = (HDIR / "libJit_a6700_pal25hevc37.so").read_bytes()
    so38 = (HDIR / "libJit_a6700_pal25hevc38.so").read_bytes()

    out36, mp36 = _run_pal25(so36, seg0, allow_mprotect=False)
    assert mp36 == [] and "verdict: READY:" in out36

    out37, mp37 = _run_pal25(so37, seg0)
    assert "DONE:" in out37 and len(mp37) >= 4
    assert seg0[0x3526734:0x3526738] == bytes.fromhex("e0008052")
    assert seg0[0x352AA48:0x352AA4C] == bytes.fromhex("e0008052")

    # Verify patched instructions actually compute w0 == 7 in ARM64 Unicorn
    mu = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
    mu.mem_map(0x3526000, 0x6000, U.UC_PROT_READ | U.UC_PROT_EXEC)
    mu.mem_write(0x3526000, bytes(seg0[0x3526000:0x352C000]))
    mu.mem_map(0x4000000, 0x2000)
    mu.reg_write(A64.UC_ARM64_REG_X21, 0x4000100)
    mu.emu_start(0x3526734, 0x3526720)  # mov w0, #7; b 0x352671c (str w0, [x21]; b 0x3526740)
    assert struct.unpack("<I", mu.mem_read(0x4000100, 4))[0] == 7

    out36_a, _ = _run_pal25(so36, seg0, allow_mprotect=False)
    assert "verdict: APPLIED:" in out36_a

    out37_2, _ = _run_pal25(so37, seg0)
    assert "NOTHING TO DO" in out37_2

    out38, mp38 = _run_pal25(so38, seg0)
    assert "DONE:" in out38 and len(mp38) >= 4
    assert bytes(seg0) == seg0_orig

    # Guard tamper refusal
    bad_seg0 = bytearray(seg0_orig)
    bad_seg0[0x352AA30] ^= 0xFF
    out_bad, _ = _run_pal25(so37, bad_seg0)
    assert "nothing is written" in out_bad or "!!" in out_bad
    assert bad_seg0[0x352AA48:0x352AA4C] == bytes.fromhex("40008052")
