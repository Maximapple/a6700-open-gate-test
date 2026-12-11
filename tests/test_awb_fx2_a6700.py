"""Offline Unicorn & structural tests for awb_fx2_a6700_v1 (A6700 2.00)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from pathlib import Path

import unicorn as U
import unicorn.arm64_const as A64
import unicorn.arm_const as A32
from elftools.elf.elffile import ELFFile

REPO = Path(__file__).resolve().parents[1]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HDIR = CT6 / "helper_a6700"
DES = REPO / "windows/tools/modding/designs/awb_fx2_a6700_v1.json"

CP_BASE = 0x108000
DMM_PHYS = 0x401200000
DMM_HDL = 0x42
ALLOC_VA = 0x7000000000
FREE_VA = 0x7000001000
XFER_VA = 0x7000002000
RET_VA = 0x7000003000
STACK_VA = 0x7000200000
LIB_VA = 0x7F00000000

LEAK_PATTERNS = [re.compile(p) for p in ("/U" + "sers/", r"\." + "para" + "dev", "camera" + "_private", "D08D60" + "1F53D9", "/t" + "mp/(?!jiritsu|jbusy)")]


def _cpapp_path() -> Path:
    env = os.environ.get("A6700_CPAPP_B")
    if env and Path(env).is_file():
        return Path(env)
    for k in ("A6700_FW_DIR", "A6700_FW_DEV", "A6700_FW"):
        v = os.environ.get(k)
        if v:
            for rel in ("nflasha8_unpacked/cpapp-b.bin", "nflasha8/cpapp-b.bin"):
                p = Path(v) / rel
                if p.is_file():
                    return p
    raise AssertionError("Set A6700_CPAPP_B or A6700_FW_DIR")


def _run_so_in_unicorn(so_bytes: bytes, cp_mem: bytearray, allow_writes: bool = True) -> tuple[str, list[tuple[int, int, bytes]]]:
    mu = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
    import io
    ef = ELFFile(io.BytesIO(so_bytes))
    max_end = max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
    span = (max_end + 0xFFF) & ~0xFFF
    mu.mem_map(LIB_VA, max(span, 0x20000))
    for seg in ef.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            va = seg["p_vaddr"]
            fo = seg["p_offset"]
            fsz = seg["p_filesz"]
            mu.mem_write(LIB_VA + va, so_bytes[fo:fo + fsz])

    # Relocate GOT/RELA
    for sec_name in (".rela.dyn", ".rela.plt"):
        sec = ef.get_section_by_name(sec_name)
        if not sec:
            continue
        dynsym = ef.get_section_by_name(".dynsym")
        for r in sec.iter_relocations():
            rt = r["r_info_type"]
            off = r["r_offset"]
            if rt == 1027:  # R_AARCH64_RELATIVE
                mu.mem_write(LIB_VA + off, struct.pack("<Q", LIB_VA + r["r_addend"]))
            elif rt in (1025, 1026):  # GLOB_DAT / JUMP_SLOT
                name = dynsym.get_symbol(r["r_info_sym"]).name
                sym_map = {
                    "_Z9dmm_allocjPj": ALLOC_VA,
                    "_Z8dmm_freej": FREE_VA,
                    "sen_dma_transfer": XFER_VA,
                }
                if name in sym_map:
                    mu.mem_write(LIB_VA + off, struct.pack("<Q", sym_map[name]))

    # Map stubs, stack, DMM buffer
    mu.mem_map(0x7000000000, 0x10000)
    mu.mem_write(ALLOC_VA, struct.pack("<I", 0xD65F03C0) * 4)
    mu.mem_write(FREE_VA, struct.pack("<I", 0xD65F03C0) * 4)
    mu.mem_write(XFER_VA, struct.pack("<I", 0xD65F03C0) * 4)
    mu.mem_map(STACK_VA - 0x40000, 0x50000)
    mu.mem_map(0x401200000, 0x4000)  # DMM phys alias

    files_out: dict[int, bytearray] = {}
    next_fd = [10]
    dma_writes: list[tuple[int, int, bytes]] = []
    dmm_buf_va = [0]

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
                fd = next_fd[0]
                next_fd[0] += 1
                files_out[fd] = bytearray()
                uc.reg_write(A64.UC_ARM64_REG_X0, fd)
            elif p == "/dev/mem":
                uc.reg_write(A64.UC_ARM64_REG_X0, 9)
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif x8 == 64:  # write
            if x0 in files_out:
                files_out[x0].extend(uc.mem_read(x1, x2))
                uc.reg_write(A64.UC_ARM64_REG_X0, x2)
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif x8 == 57:  # close
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif x8 == 222:  # mmap
            off = uc.reg_read(A64.UC_ARM64_REG_X5)
            assert off == DMM_PHYS
            dmm_buf_va[0] = DMM_PHYS
            uc.reg_write(A64.UC_ARM64_REG_X0, DMM_PHYS)
        elif x8 == 215:  # munmap
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif x8 == 175:  # geteuid
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(A64.UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    def on_code(uc, addr, size, user_data):
        if addr == ALLOC_VA:
            sz = uc.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            hp = uc.reg_read(A64.UC_ARM64_REG_X1)
            assert sz == 4096
            uc.mem_write(hp, struct.pack("<I", DMM_HDL))
            uc.reg_write(A64.UC_ARM64_REG_X0, DMM_PHYS)
        elif addr == FREE_VA:
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif addr == XFER_VA:
            d = uc.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            src = uc.reg_read(A64.UC_ARM64_REG_X1)
            dst = uc.reg_read(A64.UC_ARM64_REG_X2)
            sz = uc.reg_read(A64.UC_ARM64_REG_X3) & 0xFFFFFFFF
            assert sz % 64 == 0 and sz <= 4096
            if d == 0:
                assert dst == DMM_PHYS
                assert src >= CP_BASE and src + sz <= CP_BASE + len(cp_mem)
                uc.mem_write(DMM_PHYS, bytes(cp_mem[src - CP_BASE : src - CP_BASE + sz]))
            elif d == 1:
                assert allow_writes, "Write attempted in read-only test"
                assert src == DMM_PHYS and sz == 64
                assert dst >= CP_BASE and dst + sz <= CP_BASE + len(cp_mem)
                chunk = bytes(uc.mem_read(DMM_PHYS, sz))
                cp_mem[dst - CP_BASE : dst - CP_BASE + sz] = chunk
                dma_writes.append((dst, sz, chunk))
            else:
                raise AssertionError(f"bad dir {d}")
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)

    mu.hook_add(U.UC_HOOK_INTR, on_intr)
    mu.hook_add(U.UC_HOOK_CODE, on_code, begin=0x7000000000, end=0x7000004000)

    init_arr = ef.get_section_by_name(".init_array")
    ctors = struct.unpack("<" + "Q" * (init_arr["sh_size"] // 8), mu.mem_read(LIB_VA + init_arr["sh_addr"], init_arr["sh_size"]))
    for caddr in ctors:
        if caddr == 0:
            continue
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK_VA)
        mu.reg_write(A64.UC_ARM64_REG_X30, RET_VA)
        mu.emu_start(caddr, RET_VA)

    res = bytes(files_out.get(10, b"")).decode("utf8", "replace")
    return res, dma_writes


def test_design_and_binaries_clean():
    des = json.loads(DES.read_text(encoding="utf8"))
    assert des["design"] == "awb_fx2_a6700_v1"
    assert des["build"] == "a6700_200"
    assert des["persistent_writes"] is False
    assert "OFFLINE-EMULATED ONLY" in des["status"]
    for step in ("awb15", "awb16", "awb17"):
        p = HDIR / f"libJit_a6700_{step}.so"
        raw = p.read_bytes()
        assert len(raw) <= 65520, (step, len(raw))
        txt = raw.decode("latin1")
        for pat in LEAK_PATTERNS:
            assert not pat.search(txt), f"Leak {pat.pattern} in {p.name}"


def test_arm32_thumb2_awb_priority_and_intermediate_state():
    cp_orig = _cpapp_path().read_bytes()
    des = json.loads(DES.read_text(encoding="utf8"))
    assert hashlib.sha256(cp_orig).hexdigest() == des["emulated_image_sha256"]

    def run_thumb(cp_img: bytes, fp_val: int, r6_b930: int = 0x11, r6_b931: int = 0x22) -> tuple[int, int]:
        mu = U.Uc(U.UC_ARCH_ARM, U.UC_MODE_THUMB)
        mu.mem_map(0x254000, 0x2000)
        mu.mem_write(0x254000, cp_img[0x254000 - CP_BASE : 0x256000 - CP_BASE])
        mu.mem_map(0x2000000, 0x4000)
        r6, sb, sp, r8 = 0x2000000, 0x2001000, 0x2002000, 0x2001800
        mu.mem_write(r6 + 0x930, bytes([r6_b930, r6_b931, 0x33, 0x44]))
        mu.mem_write(r6 + 0x13, b"\x00")
        mu.mem_write(r6 + 0x161, b"\x77")
        mu.mem_write(sb + 4, struct.pack("<I", 0x2001200))
        mu.mem_write(0x2001200 + 3, b"\x00")
        mu.reg_write(A32.UC_ARM_REG_FP, fp_val)
        mu.reg_write(A32.UC_ARM_REG_R6, r6)
        mu.reg_write(A32.UC_ARM_REG_SB, sb)
        mu.reg_write(A32.UC_ARM_REG_SP, sp)
        mu.reg_write(A32.UC_ARM_REG_R8, r8)
        mu.reg_write(A32.UC_ARM_REG_R3, 0x99)
        mu.emu_start(0x254DE0 | 1, 0x254E10)
        return mu.reg_read(A32.UC_ARM_REG_R1), mu.reg_read(A32.UC_ARM_REG_R3)

    # Stock
    assert run_thumb(cp_orig, 2) == (0x11, 0x33)
    assert run_thumb(cp_orig, 1) == (0x22, 0x44)
    assert run_thumb(cp_orig, 0) == (0, 0)

    # Intermediate state: ONLY first site (0x254df4) written -> must NOT crash
    cp_mid = bytearray(cp_orig)
    s0 = des["sites"][0]
    a0 = int(s0["file_off"], 16)
    cp_mid[a0 : a0 + 4] = bytes.fromhex(s0["new"])
    assert run_thumb(bytes(cp_mid), 1) == (0x22, 0x44)
    assert run_thumb(bytes(cp_mid), 0) == (0, 0)

    # Fully applied
    cp_new = bytearray(cp_orig)
    for s in des["sites"]:
        fo = int(s["file_off"], 16)
        cp_new[fo : fo + 4] = bytes.fromhex(s["new"])
    assert run_thumb(bytes(cp_new), 2) == (0x61, 0x33)  # White = +97
    assert run_thumb(bytes(cp_new), 1) == (0xFF, 0x44)  # Ambience = -1 (0xff)
    assert run_thumb(bytes(cp_new), 0) == (0, 0)


def test_unicorn_awb15_awb16_awb17_lifecycle_and_refusals():
    cp_stock = _cpapp_path().read_bytes()
    cp_mem = bytearray(cp_stock)
    so15 = (HDIR / "libJit_a6700_awb15.so").read_bytes()
    so16 = (HDIR / "libJit_a6700_awb16.so").read_bytes()
    so17 = (HDIR / "libJit_a6700_awb17.so").read_bytes()

    out15, w15 = _run_so_in_unicorn(so15, cp_mem, allow_writes=False)
    assert w15 == [] and "verdict: READY:" in out15 and "readcheck 1 level 15" in out15

    out16, w16 = _run_so_in_unicorn(so16, cp_mem)
    assert "DONE:" in out16 and len(w16) == 3

    out15_a, _ = _run_so_in_unicorn(so15, cp_mem, allow_writes=False)
    assert "verdict: APPLIED:" in out15_a

    out16_2, w16_2 = _run_so_in_unicorn(so16, cp_mem)
    assert "NOTHING TO DO" in out16_2 and w16_2 == []

    out17, w17 = _run_so_in_unicorn(so17, cp_mem)
    assert "DONE:" in out17 and len(w17) == 3
    assert bytes(cp_mem) == cp_stock

    # Guard mismatch refusal -> zero writes
    bad_mem = bytearray(cp_stock)
    bad_mem[0x254DE0 - CP_BASE] ^= 0xFF
    out_bad, w_bad = _run_so_in_unicorn(so16, bad_mem)
    assert w_bad == [] and ("nothing is written" in out_bad or "!!" in out_bad)
