"""Offline Unicorn tests for ogfilesih2560_a6700_v1 (A6700 2.00)."""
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
DES_SIH = REPO / "windows/tools/modding/designs/ogfilesih2560_a6700_v1.json"
DES_SI = REPO / "windows/tools/modding/designs/ogfilesi2560_a6700_v1.json"
DES_L19 = REPO / "windows/tools/modding/designs/ogfile2560_hs_s_a6700_v2.json"

AVCAM_PHYS = 0x401000000
LIBMPR_VA = 0x7F82D15000
LIB_VA = 0x7F00000000
RET_VA = 0x7000003000
STACK_VA = 0x7000200000
LEAK_PATTERNS = [re.compile(p) for p in ("/U" + "sers/", r"\." + "para" + "dev", "camera" + "_private", "D08D60" + "1F53D9", "/t" + "mp/(?!jiritsu|jbusy)")]


def _fw_file(env_name: str, rels: tuple[str, ...]) -> Path:
    env = os.environ.get(env_name)
    if env and Path(env).is_file():
        return Path(env)
    for k in ("A6700_FW_DIR", "A6700_FW_DEV", "A6700_FW"):
        v = os.environ.get(k)
        if v:
            for r in rels:
                p = Path(v) / r
                if p.is_file():
                    return p
    raise AssertionError(f"Set {env_name} or A6700_FW_DIR")


def _avcam_path() -> Path:
    return _fw_file("A6700_AVCAM", ("nflasha3_unpacked/av-cam.bin", "nflasha3/av-cam.bin"))


def _libmpr_path() -> Path:
    return _fw_file("A6700_LIBMPR", ("nflasha15_unpacked/lib/libmpr.so", "nflasha15/lib/libmpr.so"))


def _run_mp_step(so_bytes: bytes, av_mem: bytearray, lm_mem: bytearray, *, cmdline_ok: bool = True) -> str:
    mu = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)

    av_span_base = 0x391000
    av_span_end = 0x3D7000
    mu.mem_map(AVCAM_PHYS + av_span_base, av_span_end - av_span_base)
    mu.mem_write(AVCAM_PHYS + av_span_base, bytes(av_mem[av_span_base:av_span_end]))

    lm_ef = ELFFile(io.BytesIO(lm_mem))
    lm_max = max(s["p_vaddr"] + s["p_memsz"] for s in lm_ef.iter_segments() if s["p_type"] == "PT_LOAD")
    lm_map_sz = (lm_max + 0xFFF) & ~0xFFF
    mu.mem_map(LIBMPR_VA, lm_map_sz)
    for s in lm_ef.iter_segments():
        if s["p_type"] == "PT_LOAD":
            mu.mem_write(LIBMPR_VA + s["p_vaddr"], bytes(lm_mem[s["p_offset"] : s["p_offset"] + s["p_filesz"]]))

    ef = ELFFile(io.BytesIO(so_bytes))
    so_max = max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
    mu.mem_map(LIB_VA, max((so_max + 0xFFF) & ~0xFFF, 0x20000))
    for s in ef.iter_segments():
        if s["p_type"] == "PT_LOAD":
            mu.mem_write(LIB_VA + s["p_vaddr"], so_bytes[s["p_offset"] : s["p_offset"] + s["p_filesz"]])
    for sname in (".rela.dyn", ".rela.plt"):
        sec = ef.get_section_by_name(sname)
        if sec:
            for r in sec.iter_relocations():
                if r["r_info_type"] == 1027:
                    mu.mem_write(LIB_VA + r["r_offset"], struct.pack("<Q", LIB_VA + r["r_addend"]))

    mu.mem_map(0x7000000000, 0x10000)
    mu.mem_map(STACK_VA - 0x40000, 0x50000)

    maps_bytes = (
        f"{LIBMPR_VA:x}-{LIBMPR_VA + 0x292000:x} r-xp 00000000 00:01 10 /usr/lib/libmpr.so\n"
    ).encode()
    cmdline_bytes = b"memrsv=0x01000000@0x401000000:ex console=ttyAMA0\n" if cmdline_ok else b"console=ttyAMA0\n"

    files_out: dict[int, bytearray] = {}
    pos = {8: 0, 7: 0}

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
                pos[8] = 0
                uc.reg_write(A64.UC_ARM64_REG_X0, 8)
            elif p == "/proc/cmdline":
                pos[7] = 0
                uc.reg_write(A64.UC_ARM64_REG_X0, 7)
            elif p in ("/proc/self/mem", "/dev/mem"):
                uc.reg_write(A64.UC_ARM64_REG_X0, 9)
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif x8 == 63:
            if x0 in (7, 8):
                src = cmdline_bytes if x0 == 7 else maps_bytes
                chunk = src[pos[x0] : pos[x0] + x2]
                pos[x0] += len(chunk)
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
        elif x8 == 67:  # pread64 (/proc/self/mem)
            x3 = uc.reg_read(A64.UC_ARM64_REG_X3)
            uc.mem_write(x1, bytes(uc.mem_read(x3, x2)))
            uc.reg_write(A64.UC_ARM64_REG_X0, x2)
        elif x8 == 68:  # pwrite64 (/proc/self/mem)
            x3 = uc.reg_read(A64.UC_ARM64_REG_X3)
            uc.mem_write(x3, bytes(uc.mem_read(x1, x2)))
            uc.reg_write(A64.UC_ARM64_REG_X0, x2)
        elif x8 == 222:  # mmap
            off = uc.reg_read(A64.UC_ARM64_REG_X5)
            uc.reg_write(A64.UC_ARM64_REG_X0, off)
        elif x8 in (215, 175):
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif x8 == 226:  # mprotect
            uc_prot = (U.UC_PROT_READ if x2 & 1 else 0) | (U.UC_PROT_WRITE if x2 & 2 else 0) | (U.UC_PROT_EXEC if x2 & 4 else 0)
            uc.mem_protect(x0, x1, uc_prot)
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(A64.UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(U.UC_HOOK_INTR, on_intr)
    init_arr = ef.get_section_by_name(".init_array")
    ctors = struct.unpack("<" + "Q" * (init_arr["sh_size"] // 8), mu.mem_read(LIB_VA + init_arr["sh_addr"], init_arr["sh_size"]))
    for caddr in ctors:
        if caddr:
            mu.reg_write(A64.UC_ARM64_REG_SP, STACK_VA)
            mu.reg_write(A64.UC_ARM64_REG_X30, RET_VA)
            mu.emu_start(caddr, RET_VA)

    av_mem[av_span_base:av_span_end] = mu.mem_read(AVCAM_PHYS + av_span_base, av_span_end - av_span_base)
    lm_mem[:0x291484] = mu.mem_read(LIBMPR_VA, 0x291484)
    return bytes(files_out.get(10, b"")).decode("utf8", "replace")


def test_design_layering_and_binaries_clean():
    sih = json.loads(DES_SIH.read_text(encoding="utf8"))
    si = json.loads(DES_SI.read_text(encoding="utf8"))
    l19 = json.loads(DES_L19.read_text(encoding="utf8"))
    assert sih["design"] == "ogfilesih2560_a6700_v1"
    assert sih["after"] == "ogfile2560_hs_s_a6700_v2"
    assert sih["persistent_writes"] is False

    # L19 and SIH19 sites must be strictly disjoint (layered cleanly)
    l19_spans = {(p["binary"], int(p["file_off"], 16)) for p in l19["patches"]}
    sih_spans = {(p["binary"], int(p["file_off"], 16)) for p in sih["patches"]}
    assert not (l19_spans & sih_spans)

    # I19 and SIH19 share descriptors 113/114/116/117 and libmpr row 9 -> mutually guarded!
    si_lm = {int(p["file_off"], 16) for p in si["patches"] if p["binary"] == "libmpr.so"}
    sih_lm = {int(p["file_off"], 16) for p in sih["patches"] if p["binary"] == "libmpr.so"}
    assert 0x27E66E in si_lm and 0x27E668 in sih_lm

    for step in ("sih19", "sih20"):
        p = HDIR / f"libJit_a6700_{step}.so"
        raw = p.read_bytes()
        assert len(raw) <= 65520, (step, len(raw))
        txt = raw.decode("latin1")
        for pat in LEAK_PATTERNS:
            assert not pat.search(txt), f"Leak {pat.pattern} in {p.name}"


def test_unicorn_sih19_sih20_lifecycle_and_mp4_track_switch():
    av_stock = _avcam_path().read_bytes()
    lm_stock = _libmpr_path().read_bytes()
    sih = json.loads(DES_SIH.read_text(encoding="utf8"))
    assert hashlib.sha256(av_stock).hexdigest() == sih["artifact_sha256"]["av-cam.bin"]
    assert hashlib.sha256(lm_stock).hexdigest() == sih["artifact_sha256"]["libmpr.so"]

    av_mem = bytearray(av_stock)
    lm_mem = bytearray(lm_stock)

    # Layer L19 (ogfile2560_hs_s_a6700_v2) onto av_mem + lm_mem first
    l19 = json.loads(DES_L19.read_text(encoding="utf8"))
    for p in l19["patches"]:
        fo = int(p["file_off"], 16)
        b = bytes.fromhex(p["new"])
        tgt = av_mem if p["binary"] == "av-cam.bin" else lm_mem
        tgt[fo : fo + len(b)] = b
    av_after_l19 = bytes(av_mem)
    lm_after_l19 = bytes(lm_mem)

    so19 = (HDIR / "libJit_a6700_sih19.so").read_bytes()
    so20 = (HDIR / "libJit_a6700_sih20.so").read_bytes()

    # Without memrsv in /proc/cmdline -> refuses cleanly
    out_nocmd = _run_mp_step(so19, bytearray(av_after_l19), bytearray(lm_after_l19), cmdline_ok=False)
    assert "nothing is written" in out_nocmd or "!!" in out_nocmd

    # Apply SIH19 on top of L19
    out19 = _run_mp_step(so19, av_mem, lm_mem)
    assert "DONE:" in out19

    # Verify g_videoParamComb row 9: codec=1 (HEVC), width=3840 (0x0f00), height=2560 (0x0a00)
    codec, w, h = struct.unpack_from("<IHH", lm_mem, 0x27E668)
    assert (codec, w, h) == (1, 3840, 2560)

    # Emulate libmpr.so switch @ 0x1ec14c..0x1ec220 for comb 9 -> expects hvc1 (0x68766331), 3840x2560, depth=10, chroma=2
    mu = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
    mu.mem_map(0x0, 0x300000)
    mu.mem_write(0x0, bytes(lm_mem[:0x291484]))
    mu.mem_map(0x4000000, 0x2000)
    out_obj, in_obj = 0x4000000, 0x4000400
    mu.mem_write(in_obj + 0x0C, struct.pack("<I", 9))  # comb index 9 (XAVC S-I 4K)
    mu.mem_write(in_obj + 0x10, struct.pack("<I", 25))
    mu.mem_write(in_obj + 0x14, struct.pack("<I", 2))
    mu.reg_write(A64.UC_ARM64_REG_X0, out_obj)
    mu.reg_write(A64.UC_ARM64_REG_X1, in_obj)
    mu.emu_start(0x1EC14C, 0x1EC220)
    fourcc = struct.unpack("<I", mu.mem_read(out_obj + 0x24, 4))[0]
    chroma, depth = struct.unpack("<II", mu.mem_read(out_obj + 0x30, 8))
    h_out, w_out = struct.unpack("<HH", mu.mem_read(out_obj + 0x40, 4))
    assert (fourcc, chroma, depth, w_out, h_out) == (0x68766331, 2, 10, 3840, 2560)

    # Re-apply SIH19 -> NOTHING TO DO
    out19_2 = _run_mp_step(so19, av_mem, lm_mem)
    assert "NOTHING TO DO" in out19_2

    # Put back SIH20 -> restores L19 state byte-for-byte
    out20 = _run_mp_step(so20, av_mem, lm_mem)
    assert "DONE:" in out20
    assert bytes(av_mem) == av_after_l19 and bytes(lm_mem) == lm_after_l19

    # I19 (ogfilesi2560) refusal test: row 9 already modified -> SIH19 refuses cleanly
    av_i19 = bytearray(av_after_l19)
    lm_i19 = bytearray(lm_after_l19)
    si = json.loads(DES_SI.read_text(encoding="utf8"))
    for p in si["patches"]:
        fo = int(p["file_off"], 16)
        b = bytes.fromhex(p["new"])
        (av_i19 if p["binary"] == "av-cam.bin" else lm_i19)[fo : fo + len(b)] = b
    out_conflict = _run_mp_step(so19, av_i19, lm_i19)
    assert "nothing is written" in out_conflict or "!!" in out_conflict
