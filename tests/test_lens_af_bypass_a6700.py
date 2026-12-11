"""Offline Unicorn & binary-proof tests for lens_af_bypass_a6700_v1 + big6 N/A (A6700 2.00)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from pathlib import Path

import unicorn as U
import unicorn.arm_const as A32
from elftools.elf.elffile import ELFFile

import test_awb_fx2_a6700 as A

REPO = Path(__file__).resolve().parents[1]
HDIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_a6700"
DES = REPO / "windows/tools/modding/designs/lens_af_bypass_a6700_v1.json"

CP_BASE = 0x108000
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


def test_design_and_binaries_clean():
    des = json.loads(DES.read_text(encoding="utf8"))
    assert des["design"] == "lens_af_bypass_a6700_v1"
    assert des["build"] == "a6700_200"
    assert des["persistent_writes"] is False
    for step in ("laf15", "laf16", "laf17"):
        p = HDIR / f"libJit_a6700_{step}.so"
        raw = p.read_bytes()
        assert len(raw) <= 65520, (step, len(raw))
        txt = raw.decode("latin1")
        for pat in LEAK_PATTERNS:
            assert not pat.search(txt), f"Leak {pat.pattern} in {p.name}"


def test_arm32_thumb2_erlla_method05_setter_and_getter():
    cp_orig = A._cpapp_path().read_bytes()
    des = json.loads(DES.read_text(encoding="utf8"))
    assert hashlib.sha256(cp_orig).hexdigest() == des["emulated_image_sha256"]

    def run_setter_and_getter(cp_img: bytes, lens_id: int) -> tuple[int, int]:
        mu = U.Uc(U.UC_ARCH_ARM, U.UC_MODE_THUMB)
        mu.mem_map(0xA7D000, 0x2000)
        mu.mem_write(0xA7D000, cp_img[0xA7D000 - CP_BASE : 0xA7F000 - CP_BASE])
        mu.mem_map(0x11E0000, 0x4000)
        mu.mem_map(0x1A64000, 0x2000)
        ret = 0xA7DF00

        # Setter 0xa7d290(lens_id)
        mu.reg_write(A32.UC_ARM_REG_R0, lens_id)
        mu.reg_write(A32.UC_ARM_REG_LR, ret)
        mu.emu_start(0xA7D290 | 1, ret)
        flag_val = mu.mem_read(0x1A6451B, 1)[0]

        # Getter 0xa7d2d2()
        mu.reg_write(A32.UC_ARM_REG_R0, 0x99)
        mu.reg_write(A32.UC_ARM_REG_LR, ret)
        mu.emu_start(0xA7D2D2 | 1, ret)
        get_val = mu.reg_read(A32.UC_ARM_REG_R0)
        return flag_val, get_val

    # Stock: filtered lens_id ((3 << 14) | 0x100) sets flag=1 and getter returns 1
    assert run_setter_and_getter(cp_orig, (3 << 14) | 0x100) == (1, 1)
    assert run_setter_and_getter(cp_orig, (1 << 14) | 0x100) == (0, 0)

    # Patched getter: flag in RAM is 1, getter returns 0!
    cp_new = bytearray(cp_orig)
    s = des["sites"][0]
    fo = int(s["file_off"], 16)
    cp_new[fo : fo + 4] = bytes.fromhex(s["new"])
    assert run_setter_and_getter(bytes(cp_new), (3 << 14) | 0x100) == (1, 0)


def test_unicorn_laf15_laf16_laf17_lifecycle_and_refusals():
    cp_stock = A._cpapp_path().read_bytes()
    cp_mem = bytearray(cp_stock)
    so15 = (HDIR / "libJit_a6700_laf15.so").read_bytes()
    so16 = (HDIR / "libJit_a6700_laf16.so").read_bytes()
    so17 = (HDIR / "libJit_a6700_laf17.so").read_bytes()

    out15, w15 = A._run_so_in_unicorn(so15, cp_mem, allow_writes=False)
    assert w15 == [] and "verdict: READY:" in out15

    out16, w16 = A._run_so_in_unicorn(so16, cp_mem)
    assert "DONE:" in out16 and len(w16) == 1

    out15_a, _ = A._run_so_in_unicorn(so15, cp_mem, allow_writes=False)
    assert "verdict: APPLIED:" in out15_a

    out16_2, w16_2 = A._run_so_in_unicorn(so16, cp_mem)
    assert "NOTHING TO DO" in out16_2 and w16_2 == []

    out17, w17 = A._run_so_in_unicorn(so17, cp_mem)
    assert "DONE:" in out17 and len(w17) == 1
    assert bytes(cp_mem) == cp_stock

    bad_mem = bytearray(cp_stock)
    bad_mem[0xA7D2DC - CP_BASE] ^= 0xFF
    out_bad, w_bad = A._run_so_in_unicorn(so16, bad_mem)
    assert w_bad == [] and ("nothing is written" in out_bad or "!!" in out_bad)


def test_big6_not_applicable_binary_proof():
    """Verify binary proof that big6 HOME screen 6 / BKID_APP_HOME_SCREEN_STATE does not exist in A6700 2.00 appFw.so."""
    raw = _appfw_path().read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
    for sym in (b"BKID_APP_HOME_SCREEN_STATE", b"HomeScreen", b"HOME_SCREEN", b"Big6", b"Screen6"):
        assert sym not in raw, f"Unexpected big6 string {sym!r} found in A6700 2.00 appFw.so"

    # Confirm no dormant `mov w*, #6` + `0x4b7`/`0x343` screen-6 openers in .text
    import io
    ef = ELFFile(io.BytesIO(raw))
    seg0 = next(s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
    code = raw[: seg0["p_filesz"]]
    screen6_openers = []
    # Check 0x2000000..0x35c0000 where screen dispatch routines live
    for off in range(0x2000000, min(0x35c0000, len(code) - 16), 4):
        w = struct.unpack_from("<I", code, off)[0]
        if (w & 0xFFFFFFE0) == 0x528000C0:  # mov wN, #6
            window = code[max(0, off - 32) : off + 32]
            if struct.pack("<I", 0x528096E0) in window or struct.pack("<I", 0x52806860) in window:
                screen6_openers.append(hex(off))
    assert screen6_openers == [], f"Unexpected screen-6 openers: {screen6_openers}"
