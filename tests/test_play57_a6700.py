# SPDX-License-Identifier: GPL-3.0-only
"""Offline verification and Unicorn AArch64 tests for ILCE-6700 (A6700) 2.00 5.7K playback (play57_a6700_v1 / play57end_a6700_v1).

Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37.
OFFLINE-EMULATED ONLY — not yet tested on physical A6700 hardware (FX2 1.01 result in #37 is FX2-only).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A64

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
S3 = CT6 / "helper_a6700"
DESIGNS = ROOT / "windows/tools/modding/designs"
APPLY = CT6 / "a6700_apply.py"

sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import a6700_run  # noqa: E402

PREREQ = "ogfile57r260_a6700_v1"
MP_DESIGN = "play57_a6700_v1"
AD_DESIGN = "play57end_a6700_v1"
MP_FN = 0xEAE20
MP_SITE = 0xEAED4
AV_FN = 0xFC3DC
AV_SITE = 0xFC5D8
AV_CODE_PAGE = 0xFC000
AV_CLIP_ROW = 0x391580
AV_H_OFF = 0xF8A80
AV_X29_OFF = 0xF8B74
AV_X22_OFF = 0xF8B90
AV_LIM_OFF = 0xF8B98
AV_PHYS = 0x401000000
KVA = 0xFFFFFFC001000000
ALIGN = 0x200000
PAGE = 0x1000
LM_AT = 0x7F8B500000
RESULT_PATH = b"/tmp_wbshd/readcheck_result.txt"

EXPECTED_LM_SHA = "95756ae25a7ca0fbf226918cba37409e0b8c619d28fba8a11e3c73c4800eb99d"
EXPECTED_AV_SHA = "d31bdf03e736da47a1195170e8a72a00a3559ee594ac99799e070d5fa30080ad"
EXPECTED_LEVELS = {"PL19": 6319, "PL20": 6320, "PL29": 6329, "PL30": 6330}
EXPECTED_PINS = {
    "PL19": ("libJit_a6700_PL19.so", "0285ce07a642953a008e1b1da1250186244c4c6ae9162942d6c81c9470898819"),
    "PL20": ("libJit_a6700_PL20.so", "5b90421008d2d406b6d807a452623a14ad34944edea26e62df20be1327f12ec2"),
    "PL29": ("libJit_a6700_PL29.so", "18ef7a02fee5a2b61821f7acf483f9c4ea681de358ec99c9c34d8bedef5ffff9"),
    "PL30": ("libJit_a6700_PL30.so", "da91474c7b72514aac876e18ddef808e18ef01f66315487cb149b57abe38c20f"),
}
LEAK_PATTERNS = [re.compile(p) for p in ("/U" + "sers/", r"\." + "para" + "dev", "D08D60" + "1F53D9")]


def _elf_meta(so_bytes: bytes):
    off, es, num = struct.unpack_from("<Q", so_bytes, 0x20)[0], *struct.unpack_from("<HH", so_bytes, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", so_bytes, off + k * es) for k in range(num)]
    v2o = lambda va: next(x[2] + va - x[3] for x in ph if x[0] == 1 and x[3] <= va < x[3] + x[5])
    dyn = next(x for x in ph if x[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", so_bytes, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    st = v2o(tags[5])
    cs = lambda o: so_bytes[o:so_bytes.index(b"\0", o)].decode("ascii")
    return [cs(st + n) for n in needed], (cs(st + tags[14]) if 14 in tags else ""), ph, tags


def _build_mem():
    av_env, lm_env = os.environ.get("A6700_AVCAM"), os.environ.get("A6700_LIBMPR")
    if av_env and lm_env and Path(av_env).is_file() and Path(lm_env).is_file():
        av = bytearray(Path(av_env).read_bytes())
        lm = bytearray(Path(lm_env).read_bytes())
        assert hashlib.sha256(av).hexdigest() == EXPECTED_AV_SHA
        assert hashlib.sha256(lm).hexdigest() == EXPECTED_LM_SHA
        av_stock, lm_stock = bytes(av), bytes(lm)
        prereq = json.loads((DESIGNS / f"{PREREQ}.json").read_text(encoding="utf8"))
        for p in prereq["patches"]:
            o, nb = int(p["file_off"], 16), bytes.fromhex(p["new"])
            (av if p["binary"] == "av-cam.bin" else lm)[o:o + len(nb)] = nb
        return bytes(av), bytes(lm), av_stock, lm_stock, True
    mp_d = json.loads((DESIGNS / f"{MP_DESIGN}.json").read_text(encoding="utf8"))
    ad_d = json.loads((DESIGNS / f"{AD_DESIGN}.json").read_text(encoding="utf8"))
    av = bytearray(0x400000)
    cm = re.search(r"ad_code_file\[4096\] = \{(.*?)\};", (HELPER / f"expected_ad_{AD_DESIGN}.h").read_text(encoding="utf8"), re.S)
    av[AV_CODE_PAGE:AV_CODE_PAGE + 0x1000] = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", cm.group(1)))
    for g in ad_d["data_guards"]:
        o, b = int(g["file_off"], 16), bytes.fromhex(g["bytes"])
        av[o:o + len(b)] = b
    lm = bytearray(0x280000)
    lm[:16] = b"\x7fELF\x02\x01\x01\x03" + b"\0" * 8
    for g in mp_d["libmpr_code_guards"][0]["guards"]:
        o, b = int(g["file_off"], 16), bytes.fromhex(g["bytes"])
        lm[o:o + len(b)] = b
    for p in mp_d["patches"]:
        o, b = int(p["file_off"], 16), bytes.fromhex(p["old"])
        lm[o:o + len(b)] = b
    av_stock = bytearray(av)
    av_stock[AV_CLIP_ROW:AV_CLIP_ROW + 12] = struct.pack("<III", 8192, 4320, 3)
    lm_stock = bytearray(lm)
    lm_stock[0x1EF400:0x1EF404] = bytes.fromhex("20544079")
    return bytes(av), bytes(lm), bytes(av_stock), bytes(lm_stock), False


def _emulate_so(so_bytes: bytes, av_in: bytes, lm_in: bytes, *, is_code_level=False, ctr_kind="PIPT"):
    needed, soname, ph, tags = _elf_meta(so_bytes)
    assert needed == [] and soname == "libJit.so"
    CTR = {"PIPT": 0x8444C004, "VIPT": 0x84448004, "AIVIVT": 0x84444004}[ctr_kind]
    SOB, STACK, STOP, BRK_BASE, MAPS_AT = 0x10000000, 0x40000000, 0x50000000, 0x60000000, 0x70000000
    RES_VA = 0x80000000
    av = bytearray(av_in)
    lm = bytearray(lm_in)
    lm_span = (len(lm) + 0xFFF) & ~0xFFF
    lm_padded = bytes(lm).ljust(lm_span, b"\0")
    maps_bytes = f"{LM_AT:x}-{LM_AT + lm_span:x} r-xp 00000000 00:00 0 /usr/lib/libmpr.so\n".encode("ascii")

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    for base, sz in ((SOB, 0x100000), (STACK, 0x100000), (STOP, 0x1000), (BRK_BASE, 0x1000), (MAPS_AT, 0x1000)):
        uc.mem_map(base, sz)
    uc.mem_map(LM_AT, lm_span)
    uc.mem_write(LM_AT, lm_padded)
    uc.mem_write(MAPS_AT, maps_bytes)
    for p in ph:
        if p[0] == 1 and p[5]:
            uc.mem_write(SOB + p[3], so_bytes[p[2]:p[2] + p[5]])
    v2o = lambda va: next(x[2] + va - x[3] for x in ph if x[0] == 1 and x[3] <= va < x[3] + x[5])
    if 7 in tags and 8 in tags:
        ro = v2o(tags[7])
        for o in range(ro, ro + tags[8], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", so_bytes, o)
            if (r_info & 0xFFFFFFFF) == 1027:
                uc.mem_write(SOB + r_off, struct.pack("<Q", SOB + r_add))
    # Replace mrs x?, ctr_el0 (0xd53b002?) and dc/ic cache maintenance instructions with safe NOP/value hooks
    ctr_hits = {}
    for p in ph:
        if p[0] == 1 and (p[1] & 1):
            code = bytearray(so_bytes[p[2]:p[2] + p[5]])
            for off in range(0, len(code) - 3, 4):
                w = struct.unpack_from("<I", code, off)[0]
                if (w & 0xFFFFFFE0) == 0xD53B0020:  # mrs xN, ctr_el0
                    ctr_hits[SOB + p[3] + off] = w & 0x1F
                    struct.pack_into("<I", code, off, 0xD503201F)  # nop
                elif (w & 0xFFFFFF00) in (0xD50B7B00, 0xD50B7500, 0xD50B7E00, 0xD50B7100) or w in (0xD508751F, 0xD508711F):
                    struct.pack_into("<I", code, off, 0xD503201F)
            uc.mem_write(SOB + p[3], bytes(code))

    def on_code(emu, addr, _sz, _ud):
        if addr in ctr_hits:
            emu.reg_write(getattr(A64, f"UC_ARM64_REG_X{ctr_hits[addr]}"), CTR)

    uc.hook_add(UC_HOOK_CODE, on_code)

    state = {"files": {}, "fds": {}, "next_fd": 10, "mmaps": [], "next_va": 0x90000000, "res_va": RES_VA}
    uc.mem_write(STOP, struct.pack("<I", 0xD4200000))

    def read_cstr(va):
        out = bytearray()
        while True:
            b = uc.mem_read(va + len(out), 1)[0]
            if b == 0:
                return out
            out.append(b)

    def sync_back():
        for va, length, kind, base_off in state["mmaps"]:
            raw = bytes(uc.mem_read(va, length))
            if kind == "av":
                av[base_off:base_off + length] = raw
            elif kind == "lm":
                lm[base_off:base_off + length] = raw

    def on_intr(emu, _intno, _ud):
        pc = emu.reg_read(A64.UC_ARM64_REG_PC)
        if pc == STOP:
            emu.emu_stop()
            return
        nr = emu.reg_read(A64.UC_ARM64_REG_X8)
        x0, x1, x2, x3, x4, x5 = (emu.reg_read(getattr(A64, f"UC_ARM64_REG_X{i}")) for i in range(6))
        if nr == 56:  # openat
            path = bytes(read_cstr(x1))
            if path == RESULT_PATH:
                if (x2 & 0xC0) == 0xC0 and path in state["files"]:
                    emu.reg_write(A64.UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
                    return
                state["files"][path] = bytearray()
            fd = state["next_fd"]
            state["next_fd"] += 1
            state["fds"][fd] = {"path": path, "pos": 0}
            emu.reg_write(A64.UC_ARM64_REG_X0, fd)
        elif nr == 57:  # close
            sync_back()
            state["fds"].pop(x0, None)
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 61:  # getdents64
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 63:  # read
            f = state["fds"][x0]
            src = maps_bytes if f["path"] == b"/proc/self/maps" else b""
            chunk = src[f["pos"]:f["pos"] + x2]
            if chunk:
                emu.mem_write(x1, chunk)
            f["pos"] += len(chunk)
            emu.reg_write(A64.UC_ARM64_REG_X0, len(chunk))
        elif nr == 64:  # write
            f = state["fds"][x0]
            data = bytes(emu.mem_read(x1, x2))
            if f["path"] == RESULT_PATH:
                state["files"][RESULT_PATH].extend(data)
            emu.reg_write(A64.UC_ARM64_REG_X0, len(data))
        elif nr == 62:  # lseek
            f = state["fds"][x0]
            if x2 == 0:
                f["pos"] = x1
            emu.reg_write(A64.UC_ARM64_REG_X0, f["pos"])
        elif nr == 67:  # pread64
            sync_back()
            f = state["fds"][x0]
            if f["path"] == b"/dev/mem":
                off = x3 - AV_PHYS
                chunk = bytes(av[off:off + x2])
                emu.mem_write(x1, chunk)
                emu.reg_write(A64.UC_ARM64_REG_X0, len(chunk))
            elif f["path"] == b"/proc/self/mem":
                chunk = bytes(emu.mem_read(x3, x2))
                emu.mem_write(x1, chunk)
                emu.reg_write(A64.UC_ARM64_REG_X0, len(chunk))
            else:
                emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 68:  # pwrite64
            f = state["fds"][x0]
            data = bytes(emu.mem_read(x1, x2))
            if f["path"] == b"/proc/self/mem":
                emu.mem_write(x3, data)
                if LM_AT <= x3 < LM_AT + len(lm):
                    lm[x3 - LM_AT:x3 - LM_AT + len(data)] = data
            emu.reg_write(A64.UC_ARM64_REG_X0, len(data))
        elif nr == 222:  # mmap
            length = (x1 + 0xFFF) & ~0xFFF
            if (x3 & 0x20) and x4 == 0xFFFFFFFFFFFFFFFF:  # MAP_ANONYMOUS reservation
                va = state["res_va"]
                state["res_va"] += length + 0x10000
                emu.mem_map(va, length)
                emu.reg_write(A64.UC_ARM64_REG_X0, va)
            else:
                va = x0 if (x3 & 0x10) else state["next_va"]
                if not (x3 & 0x10):
                    state["next_va"] += length + 0x10000
                    emu.mem_map(va, length)
                off = x5 - AV_PHYS
                emu.mem_write(va, bytes(av[off:off + length]))
                if x2 & 2:
                    state["mmaps"].append((va, length, "av", off))
                emu.reg_write(A64.UC_ARM64_REG_X0, va)
        elif nr == 215:  # munmap
            for va, length, kind, base_off in list(state["mmaps"]):
                if va == x0 and kind == "av":
                    av[base_off:base_off + length] = bytes(uc.mem_read(va, length))
                    state["mmaps"].remove((va, length, kind, base_off))
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 175:  # geteuid
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr in (226, 117, 134, 135):  # mprotect / ptrace / rt_sigaction
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"unexpected syscall {nr} at pc=0x{pc:x}")

    uc.hook_add(UC_HOOK_INTR, on_intr)
    inits = [struct.unpack("<Q", uc.mem_read(SOB + tags[25] + i, 8))[0] for i in range(0, tags[27], 8)]
    assert len(inits) == 1
    uc.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
    uc.reg_write(A64.UC_ARM64_REG_X30, STOP)
    uc.emu_start(inits[0], STOP, count=20000000)
    sync_back()
    # Sync LM back in case written directly
    lm[:len(lm_in)] = bytes(uc.mem_read(LM_AT, len(lm_in)))
    return bytes(state["files"].get(RESULT_PATH, b"")), bytes(av), bytes(lm)


def _emu_libmpr_type(lm_bytes: bytes, w: int, h: int, fps_num: int):
    base, stack, stop = 0x10000000, 0x20000000, 0x30000000
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(base, (len(lm_bytes) + 0xFFF) & ~0xFFF)
    uc.mem_write(base, lm_bytes)
    uc.mem_map(stack, 0x10000)
    uc.mem_map(stop, 0x1000)
    uc.mem_write(stop, struct.pack("<I", 0xD4200000))
    uc.reg_write(A64.UC_ARM64_REG_SP, stack + 0x8000)
    uc.reg_write(A64.UC_ARM64_REG_X30, stop)
    uc.reg_write(A64.UC_ARM64_REG_X1, w)
    uc.reg_write(A64.UC_ARM64_REG_X2, h)
    uc.reg_write(A64.UC_ARM64_REG_X3, fps_num)
    uc.emu_start(base + MP_FN, stop, count=2000)
    return uc.reg_read(A64.UC_ARM64_REG_W0)


def _emu_underflow_limit(av_bytes: bytes, height: int, limit_val: int, count_in: int):
    base, obj, stack, stop = 0x10000000, 0x20000000, 0x30000000, 0x40000000
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(base, 0x100000)
    uc.mem_write(base, av_bytes[AV_SITE - 0x40:AV_SITE + 0x40])
    uc.mem_map(obj, 0x100000)
    uc.mem_map(stack, 0x10000)
    uc.mem_map(stop, 0x1000)
    uc.mem_write(obj + AV_H_OFF, struct.pack("<H", height))
    uc.mem_write(obj + AV_X22_OFF, struct.pack("<I", count_in))
    uc.mem_write(obj + AV_LIM_OFF, struct.pack("<I", limit_val))
    uc.reg_write(A64.UC_ARM64_REG_X20, obj)
    uc.reg_write(A64.UC_ARM64_REG_X22, obj + AV_X22_OFF)
    uc.reg_write(A64.UC_ARM64_REG_X29, obj + AV_X29_OFF)
    uc.reg_write(A64.UC_ARM64_REG_W8, count_in)
    uc.reg_write(A64.UC_ARM64_REG_SP, stack + 0x8000)
    # Execute just the 6 instructions at AV_SITE..AV_SITE+0x18 (offset 0x40..0x58 in mapped slice)
    uc.emu_start(base + 0x40, base + 0x54, count=20)
    return uc.reg_read(A64.UC_ARM64_REG_W8), uc.reg_read(A64.UC_ARM64_REG_W9)


class TestPlay57A6700(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.av, cls.lm, cls.av_stock, cls.lm_stock, cls.real_fw = _build_mem()

    def test_pins_levels_and_elf_metadata(self):
        for k, (fname, sha) in EXPECTED_PINS.items():
            self.assertEqual(a6700_run.PINS[k], (fname, sha))
            self.assertEqual(a6700_run.LEVELS[k], EXPECTED_LEVELS[k])
            raw = (S3 / fname).read_bytes()
            self.assertLessEqual(len(raw), 65520)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), sha)
            needed, soname, _, _ = _elf_meta(raw)
            self.assertEqual(needed, [])
            self.assertEqual(soname, "libJit.so")

    def test_libmpr_type_emulation(self):
        if not self.real_fw:
            self.skipTest("A6700_AVCAM/A6700_LIBMPR not set")
        lm_p = bytearray(self.lm)
        lm_p[MP_SITE:MP_SITE + 4] = bytes.fromhex("00d08252")
        lm_p = bytes(lm_p)
        for w, h, fps, exp_s, exp_p in [
            (5760, 3840, 23976 * 100, 0, 0),
            (5760, 3840, 0x17F9DC, 0, 0x3C),
            (5760, 3840, 0x190000, 0, 0x3B),
            (5760, 3840, 0x1DF853, 0, 0x3B),
            (7680, 4320, 0x17F9DC, 0x3C, 0),
            (7680, 4320, 0x190000, 0x3B, 0),
            (3840, 2160, 0x190000, _emu_libmpr_type(self.lm, 3840, 2160, 0x190000), _emu_libmpr_type(self.lm, 3840, 2160, 0x190000)),
        ]:
            self.assertEqual(_emu_libmpr_type(self.lm, w, h, fps), exp_s)
            self.assertEqual(_emu_libmpr_type(lm_p, w, h, fps), exp_p)

    def test_avcam_underflow_emulation(self):
        if not self.real_fw:
            self.skipTest("A6700_AVCAM/A6700_LIBMPR not set")
        ad = json.loads((DESIGNS / f"{AD_DESIGN}.json").read_text(encoding="utf8"))
        av_p = bytearray(self.av)
        for s in ad["code_sites"]:
            o = int(s["file_off"], 16)
            av_p[o:o + 4] = bytes.fromhex(s["new"])
        av_p = bytes(av_p)
        for h, lim, exp_s, exp_p in [(4320, 0, 0, 1), (4320, 3, 3, 4), (2560, 0, 0, 0), (2160, 3, 3, 3)]:
            self.assertEqual(_emu_underflow_limit(self.av, h, lim, 0)[1], exp_s)
            self.assertEqual(_emu_underflow_limit(av_p, h, lim, 0)[1], exp_p)

    def test_elf_lifecycle_pl19_pl29_pl30_pl20(self):
        pl19 = (S3 / EXPECTED_PINS["PL19"][0]).read_bytes()
        pl20 = (S3 / EXPECTED_PINS["PL20"][0]).read_bytes()
        pl29 = (S3 / EXPECTED_PINS["PL29"][0]).read_bytes()
        pl30 = (S3 / EXPECTED_PINS["PL30"][0]).read_bytes()

        # PL19 refuses on stock (without K19)
        txt0, av0, lm0 = _emulate_so(pl19, self.av_stock, self.lm_stock)
        self.assertIn(b"nothing is written", txt0)
        self.assertEqual((av0, lm0), (self.av_stock, self.lm_stock))

        # PL19 applies on K19
        txt1, av1, lm1 = _emulate_so(pl19, self.av, self.lm)
        self.assertTrue(txt1.startswith(b"readcheck 1 level 19\n"))
        self.assertIn(b"DONE: ", txt1)
        self.assertEqual(av1, self.av)
        self.assertEqual(lm1[MP_SITE:MP_SITE + 4], bytes.fromhex("00d08252"))
        diffs = [i for i in range(len(self.lm)) if lm1[i] != self.lm[i]]
        self.assertTrue(all(MP_SITE <= i < MP_SITE + 4 for i in diffs))

        # PL19 idempotent
        txt1b, _, lm1b = _emulate_so(pl19, av1, lm1)
        self.assertIn(b"NOTHING TO DO", txt1b)
        self.assertEqual(lm1b, lm1)

        # PL29 refuses without PL19
        txt2r, av2r, _ = _emulate_so(pl29, self.av, self.lm, is_code_level=True)
        self.assertIn(b"is not as the step", txt2r)
        self.assertEqual(av2r, self.av)

        # PL29 refuses on AIVIVT
        txt2c, av2c, _ = _emulate_so(pl29, av1, lm1, is_code_level=True, ctr_kind="AIVIVT")
        self.assertIn(b"neither PIPT nor VIPT", txt2c)
        self.assertEqual(av2c, av1)

        # PL29 applies on K19 + PL19
        txt2, av2, _ = _emulate_so(pl29, av1, lm1, is_code_level=True)
        self.assertTrue(txt2.startswith(b"readcheck 1 level 29\n"))
        self.assertNotIn(b"NOT DONE", txt2)
        self.assertIn(b"DONE: ", txt2)
        ad_diffs = [i for i in range(len(self.av)) if av2[i] != av1[i]]
        self.assertGreater(len(ad_diffs), 0)
        self.assertTrue(all(AV_SITE <= i < AV_SITE + 16 for i in ad_diffs))
        self.assertEqual(av2[AV_SITE:AV_SITE + 4], bytes.fromhex("aac35078"))
        self.assertEqual(av2[AV_SITE + 4:AV_SITE + 8], bytes.fromhex("c90a40b9"))
        self.assertEqual(av2[AV_SITE + 12:AV_SITE + 16], bytes.fromhex("29314a0b"))

        # PL29 idempotent
        txt2b, av2b, _ = _emulate_so(pl29, av2, lm1, is_code_level=True)
        self.assertIn(b"NOTHING TO DO", txt2b)
        self.assertEqual(av2b, av2)

        # PL30 puts back exact K19 + PL19 state
        txt3, av3, _ = _emulate_so(pl30, av2, lm1, is_code_level=True)
        self.assertTrue(txt3.startswith(b"readcheck 1 level 30\n"))
        self.assertIn(b"DONE: ", txt3)
        self.assertEqual(av3, self.av)

        # PL20 puts back exact K19 state
        txt4, _, lm4 = _emulate_so(pl20, av3, lm1)
        self.assertTrue(txt4.startswith(b"readcheck 1 level 20\n"))
        self.assertIn(b"DONE: ", txt4)
        self.assertEqual(lm4, self.lm)

    def test_cli_dry_run_and_selftest(self):
        for act in ("playback57", "playback57-putback"):
            r_dry = subprocess.run([sys.executable, "-I", "-B", str(APPLY), act, "--dry-run"], capture_output=True, text=True, check=True)
            self.assertIn("PL19" if act == "playback57" else "PL30", r_dry.stdout)
            r_st = subprocess.run([sys.executable, "-I", "-B", str(APPLY), act, "--selftest"], capture_output=True, text=True, check=True)
            self.assertIn("every check passed", r_st.stdout)

    def test_no_leaks(self):
        paths = [
            DESIGNS / f"{MP_DESIGN}.json", DESIGNS / f"{AD_DESIGN}.json",
            HELPER / f"expected_mp_{MP_DESIGN}.h", HELPER / f"expected_ad_{AD_DESIGN}.h",
            S3 / "build_a6700_play57.sh",
            *(S3 / fn for fn, _ in EXPECTED_PINS.values()),
            ROOT / "macos/playback_5760x3840.command", ROOT / "macos/playback_putback_5760x3840.command",
            ROOT / "windows/playback_5760x3840.cmd", ROOT / "windows/playback_putback_5760x3840.cmd",
            Path(__file__),
        ]
        for p in paths:
            txt = p.read_bytes().decode("utf-8", "ignore")
            for pat in LEAK_PATTERNS:
                self.assertIsNone(pat.search(txt), f"leak {pat.pattern} in {p.name}")


if __name__ == "__main__":
    unittest.main()
