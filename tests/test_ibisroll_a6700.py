"""Offline verification, AArch64 ELF emulation, and ARM32 Thumb-2 Unicorn tests for 4-Axis Anamorphic IBIS Roll Lock (`ibisroll_a6700_v1`, B16 / B17).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn import arm64_const as A64
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import ct1_common as c  # noqa: E402

BASE = 0x108000
IBIS_DIR = ROOT / "contrib" / "a6700" / "ibisroll"
DESIGN_PATH = IBIS_DIR / "ibisroll_a6700_v1.json"
HEADER_PATH = IBIS_DIR / "expected_words_ibisroll_a6700_v1.h"


def _find_cpapp():
    candidates = []
    if os.environ.get("A6700_CPAPP_B"):
        candidates.append(Path(os.environ["A6700_CPAPP_B"]))
    if os.environ.get("A6700_FW_DIR"):
        fw_dir = Path(os.environ["A6700_FW_DIR"])
        candidates.extend([fw_dir / "cpapp-b.bin", fw_dir / "nflasha8/cpapp-b.bin", fw_dir / "nflasha8_unpacked/cpapp-b.bin"])
    for p in candidates:
        if p.is_file():
            return p
    return None


def parse_header():
    text = HEADER_PATH.read_text(encoding="utf8")
    words_block = text.split("ram_words[] = {")[1].split("};")[0]
    words = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", words_block):
        addr = int(m.group(1), 16)
        stock = bytes(int(x, 16) for x in m.group(2).split(","))
        changed = bytes(int(x, 16) for x in m.group(3).split(","))
        words.append((addr, stock, changed))
    guards_block = text.split("ram_guards[] = {")[1].split("};")[0]
    guards = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*\{([^}]+)\}\s*\}", guards_block):
        addr = int(m.group(1), 16)
        length = int(m.group(2))
        raw = bytes(int(x, 16) for x in m.group(3).split(","))[:length]
        guards.append((addr, length, raw))
    return words, guards


def encode_thumb_movw(rd, imm16):
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    return struct.pack("<HH", 0xF240 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)


def encode_thumb_bw(from_addr, to_addr):
    offset = to_addr - (from_addr + 4)
    imm24 = offset >> 1
    s = (imm24 >> 23) & 1
    i1 = (~((imm24 >> 22) & 1) ^ s) & 1
    i2 = (~((imm24 >> 21) & 1) ^ s) & 1
    imm10 = (imm24 >> 11) & 0x3FF
    imm11 = imm24 & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0x9000 | (i1 << 13) | (1 << 12) | (i2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def _elf_needed(so_path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    return [cstr(va2off(tags[5]) + n) for n in needed]


def _load_elf_arm64(so_path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A64.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STUB, 0x1000), (BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    assert [cstr(va2off(tags[5]) + n) for n in needed] == ["libsencore.so"]
    name = lambda i: cstr(va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * i)[0])
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            val = SOB + add if info & 0xFFFFFFFF == 1027 else stubs[name(info >> 32)]
            mu.mem_write(SOB + where, struct.pack("<Q", val))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, STUB, BUF, PHYS, STACK, STOP, init


def _run_write_elf(so_path, ram, fail_readback_after=None):
    mu, _SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_elf_arm64(so_path)
    st = {"out": bytearray(), "writes": [], "alloc": 0, "n_writes": 0, "corrupt_next_read": False, "fds": {}}
    X = lambda n: getattr(A64, "UC_ARM64_REG_X%d" % n)

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X(0)) == 0x42
            uc.reg_write(X(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            if d == 0:
                assert dst == PHYS and src >= BASE and src + n <= BASE + len(ram)
                data = bytearray(ram[src - BASE:src - BASE + n])
                if st["corrupt_next_read"]:
                    for i in range(len(data)):
                        data[i] ^= 0x55
                    st["corrupt_next_read"] = False
                uc.mem_write(BUF, bytes(data))
            elif d == 1:
                assert src == PHYS and n == 64 and (dst & 63) == 0
                old_line = bytes(ram[dst - BASE:dst - BASE + 64])
                new_line = bytes(uc.mem_read(BUF, 64))
                diffs = [i for i in range(64) if old_line[i] != new_line[i]]
                ram[dst - BASE:dst - BASE + 64] = new_line
                st["writes"].append((dst, diffs))
                st["n_writes"] += 1
                if fail_readback_after is not None and st["n_writes"] == fail_readback_after:
                    st["corrupt_next_read"] = True
            else:
                raise AssertionError(f"bad DMA dir {d}")
            uc.reg_write(X(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, _a3, a4, a5 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3, 4, 5))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            if path == "/dev/mem":
                r = 4
            elif path.endswith("readcheck_result.txt"):
                r = 3
            elif path.startswith("/proc/"):
                st["fds"][5] = [b"im.elf\x00", 0]
                r = 5
            else:
                r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                buf, pos = st["fds"][a0]
                chunk = buf[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 57:
            st["fds"].pop(a0, None)
            r = 0
        elif nr == 222:
            assert a4 == 4 and a5 == PHYS
            uc.reg_write(X(0), BUF)
            return
        elif nr in (61, 78, 160, 215, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A64.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A64.UC_ARM64_REG_LR, STOP)
        mu.emu_start(fn, STOP)
    assert st["alloc"] == 0
    return st["out"].decode(), st


class IbisRollA6700Tests(unittest.TestCase):
    def test_libraries_present_pinned_and_unique(self):
        for step in ("B16", "B17"):
            name, sha, _ = a6700_run.WRITE_STEPS[step]
            lib = a6700_run.S3 / name
            self.assertTrue(lib.is_file(), f"missing {lib}")
            self.assertEqual(c.sha256(lib.read_bytes()), sha, step)
            self.assertEqual(a6700_run.PINS[step], (name, sha))
            self.assertEqual(_elf_needed(lib), ["libsencore.so"])
        self.assertEqual(a6700_run.LEVELS["B16"], 2116)
        self.assertEqual(a6700_run.LEVELS["B17"], 2117)
        self.assertEqual(len(a6700_run.LEVELS), len(set(a6700_run.LEVELS.values())))
        names = [v[0].lower() for v in a6700_run.PINS.values()]
        self.assertEqual(len(names), len(set(names)))

    def test_forms_launchers_kit_options_and_selftest(self):
        self.assertEqual(a6700_apply.STEPS["ibis-roll-lock"], ("B16",))
        self.assertEqual(a6700_apply.STEPS["ibis-roll-lock-putback"], ("B17",))
        self.assertEqual(a6700_apply.one_session_plan(("B16",), True), ("check", "B16"))
        self.assertEqual(a6700_apply.one_session_plan(("B17",), False), ("B17",))

        for name in ("ibis_roll_lock_apply", "ibis_roll_lock_putback"):
            mac = ROOT / "macos" / f"{name}.command"
            win = ROOT / "windows" / f"{name}.cmd"
            self.assertTrue(mac.is_file() and os.access(mac, os.X_OK), mac)
            self.assertTrue(win.is_file() and b"\r\n" in win.read_bytes(), win)

        opts = json.loads((ROOT / "desktop" / "kit_options.json").read_text(encoding="utf8"))
        by_name = {entry["name"]: entry for entry in opts["actions"]}
        self.assertEqual(by_name["IBIS Roll Lock apply"]["args"], ["ibis-roll-lock"])
        self.assertEqual(by_name["IBIS Roll Lock putback"]["args"], ["ibis-roll-lock-putback"])
        self.assertIn("NOT YET RUN ON PHYSICAL HARDWARE", by_name["IBIS Roll Lock apply"]["text"])

        for args in (
            ["ibis-roll-lock"],
            ["ibis-roll-lock-putback"],
            ["apply", "--ibis-roll-lock"],
            ["putback", "--ibis-roll-lock"],
        ):
            for flag in ("--selftest", "--dry-run"):
                subprocess.run(
                    [sys.executable, "-B", str(CT6 / "a6700_apply.py"), *args, flag],
                    capture_output=True,
                    text=True,
                    check=True,
                )

    def test_elf_emulation_apply_putback_refusals_and_rollbacks(self):
        design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
        words, guards = parse_header()
        self.assertEqual(len(words), 5)
        self.assertEqual(len(guards), 7)

        cpapp = _find_cpapp()
        if cpapp is not None:
            stock = cpapp.read_bytes()
            self.assertEqual(hashlib.sha256(stock).hexdigest(), design["artifact_sha256"])
        else:
            buf = bytearray(0x00A00000)
            for addr, st_b, _ in words:
                buf[addr - BASE:addr - BASE + 4] = st_b
            for addr, length, raw in guards:
                buf[addr - BASE:addr - BASE + length] = raw
            stock = bytes(buf)

        b16 = a6700_run.S3 / a6700_run.WRITE_STEPS["B16"][0]
        b17 = a6700_run.S3 / a6700_run.WRITE_STEPS["B17"][0]

        ram = bytearray(stock)
        out, st = _run_write_elf(b16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 5)
        expected_applied = bytearray(stock)
        for addr, _, ch_b in words:
            expected_applied[addr - BASE:addr - BASE + 4] = ch_b
        self.assertEqual(bytes(ram), bytes(expected_applied))

        out2, st2 = _run_write_elf(b16, ram)
        self.assertEqual(len(st2["writes"]), 0)
        self.assertIn("NOTHING TO DO", out2)

        out3, st3 = _run_write_elf(b17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out3)
        self.assertEqual(len(st3["writes"]), 5)
        self.assertEqual(bytes(ram), stock)

        for so, base_img in ((b16, stock), (b17, bytes(expected_applied))):
            for ga, gl, _ in guards:
                for off in {0, gl // 2, gl - 1}:
                    bad = bytearray(base_img)
                    bad[ga - BASE + off] ^= 0x01
                    snap = bytes(bad)
                    o, s = _run_write_elf(so, bad)
                    self.assertEqual(len(s["writes"]), 0)
                    self.assertEqual(bytes(bad), snap)
                    self.assertIn("nothing is written", o)
            for sa, _, _ in words:
                bad = bytearray(base_img)
                bad[sa - BASE] ^= 0xFF
                snap = bytes(bad)
                o, s = _run_write_elf(so, bad)
                self.assertEqual(len(s["writes"]), 0)
                self.assertEqual(bytes(bad), snap)
                self.assertIn("nothing is written", o)

        for so, base_img in ((b16, stock), (b17, bytes(expected_applied))):
            for fail_k in (1, 3, 5):
                bad = bytearray(base_img)
                o, _ = _run_write_elf(so, bad, fail_readback_after=fail_k)
                self.assertEqual(bytes(bad), base_img)
                self.assertTrue("put back" in o or "rolled" in o or "did not stick" in o, o)

    def test_arm32_thumb2_full_cpapp_when_present(self):
        cpapp_path = _find_cpapp()
        if cpapp_path is None:
            self.skipTest("A6700_CPAPP_B not set")
        stock = cpapp_path.read_bytes()
        ram = bytearray(stock)
        _run_write_elf(a6700_run.S3 / a6700_run.WRITE_STEPS["B16"][0], ram)
        applied_bytes = bytes(ram)
        _run_write_elf(a6700_run.S3 / a6700_run.WRITE_STEPS["B17"][0], ram)
        self.assertEqual(bytes(ram), stock)

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for base, size in (
            (0x00A9E000, 0x7000),
            (0x01680000, 0x1000),
            (0x01954000, 0x1000),
            (0x01A0E000, 0x2000),
            (0x01A65000, 0x1000),
            (0x02000000, 0x2000),
        ):
            uc.mem_map(base, size)
        uc.mem_write(0x00A9E000, stock[0x00A9E000 - BASE:0x00AA5000 - BASE])
        uc.mem_write(0x01954800, struct.pack("<HH", 0, 0x0042))
        uc.mem_write(0x01954500, struct.pack("<I", 0x01954800))
        uc.mem_write(0x01680778 + 0x24, struct.pack("<I", 0))
        RET = 0x00AA4F00
        uc.mem_write(RET, bytes.fromhex("00be"))

        # Sentinel at 0x00a9e74c..0x00a9e756 to observe stock 5-axis integration branch
        sentinel = encode_thumb_movw(0, 0x5A15) + bytes.fromhex("8446") + encode_thumb_bw(0x00A9E752, 0x00A9EFAC)
        uc.mem_write(0x00A9E74C, sentinel)

        def run_fn(addr, r0=0, r1=0):
            uc.reg_write(UC_ARM_REG_SP, 0x02001800)
            uc.reg_write(UC_ARM_REG_LR, RET | 1)
            uc.reg_write(UC_ARM_REG_R0, r0)
            uc.reg_write(UC_ARM_REG_R1, r1)
            uc.reg_write(UC_ARM_REG_R12, 0)
            uc.emu_start(addr | 1, RET)
            return uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R12)

        def seed():
            uc.mem_write(0x01A0EE66, struct.pack("<HHHH", 0x1111, 0x1234, 0x5678, 0xFE3E))
            uc.mem_write(0x019540C8, struct.pack("<5I", 10, 20, 30, 40, 50))
            uc.mem_write(0x019540E0, struct.pack("<5I", 60, 70, 80, 90, 100))
            uc.mem_write(0x01A6500F, bytes([0, 7, 8]))
            uc.mem_write(0x01A0EC00, struct.pack("<HH", 0x0ABC, 0x0DEF))

        # 1. Stock
        seed()
        _, r12 = run_fn(0x00A9E678)
        self.assertEqual(r12, 0x5A15)
        run_fn(0x00A9F1AC, r0=0x01A0ED00, r1=0x01A0ED02)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x01A0ED00, 4)), (0x1234, 0x5678))
        self.assertEqual(struct.unpack("<h", struct.pack("<H", run_fn(0x00A9F1C6)[0] & 0xFFFF))[0], -450)
        self.assertEqual(struct.unpack("<h", struct.pack("<H", run_fn(0x00A9F1D4)[0] & 0xFFFF))[0], -450)

        # 2. Applied via ELF B16
        uc.mem_write(0x00A9E000, applied_bytes[0x00A9E000 - BASE:0x00AA5000 - BASE])
        uc.mem_write(0x00A9E74C, sentinel)
        uc.ctl_remove_cache(0x00A9E000, 0x00AA5000)
        seed()
        _, r12 = run_fn(0x00A9E678)
        self.assertEqual(r12, 0)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x01A0EE66, 4)), (0, 0))
        self.assertEqual(struct.unpack("<H", uc.mem_read(0x01A0EE6C, 2))[0], 0)
        self.assertEqual(struct.unpack("<4I", uc.mem_read(0x019540C8, 16)), (0, 0, 0, 0))
        self.assertEqual(struct.unpack("<5I", uc.mem_read(0x019540E0, 20)), (0, 0, 0, 0, 0))
        self.assertEqual(list(uc.mem_read(0x01A6500F, 3)), [1, 0, 0])
        run_fn(0x00A9F1AC, r0=0x01A0ED00, r1=0x01A0ED02)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x01A0ED00, 4)), (0, 0))
        self.assertEqual(run_fn(0x00A9F1C6)[0], 0)
        self.assertEqual(run_fn(0x00A9F1D4)[0], 0)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x01A0EC00, 4)), (0x0ABC, 0x0DEF))

        # 3. Putback via ELF B17
        uc.mem_write(0x00A9E000, stock[0x00A9E000 - BASE:0x00AA5000 - BASE])
        uc.mem_write(0x00A9E74C, sentinel)
        uc.ctl_remove_cache(0x00A9E000, 0x00AA5000)
        seed()
        _, r12 = run_fn(0x00A9E678)
        self.assertEqual(r12, 0x5A15)
        run_fn(0x00A9F1AC, r0=0x01A0ED00, r1=0x01A0ED02)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(0x01A0ED00, 4)), (0x1234, 0x5678))


if __name__ == "__main__":
    unittest.main()
