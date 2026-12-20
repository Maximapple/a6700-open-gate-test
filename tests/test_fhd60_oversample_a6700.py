"""Offline verification, AArch64 ELF emulation, and ARM32 Thumb-2 Unicorn tests for ILCE-6700 (A6700) 2.00 1080p 59.94p/50p 6K oversampling (fhd60_oversample_a6700_v1, OS41/OS42).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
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

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn import arm64_const as A64
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402

CP_BASE = 0x108000
EXPECTED_CP_SHA256 = "61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559"
DESIGN_PATH = ROOT / "windows/tools/modding/designs/fhd60_oversample_a6700_v1.json"
HEADER_PATH = CT6 / "helper/expected_sites_fhd60_oversample_a6700_v1.h"
S3 = CT6 / "helper_a6700"

REC_START, REC_END = 0x004B4434, 0x004B4670
LIVE_START, LIVE_END = 0x00B0D84A, 0x00B0D9BA
IMAGER_FN = 0x0096E94A
MODE_CHECK_FN = 0x0096EA8A
FATAL_LOG_FN = 0x00B287B4
IMAGER_OBJ = 0x017FAB08

EXPECTED_HASHES = {
    "OS41": ("libJit_a6700_OS41.so", "a42d50d48a8daccf04e60fd2cc37bdcf4c1d629f36fe69d88d326c4ae927d2bf"),
    "OS42": ("libJit_a6700_OS42.so", "c35f9a079f7d6739dc484c5ecb70f1ca4186c6eb3019739241dff571fb800807"),
}

LEAK_PATTERNS = [
    re.compile(p)
    for p in ("/U" + "sers/", r"\." + "para" + "dev", "D08D60" + "1F53D9")
]


def _find_cpapp():
    candidates = []
    for var in ("A6700_CPAPP_B", "SONY_CPAPP_B"):
        if os.environ.get(var):
            candidates.append(Path(os.environ[var]))
    for var in ("A6700_FW_DIR", "SONY_FW_DIR"):
        fw = os.environ.get(var)
        if fw:
            candidates.extend([
                Path(fw) / "cpapp-b.bin",
                Path(fw) / "0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin",
                Path(fw) / "0700_part_image/dev/nflasha8/cpapp-b.bin",
            ])
    candidates.extend([
        ROOT / "windows/work/extracted/a6700_200/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin",
        ROOT / "windows/work/extracted/a6700_200/0700_part_image/dev/nflasha8/cpapp-b.bin",
    ])
    for p in candidates:
        if p.is_file():
            return p
    return None


def _parse_a64_elf(so_bytes):
    assert so_bytes[:4] == b"\x7fELF" and so_bytes[4] == 2 and so_bytes[5] == 1
    assert struct.unpack_from("<H", so_bytes, 18)[0] == 183
    e_phoff = struct.unpack_from("<Q", so_bytes, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 54)
    loads = []
    dyn_off = dyn_size = 0
    for i in range(e_phnum):
        p_type, p_flags, p_off, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            loads.append((p_vaddr, p_off, p_filesz, p_memsz, p_flags))
        elif p_type == 2:
            dyn_off, dyn_size = p_off, p_filesz
    dyn, needed = {}, []
    for off in range(dyn_off, dyn_off + dyn_size, 16):
        tag, val = struct.unpack_from("<qQ", so_bytes, off)
        if tag == 0:
            break
        if tag == 1:
            needed.append(val)
        else:
            dyn[tag] = val

    def v2o(va):
        for lv, lo, lfsz, _, _ in loads:
            if lv <= va < lv + lfsz:
                return lo + (va - lv)
        raise ValueError(f"vaddr 0x{va:x} not mapped")

    strtab = v2o(dyn[5])
    symtab = v2o(dyn[6])
    cstr = lambda so: so_bytes[strtab + so:so_bytes.index(0, strtab + so)].decode("ascii")
    relas = []
    for ptr_t, sz_t in ((7, 8), (23, 2)):
        if ptr_t in dyn and sz_t in dyn:
            roff = v2o(dyn[ptr_t])
            for pos in range(roff, roff + dyn[sz_t], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", so_bytes, pos)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {
        "loads": loads,
        "needed": [cstr(x) for x in needed],
        "soname": cstr(dyn[14]) if 14 in dyn else "",
        "relas": relas,
        "sym_name": lambda idx: cstr(struct.unpack_from("<I", so_bytes, symtab + idx * 24)[0]),
        "init_va": dyn[25],
        "init_sz": dyn[27],
    }


def _run_a64_helper(so_bytes, cp_pages, *, existing_result=None, dma_fail_fn=None, read_corrupt_fn=None):
    info = _parse_a64_elf(so_bytes)
    ELF_BASE, STUB_BASE, STACK_BASE, STACK_SIZE = 0x40000000, 0x41000000, 0x42000000, 0x20000
    DMM_PHYS, DMM_VA, RESULT_PATH = 0x440000000, 0x50000000, "/tmp_wbshd/readcheck_result.txt"
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    max_va = max(v + msz for v, _, _, msz, _ in info["loads"])
    uc.mem_map(ELF_BASE, ((max_va + 0xFFF) & ~0xFFF) + 0x2000)
    for vaddr, foff, filesz, _, _ in info["loads"]:
        if filesz:
            uc.mem_write(ELF_BASE + vaddr, so_bytes[foff:foff + filesz])
    uc.mem_map(STUB_BASE, 0x2000)
    ret_sentinel = STUB_BASE + 0x1000
    stubs = {"_Z9dmm_allocjPj": STUB_BASE + 0x100, "_Z8dmm_freej": STUB_BASE + 0x110, "sen_dma_transfer": STUB_BASE + 0x120}
    for addr in list(stubs.values()) + [ret_sentinel]:
        uc.mem_write(addr, struct.pack("<I", 0xD4200000))
    for r_off, r_type, r_sym, r_add in info["relas"]:
        if r_type == 1027:
            uc.mem_write(ELF_BASE + r_off, struct.pack("<Q", ELF_BASE + r_add))
        elif r_type in (1025, 1026):
            uc.mem_write(ELF_BASE + r_off, struct.pack("<Q", stubs[info["sym_name"](r_sym)]))
        else:
            raise AssertionError(f"unsupported reloc {r_type}")
    ctors = [struct.unpack("<Q", uc.mem_read(ELF_BASE + info["init_va"] + i, 8))[0] for i in range(0, info["init_sz"], 8)]
    assert len(ctors) == 1
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.reg_write(A64.UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)

    state = {"mapped": False, "files": {}, "next_fd": 3, "fds": {}, "dma": []}
    if existing_result is not None:
        state["files"][RESULT_PATH] = bytearray(existing_result)

    def read_cstr(va):
        out = bytearray()
        while True:
            b = uc.mem_read(va + len(out), 1)[0]
            if b == 0:
                return out.decode("utf-8", "replace")
            out.append(b)

    def hook_intr(emu, _intno, _ud):
        pc = emu.reg_read(A64.UC_ARM64_REG_PC)
        if pc == ret_sentinel:
            emu.emu_stop()
            return
        if pc == stubs["_Z9dmm_allocjPj"]:
            emu.mem_write(emu.reg_read(A64.UC_ARM64_REG_X1), struct.pack("<I", 0x1234))
            emu.reg_write(A64.UC_ARM64_REG_X0, DMM_PHYS)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return
        if pc == stubs["_Z8dmm_freej"]:
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return
        if pc == stubs["sen_dma_transfer"]:
            d = emu.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            s = emu.reg_read(A64.UC_ARM64_REG_X1)
            dst = emu.reg_read(A64.UC_ARM64_REG_X2)
            sz = emu.reg_read(A64.UC_ARM64_REG_X3) & 0xFFFFFFFF
            assert sz == 4096
            seq = len(state["dma"])
            state["dma"].append((d, s, dst, sz))
            if dma_fail_fn and dma_fail_fn(seq, d, s, dst, sz):
                emu.reg_write(A64.UC_ARM64_REG_X0, 1)
            elif d == 0:
                page = bytearray(cp_pages[s])
                if read_corrupt_fn:
                    read_corrupt_fn(seq, s, page)
                emu.mem_write(DMM_VA, bytes(page))
                emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            else:
                cp_pages[dst][:] = bytes(emu.mem_read(DMM_VA, 4096))
                emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return
        sc, x0, x1, x2 = (
            emu.reg_read(A64.UC_ARM64_REG_X8),
            emu.reg_read(A64.UC_ARM64_REG_X0),
            emu.reg_read(A64.UC_ARM64_REG_X1),
            emu.reg_read(A64.UC_ARM64_REG_X2),
        )
        if sc == 56:  # openat
            path = read_cstr(x1)
            if path == RESULT_PATH and (x2 & 0xC0) == 0xC0 and path in state["files"]:
                emu.reg_write(A64.UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
            else:
                fd = state["next_fd"]
                state["next_fd"] += 1
                state["fds"][fd] = path
                if path == RESULT_PATH:
                    state["files"][path] = bytearray()
                emu.reg_write(A64.UC_ARM64_REG_X0, fd)
        elif sc == 64:  # write
            data = bytes(emu.mem_read(x1, x2))
            state["files"][state["fds"][x0]].extend(data)
            emu.reg_write(A64.UC_ARM64_REG_X0, len(data))
        elif sc == 57:  # close
            state["fds"].pop(x0, None)
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif sc == 175:  # geteuid
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif sc == 222:  # mmap
            if not state["mapped"]:
                emu.mem_map(DMM_VA, ((x1 + 0xFFF) & ~0xFFF))
                state["mapped"] = True
            emu.reg_write(A64.UC_ARM64_REG_X0, DMM_VA)
        elif sc == 215:  # munmap
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"unexpected syscall {sc}")

    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.reg_write(A64.UC_ARM64_REG_X30, ret_sentinel)
    uc.emu_start(ctors[0], ret_sentinel, count=5000000)
    assert uc.reg_read(A64.UC_ARM64_REG_PC) == ret_sentinel
    return (bytes(state["files"][RESULT_PATH]) if RESULT_PATH in state["files"] else None), cp_pages, state["dma"]


def _check_contract(data, level):
    head = re.match(rb"readcheck 1 level %d\neuid (\d+)\n" % level, data)
    done = re.search(rb"== done, bytes written before this line: (\d+)\n\Z", data)
    assert head and done and int(done.group(1)) == done.start(1)
    text = data.decode("utf-8", "replace")
    lines = text.split("\n")
    pick = lambda s: next((ln for ln in lines if ln.startswith(s)), None)
    outcome = (
        "UNDO INCOMPLETE" if pick("!! UNDO INCOMPLETE") or pick("UNDO INCOMPLETE")
        else "DONE" if pick("DONE: ")
        else "NOTHING TO DO" if pick("NOTHING TO DO")
        else "NOT DONE" if pick("NOT DONE: ")
        else "UNKNOWN"
    )
    return outcome, text


def _build_stock_pages(design, cp_bytes=None):
    pages = {}
    addrs = {int(p["page"], 16) for p in design["patches"]} | {int(g["page"], 16) for g in design["guards"]}
    for pa in addrs:
        if cp_bytes is not None:
            pages[pa] = bytearray(cp_bytes[pa - CP_BASE:pa - CP_BASE + 4096])
        else:
            buf = bytearray(b"\xaa" * 4096)
            for p in design["patches"]:
                if int(p["page"], 16) == pa:
                    o = int(p["ram_address"], 16) & 0xFFF
                    buf[o:o + 4] = bytes.fromhex(p["old"])
            for g in design["guards"]:
                if int(g["page"], 16) == pa:
                    o = int(g["ram_address"], 16) & 0xFFF
                    gb = bytes.fromhex(g["bytes"])
                    buf[o:o + len(gb)] = gb
            pages[pa] = buf
    return pages


def _clone(m):
    return {k: bytearray(v) for k, v in m.items()}


def _run_thumb_branch(cp_bytes, fn_addr, r0, r1, r2, r3, allowed):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x100000, 0x1200000)
    uc.mem_write(CP_BASE, cp_bytes)
    uc.mem_map(0x20000000, 0x10000)
    sp, ret_addr = 0x20008000, 0x2000FF00
    uc.mem_write(sp, struct.pack("<I", 0))
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_LR, ret_addr | 1)
    uc.reg_write(UC_ARM_REG_R0, r0)
    uc.reg_write(UC_ARM_REG_R1, r1)
    uc.reg_write(UC_ARM_REG_R2, r2)
    uc.reg_write(UC_ARM_REG_R3, r3)
    fatals = []

    def hook(emu, addr, _sz, _ud):
        if addr == IMAGER_FN:
            emu.reg_write(UC_ARM_REG_R0, IMAGER_OBJ)
            emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))
        elif addr == MODE_CHECK_FN:
            mode = emu.reg_read(UC_ARM_REG_R1)
            emu.reg_write(UC_ARM_REG_R0, 1 if mode in allowed else 0)
            emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))
        elif addr == FATAL_LOG_FN:
            fatals.append(addr)
            emu.reg_write(UC_ARM_REG_R0, 0)
            emu.reg_write(UC_ARM_REG_PC, emu.reg_read(UC_ARM_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.emu_start(fn_addr | 1, ret_addr, count=2000)
    return uc.reg_read(UC_ARM_REG_R0), fatals


class TestFhd60OversampleA6700(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.design = json.loads(DESIGN_PATH.read_text(encoding="utf-8"))
        cp_path = _find_cpapp()
        cls.cp_bytes = cp_path.read_bytes() if cp_path is not None else None

    def test_pins_levels_and_elf_metadata(self):
        self.assertEqual(a6700_run.LEVELS["OS41"], 6241)
        self.assertEqual(a6700_run.LEVELS["OS42"], 6242)
        self.assertEqual(a6700_apply.STEPS["fhd60-oversample"], ("OS41",))
        self.assertEqual(a6700_apply.STEPS["fhd60-oversample-putback"], ("OS42",))
        for step, (fname, sha) in EXPECTED_HASHES.items():
            self.assertEqual(a6700_run.PINS[step], (fname, sha))
            data = (S3 / fname).read_bytes()
            self.assertLessEqual(len(data), 65520)
            self.assertEqual(hashlib.sha256(data).hexdigest(), sha)
            info = _parse_a64_elf(data)
            self.assertEqual(info["soname"], "libJit.so")
            self.assertEqual(info["needed"], ["libsencore.so"])

    def test_firmware_sites_guards_and_capstone_roundtrip(self):
        if self.cp_bytes is None:
            self.skipTest("a6700_200 cpapp-b.bin not available")
        self.assertEqual(hashlib.sha256(self.cp_bytes).hexdigest(), EXPECTED_CP_SHA256)
        hdr = HEADER_PATH.read_text(encoding="utf-8")
        for p in self.design["patches"]:
            ram, foff = int(p["ram_address"], 16), int(p["file_off"], 16)
            self.assertEqual(ram - CP_BASE, foff)
            self.assertEqual(self.cp_bytes[foff:foff + 4], bytes.fromhex(p["old"]))
            self.assertIn(f"0x{ram:08x}U", hdr)
        for g in self.design["guards"]:
            ram, foff = int(g["ram_address"], 16), int(g["file_off"], 16)
            gb = bytes.fromhex(g["bytes"])
            self.assertEqual(ram - CP_BASE, foff)
            self.assertEqual(self.cp_bytes[foff:foff + len(gb)], gb)
        mode_ids = struct.unpack_from("<31I", self.cp_bytes, 0x00DC7B5C - CP_BASE)
        col_map = struct.unpack_from("<31I", self.cp_bytes, 0x010CE250 - CP_BASE)
        i_0b20, i_0820 = mode_ids.index(0x0B20), mode_ids.index(0x0820)
        self.assertEqual((col_map[i_0b20], col_map[i_0820]), (4, 1))
        s0_0b20 = struct.unpack_from("<19H", self.cp_bytes, 0x00EB4CC2 - CP_BASE + i_0b20 * 38)
        s0_0820 = struct.unpack_from("<19H", self.cp_bytes, 0x00EB4CC2 - CP_BASE + i_0820 * 38)
        self.assertEqual((s0_0b20[4], s0_0b20[13]), (1984, 1116))
        self.assertEqual((s0_0820[4], s0_0820[13]), (5952, 3348))
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        patched = bytearray(self.cp_bytes)
        for p in self.design["patches"]:
            foff = int(p["file_off"], 16)
            patched[foff:foff + 4] = bytes.fromhex(p["new"])
        patch_addrs = {int(p["ram_address"], 16) for p in self.design["patches"]}
        for start, end, expected_diffs in ((REC_START, REC_END, 2), (LIVE_START, LIVE_END, 2)):
            s_i = list(md.disasm(self.cp_bytes[start - CP_BASE:end - CP_BASE], start))
            p_i = list(md.disasm(bytes(patched[start - CP_BASE:end - CP_BASE]), start))
            self.assertEqual(len(s_i), len(p_i))
            diffs = [a for a, b in zip(s_i, p_i) if a.bytes != b.bytes]
            self.assertEqual(len(diffs), expected_diffs)
            for d in diffs:
                self.assertIn(d.address, patch_addrs)

    def test_arm32_thumb_unicorn_branches(self):
        if self.cp_bytes is None:
            self.skipTest("a6700_200 cpapp-b.bin not available")
        patched = bytearray(self.cp_bytes)
        for p in self.design["patches"]:
            foff = int(p["file_off"], 16)
            patched[foff:foff + 4] = bytes.fromhex(p["new"])
        patched = bytes(patched)
        high_fps = {0x0520, 0x0820, 0x0B20, 0x2820, 0x0521, 0x0821, 0x0B21}
        low_fps = high_fps | {0x0580, 0x0880, 0x0B80, 0x2880}
        cases = [
            (LIVE_START, (0, 4, 0, 0), high_fps, 0x0B20, 0x0820),
            (LIVE_START, (0, 4, 0, 2), high_fps, 0x0B20, 0x0820),
            (LIVE_START, (0, 3, 0, 0), high_fps, 0x0820, 0x0820),
            (LIVE_START, (0, 3, 0, 2), high_fps, 0x2820, 0x2820),
            (LIVE_START, (0, 2, 0, 0), high_fps, 0x0520, 0x0520),
            (REC_START, (0, 4, 0, 0), high_fps, 0x0B20, 0x0820),
            (REC_START, (0, 4, 0, 0), low_fps, 0x0B80, 0x0B80),
            (REC_START, (0, 3, 0, 0), high_fps, 0x0820, 0x0820),
            (REC_START, (0, 3, 0, 0), low_fps, 0x0880, 0x0880),
            (REC_START, (0, 3, 0, 2), high_fps, 0x2820, 0x2820),
        ]
        for fn, args, allowed, exp_s, exp_p in cases:
            s_ret, s_fat = _run_thumb_branch(self.cp_bytes, fn, *args, allowed)
            p_ret, p_fat = _run_thumb_branch(patched, fn, *args, allowed)
            self.assertEqual((s_fat, p_fat), ([], []))
            self.assertEqual(s_ret, exp_s)
            self.assertEqual(p_ret, exp_p)

    def test_aarch64_elf_apply_putback_guards_and_rollback(self):
        os41 = (S3 / EXPECTED_HASHES["OS41"][0]).read_bytes()
        os42 = (S3 / EXPECTED_HASHES["OS42"][0]).read_bytes()
        stock = _build_stock_pages(self.design, self.cp_bytes)

        # Apply -> DONE, exact 4-site mutation only
        res, mem, _ = _run_a64_helper(os41, _clone(stock))
        out, txt = _check_contract(res, 41)
        self.assertEqual(out, "DONE", txt)
        changed = {pa + i for pa in stock for i in range(4096) if mem[pa][i] != stock[pa][i]}
        expected_mut = {
            int(p["ram_address"], 16) + i
            for p in self.design["patches"]
            for i in range(4)
            if bytes.fromhex(p["old"])[i] != bytes.fromhex(p["new"])[i]
        }
        self.assertEqual(changed, expected_mut)
        patched_snap = _clone(mem)

        # Idempotent apply -> NOTHING TO DO, zero DMA writes
        res2, mem2, dma2 = _run_a64_helper(os41, _clone(patched_snap))
        self.assertEqual(_check_contract(res2, 41)[0], "NOTHING TO DO")
        self.assertEqual(mem2, patched_snap)
        self.assertTrue(all(d == 0 for d, *_ in dma2))

        # Putback -> DONE, exact stock restored
        res3, mem3, _ = _run_a64_helper(os42, _clone(patched_snap))
        self.assertEqual(_check_contract(res3, 42)[0], "DONE")
        self.assertEqual(mem3, stock)

        # Idempotent putback -> NOTHING TO DO
        res4, mem4, dma4 = _run_a64_helper(os42, _clone(stock))
        self.assertEqual(_check_contract(res4, 42)[0], "NOTHING TO DO")
        self.assertEqual(mem4, stock)
        self.assertTrue(all(d == 0 for d, *_ in dma4))

        # L5 sensor guard refusal
        mem_l5 = _clone(stock)
        mem_l5[0x00EB4000][0xD28:0xD2A] = b"\x24\x0f"
        mem_l5[0x00DC7000][0xC06:0xC08] = b"\xd6\x00"
        mem_l5[0x00EB5000][0x61A:0x61C] = b"\xd6\x00"
        mem_l5[0x010CD000][0x675] = 0x27
        r5, m5, d5 = _run_a64_helper(os41, _clone(mem_l5))
        o5, t5 = _check_contract(r5, 41)
        self.assertEqual(o5, "NOT DONE")
        self.assertIn("sensor-window guard refused", t5)
        self.assertEqual(m5, mem_l5)
        self.assertTrue(all(d == 0 for d, *_ in d5))

        # T5 sensor guard refusal
        mem_t5 = _clone(stock)
        mem_t5[0x00EB4000][0xD28:0xD2A] = b"\x80\x0f"
        mem_t5[0x00DC7000][0xC06:0xC08] = b"\x5e\x00"
        mem_t5[0x00EB5000][0x61A:0x61C] = b"\x5e\x00"
        mem_t5[0x010CD000][0x675] = 0xAF
        r6, m6, d6 = _run_a64_helper(os41, _clone(mem_t5))
        self.assertEqual(_check_contract(r6, 41)[0], "NOT DONE")
        self.assertEqual(m6, mem_t5)
        self.assertTrue(all(d == 0 for d, *_ in d6))

        # Code anchor refusal
        mem_ca = _clone(stock)
        mem_ca[0x004B4000][0x638] ^= 0x01
        r7, m7, d7 = _run_a64_helper(os41, _clone(mem_ca))
        self.assertEqual(_check_contract(r7, 41)[0], "NOT DONE")
        self.assertEqual(m7, mem_ca)
        self.assertTrue(all(d == 0 for d, *_ in d7))

        # Mixed bytes refusal
        mem_mix = _clone(stock)
        mem_mix[0x004B4000][0x5C8] = 0x02
        r8, m8, d8 = _run_a64_helper(os41, _clone(mem_mix))
        self.assertEqual(_check_contract(r8, 41)[0], "NOT DONE")
        self.assertEqual(m8, mem_mix)
        self.assertTrue(all(d == 0 for d, *_ in d8))

        # DMA write failure on 2nd write -> rollback restores stock
        ws = {"n": 0}
        def fail_w2(_seq, d, _s, _dst, _sz):
            if d == 1:
                ws["n"] += 1
                return ws["n"] == 2
            return False
        r9, m9, _ = _run_a64_helper(os41, _clone(stock), dma_fail_fn=fail_w2)
        o9, t9 = _check_contract(r9, 41)
        self.assertEqual(o9, "NOT DONE")
        self.assertIn("original pages restored and verified", t9)
        self.assertEqual(m9, stock)

        # Corrupted readback + failing undo -> UNDO INCOMPLETE
        wc = {"n": 0}
        def fail_undo(_seq, d, _s, _dst, _sz):
            if d == 1:
                wc["n"] += 1
                return wc["n"] >= 2
            return False
        def corrupt_rb(_seq, s, page):
            if wc["n"] == 1 and s == 0x004B4000:
                page[0x5C8] ^= 0xFF
        r10, _, _ = _run_a64_helper(os41, _clone(stock), dma_fail_fn=fail_undo, read_corrupt_fn=corrupt_rb)
        self.assertEqual(_check_contract(r10, 41)[0], "UNDO INCOMPLETE")

        # O_EXCL -> zero DMA, existing result untouched
        r11, m11, d11 = _run_a64_helper(os41, _clone(stock), existing_result=b"keep")
        self.assertEqual((r11, m11, d11), (b"keep", stock, []))

    def test_cli_selftest_dry_run_and_incompatibility(self):
        apply_py = str(CT6 / "a6700_apply.py")
        for action in ("fhd60-oversample", "fhd60-oversample-putback"):
            r_dry = subprocess.run([sys.executable, "-I", "-B", apply_py, action, "--dry-run"], capture_output=True, text=True, check=True)
            self.assertIn("OS41" if action == "fhd60-oversample" else "OS42", r_dry.stdout)
            r_st = subprocess.run([sys.executable, "-I", "-B", apply_py, action, "--selftest"], capture_output=True, text=True, check=True)
            self.assertIn("every check passed", r_st.stdout)
        # Combined with screen
        r_scr = subprocess.run([sys.executable, "-I", "-B", apply_py, "screen", "--fhd60-oversample", "--dry-run"], capture_output=True, text=True, check=True)
        self.assertIn("OS41", r_scr.stdout)
        # Incompatible with Open Gate
        for bad in ("apply", "apply32", "applyfull", "apply50", "apply57", "putback", "test1"):
            r_bad = subprocess.run([sys.executable, "-I", "-B", apply_py, bad, "--fhd60-oversample", "--dry-run"], capture_output=True, text=True)
            self.assertNotEqual(r_bad.returncode, 0, f"should reject {bad} --fhd60-oversample")

    def test_no_leaks_in_new_files(self):
        files = [
            DESIGN_PATH,
            HEADER_PATH,
            CT6 / "helper/fhd60_oversample.c",
            S3 / "build_a6700_fhd60.sh",
            S3 / "libJit_a6700_OS41.so",
            S3 / "libJit_a6700_OS42.so",
            ROOT / "macos/fhd60_oversample_apply.command",
            ROOT / "macos/fhd60_oversample_putback.command",
            ROOT / "windows/fhd60_oversample_apply.cmd",
            ROOT / "windows/fhd60_oversample_putback.cmd",
            Path(__file__),
        ]
        for p in files:
            raw = p.read_bytes()
            text = raw.decode("utf-8", "ignore")
            for pat in LEAK_PATTERNS:
                self.assertIsNone(pat.search(text), f"leak match {pat.pattern} in {p.name}")


if __name__ == "__main__":
    unittest.main()
