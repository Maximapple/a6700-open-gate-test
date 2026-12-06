"""Offline Unicorn ARM32 Thumb-2, AArch64 ELF, and lifecycle tests for A6700 2.00 desqueeze_af_a6700_v1 (U49..U51).

OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only.
Also proves why anamorphic_17_18x is N/A on A6700 2.00 (appFw.so/cpapp-b.bin only expose 1.0x/1.3x/2.0x).
"""
import json
import os
import stat
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_ERR_WRITE_PROT,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import ct1_common as c  # noqa: E402

DESIGNS = ROOT / "windows/tools/modding/designs"
HELPER = CT6 / "helper"
CP_BASE = 0x108000
CP_RAM_BASE = 0x00100000
CP_RAM_SIZE = 0x01900000


def find_cpapp():
    for var in ("A6700_CPAPP_B", "A6700_CPAPP"):
        env = os.environ.get(var)
        if env and Path(env).is_file():
            return Path(env)
    fw_dir = os.environ.get("A6700_FW_DIR")
    if fw_dir:
        for rel in ("nflasha8_unpacked/cpapp-b.bin", "nflasha8/cpapp-b.bin", "cpapp-b.bin"):
            cand = Path(fw_dir) / rel
            if cand.is_file():
                return cand
    for rel in (
        "windows/work/extracted/a6700_200/0700_part_image/dev/nflasha8/cpapp-b.bin",
        "windows/work/extracted/a6700_200/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin",
    ):
        cand = ROOT / rel
        if cand.is_file():
            return cand
    return None


def find_appfw():
    env = os.environ.get("A6700_APPFW")
    if env and Path(env).is_file():
        return Path(env)
    fw_dir = os.environ.get("A6700_FW_DIR")
    if fw_dir:
        for rel in ("nflasha15_unpacked/lib/appFw.so", "nflasha15/lib/appFw.so", "lib/appFw.so"):
            cand = Path(fw_dir) / rel
            if cand.is_file():
                return cand
    return None


def parse_elf64(path: Path) -> dict:
    elf = path.read_bytes()
    assert len(elf) <= 65520, f"{path.name}: {len(elf)} > 65520"
    assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1
    e_type, e_machine = struct.unpack_from("<HH", elf, 0x10)
    assert e_type == 3 and e_machine == 183
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyn_ph = [], None
    for k in range(e_phnum):
        pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, pmsz, poff, pf))
        elif pt == 2:
            dyn_ph = (pva, pfsz, poff)
    assert dyn_ph is not None
    va2off = lambda va: next(poff + va - pva for pva, pfsz, _, poff, _ in loads if pva <= va < pva + pfsz)
    cstr = lambda off: elf[off : elf.index(b"\0", off)].decode("ascii")
    dyns = []
    off = dyn_ph[2]
    while off < dyn_ph[2] + dyn_ph[1]:
        t, v = struct.unpack_from("<qQ", elf, off)
        off += 16
        if t == 0:
            break
        dyns.append((t, v))
    dmap = {t: v for t, v in dyns}
    strtab = va2off(dmap[5])
    symtab = va2off(dmap[6])
    assert [cstr(strtab + v) for t, v in dyns if t == 1] == ["libsencore.so"]
    assert cstr(strtab + dmap[14]) == "libJit.so"
    assert dmap.get(27, 0) == 8
    _, nchain = struct.unpack_from("<II", elf, va2off(dmap[4]))
    syms, undef = {}, set()
    for si in range(nchain):
        st_name, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", elf, symtab + si * 24)
        nm = cstr(strtab + st_name) if st_name else ""
        syms[si] = nm
        if si > 0 and st_shndx == 0:
            undef.add(nm)
    assert undef == {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}, undef
    relas = []
    for bt, st in ((7, 8), (23, 2)):
        if bt in dmap:
            ro = va2off(dmap[bt])
            for j in range(0, dmap[st], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, ro + j)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {"bytes": elf, "loads": loads, "init_array_va": dmap[25], "syms": syms, "relas": relas}


def run_elf_on_ram(elf_info: dict, ram: bytearray, fail_on_write_num=None, corrupt_readback_after=None):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    SO_BASE, STUB_BASE, DMA_BUF, DMA_PHYS = 0x10000000, 0x20000000, 0x30000000, 0x410000000
    STACK, STOP = 0x40000000, 0x50000000
    for b, sz in ((SO_BASE, 0x100000), (STUB_BASE, 0x1000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(b, sz)
    mu.mem_map(DMA_BUF, 0x2000, UC_PROT_READ)
    elf = elf_info["bytes"]
    for pva, pfsz, _, poff, _ in elf_info["loads"]:
        mu.mem_write(SO_BASE + pva, elf[poff : poff + pfsz])
    stubs = {"_Z9dmm_allocjPj": STUB_BASE, "_Z8dmm_freej": STUB_BASE + 16, "sen_dma_transfer": STUB_BASE + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for r_off, r_type, r_sym, r_add in elf_info["relas"]:
        if r_type == 1027:
            val = SO_BASE + r_add
        elif r_type in (1025, 1026):
            val = stubs[elf_info["syms"][r_sym]] + r_add
        else:
            raise AssertionError(f"unsupported reloc {r_type}")
        mu.mem_write(SO_BASE + r_off, struct.pack("<Q", val))

    st = {"dma_reads": [], "dma_writes": [], "alloc": 0, "files": {}, "mmap_rw": 0, "mmap_ro": 0, "dma_prot": UC_PROT_READ, "corrupt_next": False}
    xs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5]

    def ret(v):
        mu.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)
        mu.reg_write(UC_ARM64_REG_PC, mu.reg_read(UC_ARM64_REG_LR))

    def on_alloc(*_):
        mu.mem_write(mu.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 1))
        st["alloc"] += 1
        ret(DMA_PHYS)

    def on_free(*_):
        st["alloc"] -= 1
        ret(0)

    def on_dma(*_):
        d, src, dst, n = (mu.reg_read(r) for r in xs[:4])
        if d == 0:
            assert dst == DMA_PHYS and src % 64 == 0 and n % 64 == 0 and n <= 4096
            st["dma_reads"].append((src, n))
            chunk = bytearray(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + n])
            if st["corrupt_next"]:
                for idx in range(len(chunk)):
                    chunk[idx] ^= 0x55
                st["corrupt_next"] = False
            mu.mem_protect(DMA_BUF, 0x2000, UC_PROT_READ | UC_PROT_WRITE)
            mu.mem_write(DMA_BUF, bytes(chunk))
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            ret(0)
        elif d == 1:
            assert src == DMA_PHYS and dst % 64 == 0 and n == 64
            st["dma_writes"].append(dst)
            if fail_on_write_num and len(st["dma_writes"]) == fail_on_write_num:
                ret(1)
                return
            ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + n] = mu.mem_read(DMA_BUF, n)
            if corrupt_readback_after and len(st["dma_writes"]) == corrupt_readback_after:
                st["corrupt_next"] = True
            ret(0)
        else:
            raise AssertionError(f"invalid dma dir {d}")

    mu.hook_add(UC_HOOK_CODE, on_alloc, begin=stubs["_Z9dmm_allocjPj"], end=stubs["_Z9dmm_allocjPj"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_free, begin=stubs["_Z8dmm_freej"], end=stubs["_Z8dmm_freej"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_dma, begin=stubs["sen_dma_transfer"], end=stubs["sen_dma_transfer"] + 3)

    def on_svc(*_):
        nr = mu.reg_read(UC_ARM64_REG_X8)
        a = [mu.reg_read(r) for r in xs]
        r = 0
        if nr == 56:  # openat
            p = bytearray()
            while len(p) < 256:
                b = mu.mem_read(a[1] + len(p), 1)[0]
                if b == 0:
                    break
                p.append(b)
            path = p.decode("utf8", "replace")
            if path == "/tmp_wbshd/readcheck_result.txt":
                st["files"][10] = bytearray()
                r = 10
            elif path == "/dev/mem":
                r = 11
            else:
                r = -2
        elif nr == 64:
            if a[0] == 10:
                st["files"][10] += mu.mem_read(a[1], a[2])
                r = a[2]
            else:
                r = -9
        elif nr == 63:
            r = 0
        elif nr == 222:
            assert a[4] == 11 and a[5] == (DMA_PHYS & ~0xFFF)
            if a[2] & 2:
                st["mmap_rw"] += 1
                st["dma_prot"] = UC_PROT_READ | UC_PROT_WRITE
            else:
                st["mmap_ro"] += 1
                st["dma_prot"] = UC_PROT_READ
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            r = DMA_BUF
        elif nr not in (57, 61, 175, 215):
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(UC_ARM64_REG_X0, r)

    mu.hook_add(UC_HOOK_INTR, on_svc)
    mu.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(UC_ARM64_REG_LR, STOP)
    ctor = struct.unpack("<Q", mu.mem_read(SO_BASE + elf_info["init_array_va"], 8))[0]
    mu.emu_start(ctor, STOP, count=50_000_000)
    assert st["alloc"] == 0, "DMA buffer leaked"
    return st["files"][10].decode("utf8"), st


def make_ram_from_designs(cpapp=None) -> bytearray:
    ram = bytearray(CP_RAM_SIZE)
    if cpapp is not None:
        img = cpapp.read_bytes()
        ram[CP_BASE - CP_RAM_BASE : CP_BASE - CP_RAM_BASE + len(img)] = img
    else:
        d = json.loads((DESIGNS / "desqueeze_af_a6700_v1.json").read_text(encoding="utf8"))
        for s in d["sites"]:
            a = int(s["ram_address"], 16)
            ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
        for g in d["guards"]:
            a = int(g["ram_address"], 16)
            b = bytes.fromhex(g["bytes"])
            ram[a - CP_RAM_BASE : a - CP_RAM_BASE + len(b)] = b
    return ram


def make_thumb_uc(ram: bytearray):
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
    mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
    # Enforce XN on .rodata (0xc13000..0x1097000) so any execution outside .text faults.
    mu.mem_map(0x100000, 0xC13000 - 0x100000, UC_PROT_ALL)
    mu.mem_map(0xC13000, 0x1097000 - 0xC13000, UC_PROT_READ)
    mu.mem_map(0x1097000, 0x1900000 - 0x1097000, UC_PROT_ALL)
    mu.mem_write(0x100000, bytes(ram[:0x1800000]))
    STACK, STUB, STOP = 0x20000000, 0x21000000, 0x22000000
    mu.mem_map(STACK, 0x20000)
    mu.mem_map(STUB, 0x1000)
    mu.mem_map(STOP, 0x1000)
    mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
    mu.reg_write(UC_ARM_REG_LR, STOP | 1)
    return mu, STACK, STUB, STOP


def run_cp_af_window(ram: bytearray, dev_flags: int, stub_pan: int, aspect_enum: int, osd_w: int, osd_h: int, y1: int, y2: int, x1: int, x2: int) -> int:
    """Execute full cpActAfWindow (0x128438..STOP) in Thumb-2 + VFPv3 Unicorn."""
    mu, STACK, STUB, STOP = make_thumb_uc(ram)
    obj = STACK + 0x2000
    mu.mem_write(obj + 0x1E, struct.pack("<H", dev_flags))
    mu.mem_write(obj + 0x1C10, struct.pack("<I", aspect_enum))

    # Stub 0x634b36(obj+0x1ef4, rect_ptr, panel_out_idx, &osd_w, &osd_h) -> 1
    def on_get_af_rect(*_):
        rect_ptr = mu.reg_read(UC_ARM_REG_R1)
        osd_w_ptr = mu.reg_read(UC_ARM_REG_R3)
        osd_h_ptr = struct.unpack("<I", mu.mem_read(mu.reg_read(UC_ARM_REG_SP), 4))[0]
        mu.mem_write(rect_ptr, struct.pack("<4I", y1, y2, x1, x2))
        mu.mem_write(osd_w_ptr, struct.pack("<H", osd_w))
        mu.mem_write(osd_h_ptr, struct.pack("<H", osd_h))
        mu.reg_write(UC_ARM_REG_R0, 1)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    mu.mem_write(0x634B36, bytes.fromhex("704700bf"))
    mu.mem_write(0x634DBC, bytes.fromhex("704700bf"))
    mu.hook_add(UC_HOOK_CODE, on_get_af_rect, begin=0x634B36, end=0x634B38)
    mu.hook_add(UC_HOOK_CODE, lambda u, *_, v=stub_pan: u.reg_write(UC_ARM_REG_R0, v), begin=0x634DBC, end=0x634DBE)
    mu.reg_write(UC_ARM_REG_R0, obj)
    mu.emu_start(0x128438 | 1, STOP, count=10000)
    return mu.reg_read(UC_ARM_REG_R0)


def run_cp_tracking_frame(ram: bytearray, dev_flags: int, stub_pan: int, aspect_enum: int, y1: int, y2: int, x1: int, x2: int, osd_w: int = 640, osd_h: int = 480) -> int:
    """Execute full cpActTrackingFrame (0x129288..STOP) in Thumb-2 + VFPv3 Unicorn.
    Input coords y1..x2 are in 640x480 base space (scaled internally by osd_w/640 and osd_h/480).
    """
    mu, STACK, STUB, STOP = make_thumb_uc(ram)
    obj = STACK + 0x2000
    mu.mem_write(obj + 0x1E, struct.pack("<H", dev_flags))

    def on_get_trk_rect(*_):
        rect_ptr = mu.reg_read(UC_ARM_REG_R1)
        mu.mem_write(rect_ptr, struct.pack("<4I", y1, y2, x1, x2))
        mu.reg_write(UC_ARM_REG_R0, 1)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    def on_get_osd_size(*_):
        w_ptr = mu.reg_read(UC_ARM_REG_R2)
        h_ptr = mu.reg_read(UC_ARM_REG_R3)
        mu.mem_write(w_ptr, struct.pack("<H", osd_w))
        mu.mem_write(h_ptr, struct.pack("<H", osd_h))
        mu.reg_write(UC_ARM_REG_R0, 1)
        mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

    mu.mem_write(0x63CB2A, bytes.fromhex("704700bf"))
    mu.mem_write(0x63CB94, bytes.fromhex("704700bf"))
    mu.mem_write(0x63CF44, bytes.fromhex("704700bf"))
    mu.mem_write(0x63CF52, bytes.fromhex("704700bf"))
    mu.hook_add(UC_HOOK_CODE, on_get_trk_rect, begin=0x63CB2A, end=0x63CB2C)
    mu.hook_add(UC_HOOK_CODE, on_get_osd_size, begin=0x63CB94, end=0x63CB96)
    mu.hook_add(UC_HOOK_CODE, lambda u, *_, v=stub_pan: u.reg_write(UC_ARM_REG_R0, v), begin=0x63CF44, end=0x63CF46)
    mu.hook_add(UC_HOOK_CODE, lambda u, *_, a=aspect_enum: u.reg_write(UC_ARM_REG_R0, a), begin=0x63CF52, end=0x63CF54)
    mu.reg_write(UC_ARM_REG_R0, obj)
    mu.emu_start(0x129288 | 1, STOP, count=10000)
    return mu.reg_read(UC_ARM_REG_R0)


class DesqueezeOsdA6700Tests(unittest.TestCase):
    def test_libraries_present_pinned_case_safe_and_audited(self):
        for step in ("U49", "U50", "U51"):
            name, sha, _ = a6700_run.WRITE_STEPS[step]
            self.assertEqual(name, f"libJit_a6700_dsq{step[1:]}.so")
            p = a6700_run.S3 / name
            self.assertTrue(p.is_file(), name)
            self.assertEqual(c.sha256(p.read_bytes()), sha, step)
            parse_elf64(p)
        names_ci = [nm.lower() for nm, _ in a6700_run.PINS.values()]
        self.assertEqual(len(names_ci), len(set(names_ci)))
        for ro in ("U49",):
            self.assertIn(ro, a6700_run.READ_ONLY_STEPS)

    def test_levels_unique_zero_design_overlap_and_disjoint_from_ddxbase(self):
        lvls = [a6700_run.LEVELS[k] for k in a6700_run.WRITE_STEPS]
        self.assertEqual(len(lvls), len(set(lvls)))
        for k in ("U49", "U50", "U51"):
            self.assertEqual(a6700_run.LEVELS[k], 4900 + int(k[1:]))

        d = json.loads((DESIGNS / "desqueeze_af_a6700_v1.json").read_text(encoding="utf8"))
        self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
        self.assertFalse(d["persistent_writes"])
        hdr = (HELPER / "expected_words_desqueeze_af_a6700_v1.h").read_text(encoding="utf8")
        self.assertIn('#define WORDS_DESIGN "desqueeze_af_a6700_v1"', hdr)
        self.assertIn("#define WORDS_ORDERED 1", hdr)

        cave_lo, cave_hi = (int(x, 16) for x in d["summary"]["cave_range"])
        self.assertGreaterEqual(cave_lo, 0x00C12E6C)
        self.assertLessEqual(cave_hi + 16, 0x00C12F30)  # strictly before ddxbase 0xc12f30

        ours = []
        seen = set()
        for s in d["sites"]:
            a = int(s["ram_address"], 16)
            self.assertEqual(a % 4, 0, s)
            seen.add(a)
            ours.append((a, a + 4))
        for g in d["guards"]:
            a = int(g["ram_address"], 16)
            n = len(bytes.fromhex(g["bytes"]))
            for sa in seen:
                self.assertFalse(a < sa + 4 and sa < a + n, f"guard {a:#x} overlaps site {sa:#x}")

        for path in sorted(DESIGNS.glob("*.json")):
            if path.name == "desqueeze_af_a6700_v1.json":
                continue
            other = json.loads(path.read_text(encoding="utf8"))
            other_entries = []
            for key in ("patches", "sites"):
                val = other.get(key)
                if isinstance(val, list):
                    other_entries.extend(val)
            for p in other_entries:
                if p.get("binary") not in (None, "cp_image", "cpapp-b.bin"):
                    continue
                addr_s = p.get("ram_address") or p.get("address")
                if not addr_s or not str(addr_s).startswith("0x"):
                    continue
                a = int(addr_s, 16)
                l = p.get("length", len(bytes.fromhex(p["old"])) if "old" in p else 4)
                for ma, mb in ours:
                    self.assertFalse(ma < a + l and a < mb, f"[{ma:#x},{mb:#x}) overlaps {path.name} [{a:#x},{a+l:#x})")

    def test_aarch64_elf_emulation_roundtrip_and_refusals(self):
        cpapp = find_cpapp()
        ram0 = make_ram_from_designs(cpapp)
        elves = {k: parse_elf64(a6700_run.S3 / a6700_run.WRITE_STEPS[k][0]) for k in ("U49", "U50", "U51")}
        d = json.loads((DESIGNS / "desqueeze_af_a6700_v1.json").read_text(encoding="utf8"))

        ram = bytearray(ram0)
        txt, st = run_elf_on_ram(elves["U49"], ram)
        self.assertEqual(st["mmap_rw"], 0)
        self.assertGreaterEqual(st["mmap_ro"], 1)
        self.assertEqual(len(st["dma_writes"]), 0)
        self.assertIn("verdict: READY:", txt)

        txt, st = run_elf_on_ram(elves["U50"], ram)
        self.assertIn("DONE:", txt)
        self.assertEqual(st["dma_writes"][-1], int(d["sites"][-1]["ram_address"], 16) & ~63)

        txt, st = run_elf_on_ram(elves["U49"], ram)
        self.assertEqual(len(st["dma_writes"]), 0)
        self.assertIn("verdict: APPLIED:", txt)

        txt, _ = run_elf_on_ram(elves["U50"], ram)
        self.assertIn("NOTHING TO DO", txt)

        txt, st = run_elf_on_ram(elves["U51"], ram)
        self.assertIn("DONE:", txt)
        self.assertEqual(st["dma_writes"][0], int(d["sites"][-1]["ram_address"], 16) & ~63)
        self.assertEqual(ram, ram0)

        txt, _ = run_elf_on_ram(elves["U49"], ram)
        self.assertIn("verdict: READY:", txt)

        # Corrupt guard -> check NOT READY & apply writes nothing
        ga = int(d["guards"][0]["ram_address"], 16)
        bad = bytearray(ram0)
        bad[ga - CP_RAM_BASE] ^= 0xFF
        txt, _ = run_elf_on_ram(elves["U49"], bad)
        self.assertIn("verdict: NOT READY:", txt)
        txt, st = run_elf_on_ram(elves["U50"], bad)
        self.assertIn("nothing is written", txt)
        self.assertEqual(len(st["dma_writes"]), 0)

        # Mid-write failure -> automatic rollback restores ram0
        fail_ram = bytearray(ram0)
        txt, _ = run_elf_on_ram(elves["U50"], fail_ram, fail_on_write_num=3)
        self.assertIn("NOT DONE:", txt)
        self.assertEqual(fail_ram, ram0)

        # Readback corruption -> automatic rollback restores ram0
        rb_ram = bytearray(ram0)
        txt, _ = run_elf_on_ram(elves["U50"], rb_ram, corrupt_readback_after=2)
        self.assertIn("NOT DONE:", txt)
        self.assertEqual(rb_ram, ram0)

        # Verify Unicorn RO protection catches writes into read-only DMA buffer
        probe = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        probe.mem_map(0x10000000, 0x1000)
        probe.mem_map(0x30000000, 0x1000, UC_PROT_READ)
        probe.mem_write(0x10000000, struct.pack("<II", 0x39000020, 0xD65F03C0))
        probe.reg_write(UC_ARM64_REG_X0, 0xEE)
        probe.reg_write(UC_ARM64_REG_X1, 0x30000000)
        with self.assertRaises(UcError) as ctx:
            probe.emu_start(0x10000000, 0x10000008)
        self.assertEqual(ctx.exception.errno, UC_ERR_WRITE_PROT)

    def test_arm32_af_and_tracking_hooks_via_elf_ram(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("A6700 2.00 cpapp-b.bin not present on machine")
        ram0 = make_ram_from_designs(cpapp)
        elves = {k: parse_elf64(a6700_run.S3 / a6700_run.WRITE_STEPS[k][0]) for k in ("U50", "U51")}

        # 1. Confirm stock cpActAfWindow / cpActTrackingFrame reject desqueeze / HDMI 3:2 / 2b boxes.
        self.assertEqual(run_cp_af_window(ram0, dev_flags=1, stub_pan=0, aspect_enum=2, osd_w=1920, osd_h=1080, y1=120, y2=960, x1=108, x2=1812), 0)
        self.assertEqual(run_cp_af_window(ram0, dev_flags=8, stub_pan=0, aspect_enum=3, osd_w=1920, osd_h=1080, y1=0, y2=1080, x1=0, x2=1920), 0)
        self.assertEqual(run_cp_af_window(ram0, dev_flags=1, stub_pan=0, aspect_enum=3, osd_w=1920, osd_h=1080, y1=304, y2=776, x1=270, x2=1650), 0)
        self.assertEqual(run_cp_tracking_frame(ram0, dev_flags=8, stub_pan=0, aspect_enum=3, y1=0, y2=480, x1=0, x2=640), 0)

        # 2. Apply U50 via AArch64 ELF and verify both cpActAfWindow & cpActTrackingFrame end-to-end.
        ram = bytearray(ram0)
        txt, _ = run_elf_on_ram(elves["U50"], ram)
        self.assertIn("DONE:", txt)

        for dev_flags, stub_pan, aspect_enum, ow, oh, y1, y2, x1, x2, want, label in (
            (1, 0, 3, 1920, 1080, 0, 964, 0, 1920, 1, "LCD 3:2 stock (0,0,640,428)"),
            (1, 1, 3, 800, 600, 0, 600, 0, 800, 1, "LCD 800x600 fast-path"),
            (1, 0, 2, 1920, 1080, 120, 960, 108, 1812, 1, "LCD 1.3x col 1 with compressed H"),
            (1, 0, 1, 1920, 1080, 240, 840, 318, 1602, 1, "LCD 2.0x col 2 with compressed H"),
            (2, 0, 4, 1920, 1080, 135, 945, 0, 1920, 1, "EVF 16:9 with relaxed Y/H"),
            (1, 0, 3, 1920, 1080, 304, 776, 270, 1650, 1, "LCD Cinema OSD 2b (X=90,W=460,Y=135,H=210)"),
            (1, 0, 3, 1920, 1080, 135, 945, 240, 1680, 0, "LCD bad X=80 W=480 rejected"),
            (8, 0, 3, 1920, 1080, 58, 1022, 0, 1920, 1, "HDMI 16:9 stock (0,26,640,428)"),
            (8, 0, 3, 1920, 1080, 0, 1080, 0, 1920, 1, "HDMI 3:2 full-frame (0,0,640,480)"),
            (8, 0, 3, 1920, 1080, 0, 1080, 150, 1770, 1, "HDMI 3:2 pillarboxed (50,0,540,480)"),
            (8, 0, 4, 1920, 1080, 270, 810, 150, 1770, 1, "HDMI 2.0x desqueeze on 3:2 (50,120,540,240)"),
            (8, 0, 3, 1920, 1080, 0, 1080, 0, 300, 0, "HDMI width 100 < 160 rejected"),
            (9, 0, 3, 1920, 1080, 0, 1080, 150, 1770, 0, "LCD+HDMI bit0 priority (not HDMI -> X=50 invalid)"),
        ):
            got = run_cp_af_window(ram, dev_flags, stub_pan, aspect_enum, ow, oh, y1, y2, x1, x2)
            self.assertEqual(got, want, f"AF failed for {label}")

        for dev_flags, stub_pan, aspect_enum, y1, y2, x1, x2, want, label in (
            (1, 0, 3, 0, 428, 0, 640, 1, "TRK LCD stock"),
            (1, 0, 2, 60, 420, 36, 604, 1, "TRK LCD 1.3x col 1 compressed H"),
            (1, 0, 1, 100, 380, 106, 534, 1, "TRK LCD 2.0x col 2 compressed H"),
            (1, 0, 3, 135, 345, 90, 550, 1, "TRK LCD Cinema 2b"),
            (1, 0, 3, 60, 420, 80, 560, 0, "TRK LCD bad X=80 W=480 Y=60 rejected"),
            (1, 0, 3, 135, 345, 200, 440, 0, "TRK LCD off-center X=200 W=240 rejected"),
            (8, 0, 3, 26, 454, 0, 640, 1, "TRK HDMI stock"),
            (8, 0, 3, 0, 480, 0, 640, 1, "TRK HDMI 3:2 full frame"),
            (8, 0, 4, 120, 360, 50, 590, 1, "TRK HDMI 2.0x 3:2"),
            (8, 0, 3, 0, 480, 0, 100, 0, "TRK HDMI narrow width 100 < 160 rejected"),
            (9, 0, 3, 0, 480, 50, 590, 0, "TRK dev_flags=9 bit0 takes LCD precedence over bit3"),
        ):
            got = run_cp_tracking_frame(ram, dev_flags, stub_pan, aspect_enum, y1, y2, x1, x2)
            self.assertEqual(got, want, f"Tracking failed for {label}")

        txt, _ = run_elf_on_ram(elves["U51"], ram)
        self.assertIn("DONE:", txt)
        self.assertEqual(ram, ram0)

    def test_anamorphic_17_18x_not_applicable_on_a6700_200(self):
        appfw = find_appfw()
        cpapp = find_cpapp()
        if appfw is None and cpapp is None:
            self.skipTest("A6700 2.00 firmware files not present on machine")
        if appfw is not None:
            blob = appfw.read_bytes()
            for sym in (
                b"EXTERN_VAL_DE_SQUEEZE_DISP_OFF_1_0X",
                b"EXTERN_VAL_DE_SQUEEZE_DISP_1_3X",
                b"EXTERN_VAL_DE_SQUEEZE_DISP_2_0X",
            ):
                self.assertIn(sym, blob, sym.decode("ascii"))
            for missing in (b"_DE_SQUEEZE_DISP_1_5X", b"_DE_SQUEEZE_DISP_1_6X", b"_DE_SQUEEZE_DISP_1_7X", b"_DE_SQUEEZE_DISP_1_8X"):
                self.assertNotIn(missing, blob, missing.decode("ascii"))
        if cpapp is not None:
            # Verify cpapp-b.bin only handles desqueeze codes 1 & 2 (no 1.5x/1.6x/1.7x/1.8x table entries).
            img = cpapp.read_bytes()
            self.assertEqual(img[0x6BA3B0 - CP_BASE : 0x6BA3B0 - CP_BASE + 8].hex(), "022815d0012808d1")
            self.assertEqual(img[0x1F657E - CP_BASE : 0x1F657E - CP_BASE + 8].hex(), "012804d0022850d1")

    def test_a6700_apply_cli_selftest_dry_run_and_launchers(self):
        apply_py = CT6 / "a6700_apply.py"
        for argv in (
            ["desqueeze-af-check", "--selftest"],
            ["desqueeze-af", "--selftest"],
            ["desqueeze-af-putback", "--selftest"],
            ["apply", "--hdmi32", "--hdmi32-pro", "--desqueeze-af", "--selftest"],
            ["putback", "--hdmi32", "--hdmi32-pro", "--desqueeze-af", "--selftest"],
            ["screen", "--desqueeze-af", "--selftest"],
            ["desqueeze-af", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, str(apply_py)] + argv, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{argv}: {r.stdout}\n{r.stderr}")

        kit = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        action_args = {tuple(a["args"]) for a in kit["actions"]}
        for req in (("desqueeze-af-check",), ("desqueeze-af",), ("desqueeze-af-putback",)):
            self.assertIn(req, action_args)
        self.assertIn("--desqueeze-af", kit["extra"])

        for sh_name in ("desqueeze_af_apply.command", "desqueeze_af_putback.command"):
            p = ROOT / "macos" / sh_name
            self.assertTrue(p.is_file(), sh_name)
            self.assertTrue(p.stat().st_mode & stat.S_IXUSR, f"{sh_name} missing +x")
        for cmd_name in ("desqueeze_af_apply.cmd", "desqueeze_af_putback.cmd"):
            raw = (ROOT / "windows" / cmd_name).read_bytes()
            self.assertIn(b"\r\n", raw, cmd_name)
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), f"{cmd_name} has bare LF")

        readme = (ROOT / "contrib/a6700/desqueeze_osd/README.md").read_text(encoding="utf8")
        self.assertIn("OFFLINE-EMULATED ONLY", readme)
        self.assertIn("anamorphic_17_18x", readme)
