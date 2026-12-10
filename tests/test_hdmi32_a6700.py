"""Offline Unicorn ARM32 Thumb-2, AArch64 ELF, and lifecycle tests for A6700 2.00 hdmi32 + hdmi32_pro (J43..J45, O46..O48).

OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only.
"""
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_GRP_JUMP, CS_MODE_THUMB, Cs
from capstone.arm import ARM_CC_AL, ARM_INS_B, ARM_INS_BX, ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG
from capstone.arm_const import ARM_REG_IP, ARM_REG_PC, ARM_REG_R0, ARM_REG_R8, ARM_REG_SB, ARM_REG_SP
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
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import a6700_apply  # noqa: E402
import ct1_common as c  # noqa: E402
import a6700_run  # noqa: E402

DESIGNS = ROOT / "windows/tools/modding/designs"
HELPER = CT6 / "helper"
CP_BASE = 0x108000
CP_RAM_BASE = 0x00100000
CP_RAM_SIZE = 0x01900000
DRIVE_MODE_ADDR = 0x017FB2CC
HDMI_FLAG_ADDR = 0x010C4CC4 + 0x57
FN_IS_DSQ = 0x6CED2E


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

    st = {"alloc": 0, "handle": 100, "files": {}, "next_fd": 10, "dma_writes": [], "mmap_ro": 0, "mmap_rw": 0, "dma_prot": 0, "corrupted_once": False}
    cstr = lambda va: bytes(iter(lambda b=iter(lambda: mu.mem_read(va, 1)[0], 0): 0, 0))

    def read_cstr(va):
        out = bytearray()
        while (b := mu.mem_read(va + len(out), 1)[0]):
            out.append(b)
        return out.decode()

    def on_svc(uc, *_):
        nr = uc.reg_read(UC_ARM64_REG_X8)
        args = [uc.reg_read(reg) for reg in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5)]
        r = 0
        if nr == 56:
            p = read_cstr(args[1])
            fd = st["next_fd"]
            st["next_fd"] += 1
            st["files"][fd] = bytearray() if "readcheck_result.txt" in p else p
            r = fd
        elif nr == 64:
            buf = bytes(mu.mem_read(args[1], args[2]))
            st["files"][args[0]].extend(buf)
            r = args[2]
        elif nr == 222:
            if args[2] & 2:
                st["mmap_rw"] += 1
                st["dma_prot"] = UC_PROT_READ | UC_PROT_WRITE
            else:
                st["mmap_ro"] += 1
                st["dma_prot"] = UC_PROT_READ
            mu.mem_protect(DMA_BUF, 0x2000, st["dma_prot"])
            r = DMA_BUF
        elif nr == 63:
            r = 0
        elif nr not in (57, 61, 175, 215):
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(UC_ARM64_REG_X0, r)

    def on_stub(uc, addr, *_):
        if addr == stubs["_Z9dmm_allocjPj"]:
            sz, h_ptr = uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1)
            assert sz == 4096 and st["alloc"] == 0
            st["alloc"] = 1
            st["handle"] += 1
            mu.mem_write(h_ptr, struct.pack("<I", st["handle"]))
            uc.reg_write(UC_ARM64_REG_X0, DMA_PHYS)
        elif addr == stubs["_Z8dmm_freej"]:
            st["alloc"] = 0
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif addr == stubs["sen_dma_transfer"]:
            d, src, dst, sz = [uc.reg_read(r) for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
            if d == 0:
                assert dst == DMA_PHYS
                chunk = bytes(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + sz])
                if corrupt_readback_after is not None and not st["corrupted_once"] and len(st["dma_writes"]) == corrupt_readback_after:
                    st["corrupted_once"] = True
                    chunk = bytes(b ^ 0xFF for b in chunk)
                mu.mem_write(DMA_BUF, chunk)
                uc.reg_write(UC_ARM64_REG_X0, 0)
            else:
                assert d == 1 and src == DMA_PHYS and sz == 64 and dst % 64 == 0
                st["dma_writes"].append(dst)
                if fail_on_write_num is not None and len(st["dma_writes"]) == fail_on_write_num:
                    uc.reg_write(UC_ARM64_REG_X0, 1)
                else:
                    ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + sz] = bytes(mu.mem_read(DMA_BUF, sz))
                    uc.reg_write(UC_ARM64_REG_X0, 0)

    def corrupt_target_check():
        return "0x0"

    mu.hook_add(UC_HOOK_INTR, on_svc)
    mu.hook_add(UC_HOOK_CODE, on_stub, begin=STUB_BASE, end=STUB_BASE + 64)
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
        for fname in ("hdmi32_a6700_v1.json", "hdmi32_pro_a6700_v1.json"):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            for s in d["sites"]:
                a = int(s["ram_address"], 16)
                ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                b = bytes.fromhex(g["bytes"])
                ram[a - CP_RAM_BASE : a - CP_RAM_BASE + len(b)] = b
    return ram


def apply_design_to_ram(ram: bytearray, design_name: str):
    d = json.loads((DESIGNS / f"{design_name}.json").read_text(encoding="utf8"))
    for s in d["sites"]:
        a = int(s["ram_address"], 16)
        ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])


def make_thumb_uc(ram: bytearray):
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Enforce XN on .rodata (0xc13000..0x1097000) so any code placement outside .text faults.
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


def setup_fake_obj(mu, stub_base: int, dsq_code=0, dsq_on=False, aspect=2, aspect_alt=2, interlace=0, chunk_ret=None):
    vtable = stub_base + 0x200
    obj = stub_base + 0xA00
    dsq_buf = stub_base + 0xA40
    mu.mem_write(obj, struct.pack("<I", vtable))
    mu.mem_write(dsq_buf, bytes([dsq_code, 1 if dsq_on else 0, 0, 0]))
    handlers = {}
    for idx, (off, val) in enumerate((
        (0x778, dsq_buf),
        (0x4A8, aspect),
        (0x468, aspect_alt),
        (0x6A8, interlace),
        (0x4A4, 0),
        (0x660, 0),
    )):
        fn_addr = stub_base + 0x80 + idx * 8
        mu.mem_write(fn_addr, bytes.fromhex("704700bf"))
        mu.mem_write(vtable + off, struct.pack("<I", fn_addr | 1))
        handlers[fn_addr] = val

    # Stub fn_is_dsq (0x6ced2e) so vdf_osd & chunk17 read clean dsq_on boolean
    mu.mem_write(FN_IS_DSQ, bytes.fromhex("704700bf"))

    def on_stub(uc, addr, size, _):
        if addr == FN_IS_DSQ:
            uc.reg_write(UC_ARM_REG_R0, 1 if dsq_on else 0)
        elif addr in handlers:
            if chunk_ret is not None and addr == stub_base + 0x80 + 4 * 8:
                chunk_ret["r0"] = uc.reg_read(UC_ARM_REG_R0)
                chunk_ret["r1"] = uc.reg_read(UC_ARM_REG_R1)
                chunk_ret["rect"] = struct.unpack("<4H", uc.mem_read(chunk_ret["r1"], 8))
            uc.reg_write(UC_ARM_REG_R0, handlers[addr])
            if addr == stub_base + 0x80 + 5 * 8:
                uc.reg_write(UC_ARM_REG_R1, 0)

    mu.hook_add(UC_HOOK_CODE, on_stub, begin=stub_base + 0x80, end=stub_base + 0x100)
    mu.hook_add(UC_HOOK_CODE, on_stub, begin=FN_IS_DSQ, end=FN_IS_DSQ + 2)
    return obj


def walk_thumb_cfg(ram: bytearray, entries: list, code_ranges: list, allowed_store_fn, baseline_tbb=(0x1F6182, 0x1F659E, 0x1F640A)):
    """Static Thumb-2 CFG walker checking decode integrity, PC-as-store-source, stray stores, and unguarded TBB."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    in_ranges = lambda a: any(lo <= a < hi for lo, hi in code_ranges)

    visited = set()
    decoded_insns = {}
    issues = []
    work = [(e, None) for e in entries]

    while work:
        addr, cmp_state = work.pop()
        key = (addr, cmp_state)
        if key in visited or not in_ranges(addr):
            continue
        visited.add(key)

        off = addr - CP_RAM_BASE
        insns = list(md.disasm(bytes(ram[off : off + 4]), addr, count=1))
        if not insns or insns[0].address != addr:
            issues.append(("decode_failure", addr, ram[off : off + 4].hex()))
            continue
        insn = insns[0]
        mnem = insn.mnemonic
        op_str = insn.op_str
        decoded_insns[addr] = (insn.size, mnem, op_str, bytes(insn.bytes))
        next_addr = addr + insn.size

        for b_off in range(1, insn.size):
            if addr + b_off in decoded_insns:
                issues.append(("mid_insn_overlap", addr, f"{mnem} {op_str}"))

        base_mnem = mnem.split(".")[0]
        is_store = base_mnem in ("str", "strb", "strh", "strd", "stm", "stmdb", "stmia", "push")
        if is_store:
            ops = insn.operands
            src_ops = ops[:-1] if base_mnem.startswith("str") else ops
            if base_mnem == "strd":
                src_ops = ops[:2]
            for o in src_ops:
                if o.type == ARM_OP_REG and o.reg == ARM_REG_PC:
                    issues.append(("pc_store_source", addr, f"{mnem} {op_str}"))
            if not allowed_store_fn(addr, insn):
                issues.append(("stray_store", addr, f"{mnem} {op_str}"))

        if base_mnem == "tbb":
            idx_reg = insn.operands[0].mem.index
            strict_ok = (
                cmp_state is not None
                and cmp_state[0] == ARM_REG_R0
                and cmp_state[2] is True
                and cmp_state[3] is True
            )
            if not strict_ok and addr not in baseline_tbb:
                issues.append(("unguarded_tbb", addr, f"{mnem} {op_str} cmp_state={cmp_state}"))
            if cmp_state is not None and cmp_state[0] == idx_reg and cmp_state[2] is True:
                limit = cmp_state[1]
                for idx in range(limit + 1):
                    tb = ram[(addr + 4 + idx) - CP_RAM_BASE]
                    tgt = (addr + 4) + 2 * tb
                    work.append((tgt, None))
            continue

        if insn.id == ARM_INS_BX:
            continue
        if base_mnem == "pop" and any(o.type == ARM_OP_REG and o.reg == ARM_REG_PC for o in insn.operands):
            continue
        if insn.group(CS_GRP_JUMP) and insn.operands and insn.operands[-1].type == ARM_OP_IMM:
            tgt = insn.operands[-1].imm
            if insn.id == ARM_INS_B and insn.cc == ARM_CC_AL:
                if in_ranges(tgt):
                    work.append((tgt, None))
                continue
            if in_ranges(tgt):
                work.append((tgt, None))
            if mnem in ("bhi", "bhi.w") and cmp_state is not None:
                next_cmp = (cmp_state[0], cmp_state[1], True, insn.size == 2)
            else:
                next_cmp = None
            work.append((next_addr, next_cmp))
            continue
        if base_mnem == "bl":
            tgt = insn.operands[0].imm
            if in_ranges(tgt):
                work.append((tgt, None))
            work.append((next_addr, None))
            continue
        if base_mnem == "blx":
            work.append((next_addr, None))
            continue

        next_cmp = cmp_state
        if base_mnem == "cmp" and len(insn.operands) == 2 and insn.operands[0].type == ARM_OP_REG and insn.operands[1].type == ARM_OP_IMM:
            next_cmp = (insn.operands[0].reg, insn.operands[1].imm, False, False)
        elif cmp_state is not None:
            _, written_regs = insn.regs_access()
            if cmp_state[0] in written_regs:
                next_cmp = None

        work.append((next_addr, next_cmp))

    return decoded_insns, issues


def _hdmi32_allowed_store(addr: int, insn) -> bool:
    base_mnem = insn.mnemonic.split(".")[0]
    if base_mnem == "push":
        return True
    if 0x1F6170 <= addr < 0x1F6272:
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_IP and m.index == 0 and m.disp in (0, 2, 4, 6)
        return False
    if 0x1F6564 <= addr < 0x1F6634:
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_SB and m.index == 0 and m.disp in (2, 6)
        return False
    if 0x6BBF1C <= addr < 0x6BC058:
        if base_mnem in ("str", "strd") and insn.operands[-1].type == ARM_OP_MEM:
            m = insn.operands[-1].mem
            return m.base == ARM_REG_SP and -16 <= m.disp <= 16
        if base_mnem == "strh" and len(insn.operands) == 2 and insn.operands[1].type == ARM_OP_MEM:
            m = insn.operands[1].mem
            return m.base == ARM_REG_R8 and m.index == 0 and m.disp in (0xC, 0x10)
        return False
    return False


def _hdmi32_pro_allowed_store(addr: int, insn) -> bool:
    base_mnem = insn.mnemonic.split(".")[0]
    if base_mnem == "push":
        return True
    if base_mnem in ("str", "strd", "strh") and insn.operands[-1].type == ARM_OP_MEM:
        m = insn.operands[-1].mem
        if m.base == ARM_REG_SP and 0 <= m.disp <= 0x60:
            return True
    if 0x00C12D78 <= addr < 0x00C12E60:
        if base_mnem == "strh" and insn.operands[-1].type == ARM_OP_MEM:
            m = insn.operands[-1].mem
            return (m.base == ARM_REG_R0 and m.index == 0 and m.disp in (0, 2, 4, 6)) or (
                m.base == ARM_REG_SP and 0 <= m.disp <= 0x60
            )
    return False


class Hdmi32A6700Tests(unittest.TestCase):
    def test_libraries_present_pinned_case_safe_and_audited(self):
        for step in ("J43", "J44", "J45", "O46", "O47", "O48"):
            name, sha, _ = a6700_run.WRITE_STEPS[step]
            self.assertEqual(name, f"libJit_a6700_hdmi{step[1:]}.so")
            p = a6700_run.S3 / name
            self.assertTrue(p.is_file(), name)
            self.assertEqual(c.sha256(p.read_bytes()), sha, step)
            parse_elf64(p)
        names_ci = [nm.lower() for nm, _ in a6700_run.PINS.values()]
        self.assertEqual(len(names_ci), len(set(names_ci)))

    def test_levels_unique_and_zero_design_overlap(self):
        lvls = [a6700_run.LEVELS[k] for k in a6700_run.WRITE_STEPS]
        self.assertEqual(len(lvls), len(set(lvls)))
        for k in ("J43", "J44", "J45"):
            self.assertEqual(a6700_run.LEVELS[k], 4700 + int(k[1:]))
        for k in ("O46", "O47", "O48"):
            self.assertEqual(a6700_run.LEVELS[k], 4800 + int(k[1:]))

        ours = []
        for fname in ("hdmi32_a6700_v1.json", "hdmi32_pro_a6700_v1.json"):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            self.assertFalse(d["persistent_writes"])
            hdr = (HELPER / f"expected_words_{d['design']}.h").read_text(encoding="utf8")
            self.assertIn(f'#define WORDS_DESIGN "{d["design"]}"', hdr)
            self.assertIn("#define WORDS_ORDERED 1", hdr)
            seen = set()
            for s in d["sites"]:
                a = int(s["ram_address"], 16)
                self.assertEqual(a % 4, 0, s)
                if a not in seen:
                    seen.add(a)
                    ours.append((d["design"], a, a + 4))
            self.assertEqual(len(seen), 13 if fname == "hdmi32_a6700_v1.json" else 59)
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                n = len(bytes.fromhex(g["bytes"]))
                for sa in seen:
                    self.assertFalse(a < sa + 4 and sa < a + n, f"{fname} guard {a:#x} overlaps site {sa:#x}")
                ours.append((d["design"] + "_guard", a, a + n))

        for idx, (da, ma, mb) in enumerate(ours):
            for db, oa, ob in ours[idx + 1 :]:
                if da.endswith("_guard") and db.endswith("_guard"):
                    continue
                if da.endswith("_guard") != db.endswith("_guard") and da.split("_guard")[0] == db.split("_guard")[0]:
                    continue
                self.assertFalse(ma < ob and oa < mb, f"{da} [{ma:#x},{mb:#x}) overlaps {db} [{oa:#x},{ob:#x})")

        # Zero overlap with ALL sibling cpapp-b.bin designs (including lcdfill_a6700_v2 S16/S17 and ddxbase 0xc12f30..)
        for path in sorted(DESIGNS.glob("*.json")):
            if path.name in ("hdmi32_a6700_v1.json", "hdmi32_pro_a6700_v1.json"):
                continue
            other = json.loads(path.read_text(encoding="utf8"))
            other_ranges = []
            p_list = other.get("patches") if isinstance(other.get("patches"), list) else []
            s_list = other.get("sites") if isinstance(other.get("sites"), list) else []
            for p in p_list + s_list:
                if p.get("binary") not in (None, "cp_image", "cpapp-b.bin"):
                    continue
                addr_s = p.get("ram_address") or p.get("address")
                if not addr_s or not str(addr_s).startswith("0x"):
                    continue
                a = int(addr_s, 16)
                l = p.get("length", len(bytes.fromhex(p["old"])) if "old" in p else 4)
                other_ranges.append((a, a + l))
            for my_name, ma, mb in ours:
                if my_name.endswith("_guard"):
                    continue
                for oa, ob in other_ranges:
                    self.assertFalse(ma < ob and oa < mb, f"{my_name} [{ma:#x},{mb:#x}) overlaps {path.name} [{oa:#x},{ob:#x})")
        # Ensure cave stays strictly < 0xc12e68 (leaving 0xc12e68..0xc12f30 untouched before ddxbase 0xc12f30..)
        pro = json.loads((DESIGNS / "hdmi32_pro_a6700_v1.json").read_text(encoding="utf8"))
        self.assertLessEqual(int(pro["summary"]["cave_range"][1], 16), 0xC12E60)

    def test_aarch64_elf_emulation_roundtrip_and_refusals(self):
        cpapp = find_cpapp()
        ram0 = make_ram_from_designs(cpapp)
        elves = {k: parse_elf64(a6700_run.S3 / a6700_run.WRITE_STEPS[k][0]) for k in ("J43", "J44", "J45", "O46", "O47", "O48")}

        for check_k, apply_k, put_k, design_file in (
            ("J43", "J44", "J45", "hdmi32_a6700_v1.json"),
            ("O46", "O47", "O48", "hdmi32_pro_a6700_v1.json"),
        ):
            d = json.loads((DESIGNS / design_file).read_text(encoding="utf8"))
            ram = bytearray(ram0)
            txt, st = run_elf_on_ram(elves[check_k], ram)
            self.assertEqual(st["mmap_rw"], 0)
            self.assertGreaterEqual(st["mmap_ro"], 1)
            self.assertEqual(len(st["dma_writes"]), 0)
            self.assertIn("verdict: READY:", txt)

            txt, st = run_elf_on_ram(elves[apply_k], ram)
            self.assertIn("DONE:", txt)
            if check_k == "O46":
                self.assertEqual(st["dma_writes"][-1], int(d["sites"][-1]["ram_address"], 16) & ~63)

            txt, st = run_elf_on_ram(elves[check_k], ram)
            self.assertEqual(len(st["dma_writes"]), 0)
            self.assertIn("verdict: APPLIED:", txt)

            txt, _ = run_elf_on_ram(elves[apply_k], ram)
            self.assertIn("NOTHING TO DO", txt)

            txt, st = run_elf_on_ram(elves[put_k], ram)
            self.assertIn("DONE:", txt)
            if check_k == "O46":
                self.assertEqual(st["dma_writes"][0], int(d["sites"][-1]["ram_address"], 16) & ~63)
            self.assertEqual(ram, ram0)

            txt, _ = run_elf_on_ram(elves[check_k], ram)
            self.assertIn("verdict: READY:", txt)

            ga = int(d["guards"][0]["ram_address"], 16)
            bad = bytearray(ram0)
            bad[ga - CP_RAM_BASE] ^= 0xFF
            txt, _ = run_elf_on_ram(elves[check_k], bad)
            self.assertIn("verdict: NOT READY:", txt)
            txt, st = run_elf_on_ram(elves[apply_k], bad)
            self.assertIn("nothing is written", txt)
            self.assertEqual(len(st["dma_writes"]), 0)

            fail_ram = bytearray(ram0)
            txt, _ = run_elf_on_ram(elves[apply_k], fail_ram, fail_on_write_num=3)
            self.assertIn("NOT DONE:", txt)
            self.assertEqual(fail_ram, ram0)

            rb_ram = bytearray(ram0)
            txt, _ = run_elf_on_ram(elves[apply_k], rb_ram, corrupt_readback_after=2)
            self.assertIn("NOT DONE:", txt)
            self.assertEqual(rb_ram, ram0)

        probe = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        probe.mem_map(0x10000000, 0x1000)
        probe.mem_map(0x30000000, 0x1000, UC_PROT_READ)
        probe.mem_write(0x10000000, struct.pack("<II", 0x39000020, 0xD65F03C0))
        probe.reg_write(UC_ARM64_REG_X0, 0xEE)
        probe.reg_write(UC_ARM64_REG_X1, 0x30000000)
        with self.assertRaises(UcError) as ctx:
            probe.emu_start(0x10000000, 0x10000008)
        self.assertEqual(ctx.exception.errno, UC_ERR_WRITE_PROT)

    def test_j44_j45_write_order_and_chain_validation(self):
        d = json.loads((DESIGNS / "hdmi32_a6700_v1.json").read_text(encoding="utf8"))
        expected_j44 = [
            ("0x1f6584", "50d10324", "50d10124"),
            ("0x1f6588", "08251de0", "03251de0"),
            ("0x1f6598", "07d82d24", "07d81424"),
            ("0x1f659c", "6825dfe8", "2725dfe8"),
            ("0x1f662c", "f0bd2d24", "f0bd1424"),
            ("0x1f6630", "6825c9e7", "2725c9e7"),
            ("0x6bbf54", "7dd1a07f", "7de0a07f"),
            ("0x1f61e8", "acf80410", "080c20e0"),
            ("0x1f61e4", "2dd20020", "2dd2080c"),
            ("0x1f61ec", "2de00020", "2de0fae7"),
            ("0x1f61f8", "080c1de0", "f7d0f4e7"),
            ("0x1f61f4", "acf80200", "4ff0020e"),
            ("0x1f61f0", "acf80000", "f9d1002b"),
            ("0x1f61e8", "080c20e0", "21e00320"),
            ("0x1f61ec", "2de0fae7", "ece7022a"),
        ]
        got_j44 = [(s["ram_address"], s["old"], s["new"]) for s in d["sites"]]
        self.assertEqual(got_j44, expected_j44)

        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        dis_e8 = [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(bytes.fromhex("080c20e0"), 0x1F61E8)]
        self.assertEqual(dis_e8, ["lsrs r0, r1, #0x10", "b #0x1f622e"])
        dis_ec = [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(bytes.fromhex("2de0fae7"), 0x1F61EC)]
        self.assertEqual(dis_ec, ["b #0x1f624a", "b #0x1f61e6"])

        sys.path.insert(0, str(ROOT / "windows/tools/modding/a6700"))
        import gen_a6700_hdmi32  # noqa: E402

        bad_design = {
            "design": "bad_chain_test",
            "generated_by": "test",
            "status": "TEST",
            "sites": [
                {"ram_address": "0x1f61e8", "old": "acf80410", "new": "080c20e0", "note": "p1"},
                {"ram_address": "0x1f61e8", "old": "deadbeef", "new": "21e00320", "note": "broken"},
            ],
            "guards": [],
        }
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(AssertionError):
                gen_a6700_hdmi32.write_expected_header(bad_design, Path(td) / "unused_bad_chain.h")

    def test_aarch64_elf_two_phase_partly_resume_and_rollback(self):
        cpapp = find_cpapp()
        ram0 = make_ram_from_designs(cpapp)
        d = json.loads((DESIGNS / "hdmi32_a6700_v1.json").read_text(encoding="utf8"))
        elves = {k: parse_elf64(a6700_run.S3 / a6700_run.WRITE_STEPS[k][0]) for k in ("J43", "J44", "J45")}
        ram_final = bytearray(ram0)
        apply_design_to_ram(ram_final, "hdmi32_a6700_v1")

        # 1. Phase-1 PARTLY check (J43) after phase-1 write of 0x1f61e8 (k=8) and 0x1f61ec (k=10)
        for k in (1, 8, 10):
            part = bytearray(ram0)
            for s in d["sites"][:k]:
                a = int(s["ram_address"], 16)
                part[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            txt, st = run_elf_on_ram(elves["J43"], part)
            self.assertEqual(len(st["dma_writes"]), 0)
            self.assertIn("verdict: PARTLY APPLIED:", txt)
            self.assertNotIn("!! OTHER", txt)
            if k >= 8:
                self.assertIn("site 0x001f61e8: PARTLY", txt)
            if k >= 10:
                self.assertIn("site 0x001f61ec: PARTLY", txt)
            site_lines = [ln for ln in txt.splitlines() if ln.startswith("site ")]
            self.assertEqual(len(site_lines), 13)

        # 2. Resume J44 apply from partial states (including 0x1f61e8/ec at phase-1 and mid phase-2)
        for k in (1, 8, 10, 14):
            res = bytearray(ram0)
            for s in d["sites"][:k]:
                a = int(s["ram_address"], 16)
                res[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            txt, _ = run_elf_on_ram(elves["J44"], res)
            self.assertIn("DONE:", txt)
            self.assertEqual(res, ram_final)
            chk, _ = run_elf_on_ram(elves["J43"], res)
            self.assertIn("verdict: APPLIED:", chk)

        # 3. Resume J45 putback from interrupted apply (k=8) and interrupted putback (k=4, 0x1f61e8=phase-1)
        for source_writes, from_stock in ((d["sites"][:8], True), (list(reversed(d["sites"]))[:4], False)):
            res = bytearray(ram0) if from_stock else bytearray(ram_final)
            for s in source_writes:
                a = int(s["ram_address"], 16)
                val = s["new"] if from_stock else s["old"]
                res[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(val)
            txt, _ = run_elf_on_ram(elves["J45"], res)
            self.assertIn("DONE:", txt)
            self.assertEqual(res, ram0)
            chk, _ = run_elf_on_ram(elves["J43"], res)
            self.assertIn("verdict: READY:", chk)

        # 4. Mid-apply write-failure rollback after phase-2 wrote 0x1f61e8 twice (or during phase-2 putback)
        fail_apply = bytearray(ram0)
        txt, _ = run_elf_on_ram(elves["J44"], fail_apply, fail_on_write_num=14)
        self.assertIn("NOT DONE:", txt)
        self.assertEqual(fail_apply, ram0)

        fail_put = bytearray(ram_final)
        txt, _ = run_elf_on_ram(elves["J45"], fail_put, fail_on_write_num=5)
        self.assertIn("NOT DONE:", txt)
        self.assertEqual(fail_put, ram_final)

        # 5. Unknown bytes at 0x1f61e8 -> J43 !! OTHER / NOT READY, J44/J45 refuse with 0 writes
        bad = bytearray(ram0)
        bad[0x1F61E8 - CP_RAM_BASE : 0x1F61E8 - CP_RAM_BASE + 4] = bytes.fromhex("deadbeef")
        txt, _ = run_elf_on_ram(elves["J43"], bad)
        self.assertIn("!! OTHER", txt)
        self.assertIn("verdict: NOT READY:", txt)
        for k_step in ("J44", "J45"):
            txt, st = run_elf_on_ram(elves[k_step], bytearray(bad))
            self.assertIn("nothing is written", txt)
            self.assertEqual(len(st["dma_writes"]), 0)

    def test_arm32_every_intermediate_state_cfg_and_runtime(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("Set A6700_CPAPP_B (or A6700_FW_DIR) for Thumb-2 emulation")
        ram0 = make_ram_from_designs(cpapp)
        d = json.loads((DESIGNS / "hdmi32_a6700_v1.json").read_text(encoding="utf8"))

        h32_entries = [0x1F6170, 0x1F6564, 0x6BBF1C]
        h32_ranges = [(0x1F6170, 0x1F6272), (0x1F6564, 0x1F6634), (0x6BBF1C, 0x6BC058)]

        _, base_issues = walk_thumb_cfg(ram0, h32_entries, h32_ranges, _hdmi32_allowed_store)
        self.assertEqual(base_issues, [])

        # Negative regression: prove naive 0x1f61e4-before-0x1f61e8 produces OOB x=1080, w=1920
        naive_ram = bytearray(ram0)
        naive_e4 = next(s for s in d["sites"] if s["ram_address"] == "0x1f61e4")
        naive_ram[0x1F61E4 - CP_RAM_BASE : 0x1F61E4 - CP_RAM_BASE + 4] = bytes.fromhex(naive_e4["new"])
        mu_bad, STACK_B, STUB_B, STOP_B = make_thumb_uc(naive_ram)
        rect_b = STUB_B + 0x900
        sp_b = STACK_B + 0x10000
        mu_bad.mem_write(rect_b, b"\xaa" * 8)
        mu_bad.mem_write(sp_b, struct.pack("<III", 2, 0, rect_b))
        mu_bad.reg_write(UC_ARM_REG_SP, sp_b)
        mu_bad.reg_write(UC_ARM_REG_R1, (1080 << 16) | 1920)
        mu_bad.reg_write(UC_ARM_REG_R2, 2)
        mu_bad.reg_write(UC_ARM_REG_R3, 5)
        mu_bad.reg_write(UC_ARM_REG_LR, STOP_B | 1)
        mu_bad.emu_start(0x1F6170 | 1, STOP_B, count=5000)
        self.assertEqual(struct.unpack("<4H", mu_bad.mem_read(rect_b, 8)), (1080, 0, 1920, 1080))

        # Walk CFG and simulate EVERY sequential state across apply (k=1..N) and putback (k=1..N)
        states = []
        cur = bytearray(ram0)
        for k, s in enumerate(d["sites"], 1):
            a = int(s["ram_address"], 16)
            cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            states.append(("apply", k, bytearray(cur)))
        for k, s in enumerate(reversed(d["sites"]), 1):
            a = int(s["ram_address"], 16)
            cur[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            states.append(("putback", k, bytearray(cur)))

        guard_sentinel = bytes(range(0xA0, 0xB0))
        for direction, k, ram_k in states:
            _, issues = walk_thumb_cfg(ram_k, h32_entries, h32_ranges, _hdmi32_allowed_store)
            self.assertEqual(issues, [], f"{direction} k={k}: CFG issues {issues}")

            mu, STACK, STUB, STOP = make_thumb_uc(ram_k)
            rect_buf = STUB + 0x900

            def call_pict(panel_w, panel_h, panel_type, aspect_idx, fit):
                sp = STACK + 0x10000
                mu.mem_write(rect_buf - 16, guard_sentinel)
                mu.mem_write(rect_buf, b"\xaa" * 8)
                mu.mem_write(rect_buf + 8, guard_sentinel)
                mu.mem_write(sp, struct.pack("<III", fit, 0, rect_buf))
                mu.reg_write(UC_ARM_REG_SP, sp)
                mu.reg_write(UC_ARM_REG_R1, (panel_h << 16) | panel_w)
                mu.reg_write(UC_ARM_REG_R2, panel_type)
                mu.reg_write(UC_ARM_REG_R3, aspect_idx)
                mu.reg_write(UC_ARM_REG_LR, STOP | 1)
                mu.emu_start(0x1F6170 | 1, STOP, count=5000)
                self.assertEqual(mu.mem_read(rect_buf - 16, 16), guard_sentinel)
                self.assertEqual(mu.mem_read(rect_buf + 8, 16), guard_sentinel)
                x, y, w, h = struct.unpack("<4H", mu.mem_read(rect_buf, 8))
                self.assertGreater(w, 0, f"{direction} k={k}: w==0")
                self.assertGreater(h, 0, f"{direction} k={k}: h==0")
                self.assertLessEqual(x + w, panel_w, f"{direction} k={k}: x+w OOB ({x},{y},{w},{h})")
                self.assertLessEqual(y + h, panel_h, f"{direction} k={k}: y+h OOB ({x},{y},{w},{h})")
                return (x, y, w, h)

            is_phase2 = (k == len(d["sites"])) if direction == "apply" else False
            self.assertEqual(call_pict(1920, 1080, 2, 0, 0), (150, 0, 1620, 1080) if is_phase2 else (0, 0, 1920, 1080), f"{direction} k={k}")
            for aspect_idx in range(6):
                for fit in (0, 1, 2, 3, 5):
                    call_pict(1920, 1080, 2, aspect_idx, fit)
            self.assertEqual(call_pict(720, 480, 1, 2, 0), (0, 0, 720, 480), f"{direction} k={k}")

            for code, aspect_val, aspect_alt, out_w in (
                (1, 8, 2, 1920), (1, 1, 2, 1920), (1, 2, 2, 1920), (1, 5, 2, 1920), (1, 22, 2, 1920), (1, 8, 2, 1620),
                (2, 8, 2, 1920), (2, 1, 2, 1920), (2, 2, 2, 1920), (2, 5, 2, 1920), (2, 8, 2, 1620),
            ):
                mu2, STACK2, STUB2, STOP2 = make_thumb_uc(ram_k)
                obj = setup_fake_obj(mu2, STUB2, dsq_code=code, dsq_on=True, aspect=aspect_val, aspect_alt=aspect_alt, interlace=0)
                out_r = STUB2 + 0x900
                mu2.mem_write(out_r - 16, guard_sentinel)
                mu2.mem_write(out_r, struct.pack("<4H", (1920 - out_w) // 2, 0, out_w, 1080))
                mu2.mem_write(out_r + 8, guard_sentinel)
                sp2 = STACK2 + 0x10000
                mu2.mem_write(sp2, struct.pack("<I", obj))
                mu2.reg_write(UC_ARM_REG_SP, sp2)
                mu2.reg_write(UC_ARM_REG_R2, (1080 << 16) | 1920)
                mu2.reg_write(UC_ARM_REG_R3, out_r)
                mu2.reg_write(UC_ARM_REG_LR, STOP2 | 1)
                mu2.emu_start(0x1F6564 | 1, STOP2, count=10000)
                self.assertEqual(mu2.mem_read(out_r - 16, 16), guard_sentinel)
                self.assertEqual(mu2.mem_read(out_r + 8, 16), guard_sentinel)
                _, y, _, h = struct.unpack("<4H", mu2.mem_read(out_r, 8))
                self.assertGreater(h, 0, f"{direction} k={k} code={code} aspect={aspect_val}: h==0")
                self.assertLessEqual(y + h, 1080, f"{direction} k={k} code={code} aspect={aspect_val}: y={y}, h={h}")

        # Walk CFG across every intermediate state of hdmi32_pro_a6700_v1
        pro = json.loads((DESIGNS / "hdmi32_pro_a6700_v1.json").read_text(encoding="utf8"))
        pro_entries = [0x1F6378, 0x6BA250]
        pro_ranges = [(0x1F6378, 0x1F6530), (0x6BA250, 0x6BA280), (0x00C12D78, 0x00C12E60)]
        cur_p = bytearray(ram0)
        _, issues = walk_thumb_cfg(cur_p, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
        self.assertEqual(issues, [])
        for k, s in enumerate(pro["sites"], 1):
            a = int(s["ram_address"], 16)
            cur_p[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])
            _, issues = walk_thumb_cfg(cur_p, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
            self.assertEqual(issues, [], f"hdmi32_pro apply k={k}: {issues}")
        for k, s in enumerate(reversed(pro["sites"]), 1):
            a = int(s["ram_address"], 16)
            cur_p[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            _, issues = walk_thumb_cfg(cur_p, pro_entries, pro_ranges, _hdmi32_pro_allowed_store)
            self.assertEqual(issues, [], f"hdmi32_pro putback k={k}: {issues}")

    def test_arm32_picture_ratio_hdmi_desqueeze_and_crop_via_elf_ram(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("Set A6700_CPAPP_B (or A6700_FW_DIR) for Thumb-2 emulation")
        ram0 = make_ram_from_designs(cpapp)
        ram = bytearray(ram0)
        elves = {k: parse_elf64(a6700_run.S3 / a6700_run.WRITE_STEPS[k][0]) for k in ("J44", "J45")}
        txt, _ = run_elf_on_ram(elves["J44"], ram)
        self.assertIn("DONE:", txt)

        mu, STACK, STUB, STOP = make_thumb_uc(ram)
        rect_buf = STUB + 0x900

        def call_picture_ratio(panel_w, panel_h, panel_type, aspect_idx, fit):
            sp = STACK + 0x10000
            mu.mem_write(rect_buf, b"\x00" * 8)
            mu.mem_write(sp, struct.pack("<III", fit, 0, rect_buf))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R1, (panel_h << 16) | panel_w)
            mu.reg_write(UC_ARM_REG_R2, panel_type)
            mu.reg_write(UC_ARM_REG_R3, aspect_idx)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x1F6170 | 1, STOP, count=5000)
            return struct.unpack("<4H", mu.mem_read(rect_buf, 8))

        self.assertEqual(call_picture_ratio(1920, 1080, 2, 0, 0), (150, 0, 1620, 1080))
        self.assertEqual(call_picture_ratio(3840, 2160, 2, 0, 0), (300, 0, 3240, 2160))
        self.assertEqual(call_picture_ratio(1920, 1080, 2, 0, 3), (0, 0, 1920, 1080))
        self.assertEqual(call_picture_ratio(1920, 1080, 2, 2, 3), (0, 0, 1920, 1080))
        self.assertEqual(call_picture_ratio(720, 480, 1, 2, 0), (0, 0, 720, 480))

        # hdmi_desqueeze_ratio (0x1f6564): A6700 1.3x (code 1) and 2.0x (code 2)
        for code, out_w, panel_w, panel_h, exp_y, exp_h in (
            (1, 1920, 1920, 1080, 48, 984),
            (2, 1920, 1920, 1080, 220, 640),
            (1, 1620, 1920, 1080, 124, 832),
            (2, 1620, 1920, 1080, 270, 540),
            (1, 3840, 3840, 2160, 96, 1968),
            (2, 3840, 3840, 2160, 440, 1280),
        ):
            mu, STACK, STUB, STOP = make_thumb_uc(ram)
            obj = setup_fake_obj(mu, STUB, dsq_code=code, dsq_on=True, aspect=8, aspect_alt=2, interlace=0)
            out_r = STUB + 0x900
            mu.mem_write(out_r, struct.pack("<4H", (panel_w - out_w) // 2, 0, out_w, panel_h))
            sp = STACK + 0x10000
            mu.mem_write(sp, struct.pack("<I", obj))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R2, (panel_h << 16) | panel_w)
            mu.reg_write(UC_ARM_REG_R3, out_r)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x1F6564 | 1, STOP, count=10000)
            _, y, _, h = struct.unpack("<4H", mu.mem_read(out_r, 8))
            self.assertEqual((y, h), (exp_y, exp_h), f"code={code} out_w={out_w}")

        # Verify 2.0x 4:3 centre crop at 0x6bbf1c is disabled on HDMI (r6==1) even with S16 applied
        for also_s16 in (False, True):
            r_crop = bytearray(ram)
            if also_s16:
                apply_design_to_ram(r_crop, "lcdfill_a6700_v2")
            mu, STACK, STUB, STOP = make_thumb_uc(r_crop)
            mu.mem_write(HDMI_FLAG_ADDR, bytes([1]))
            obj = setup_fake_obj(mu, STUB, dsq_code=2, dsq_on=True)
            rect_a = STUB + 0xB00
            rect_b = STUB + 0xB80
            mu.mem_write(rect_a, b"\x00" * 8 + struct.pack("<HHHHHH", 1920, 1080, 0, 0, 1920, 1080))
            mu.mem_write(rect_b, b"\x00" * 0x20)
            mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
            mu.reg_write(UC_ARM_REG_R0, rect_a)
            mu.reg_write(UC_ARM_REG_R1, rect_b)
            mu.reg_write(UC_ARM_REG_R2, obj)
            mu.reg_write(UC_ARM_REG_R3, 2)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x6BBF1C | 1, STOP, count=5000)
            crop_w = struct.unpack_from("<H", mu.mem_read(rect_a, 0x14), 0x10)[0]
            self.assertEqual(crop_w, 1920)

        txt, _ = run_elf_on_ram(elves["J45"], ram)
        self.assertIn("DONE:", txt)
        self.assertEqual(ram, ram0)

    def test_arm32_hdmi32_pro_cave_and_hooks_via_elf_ram(self):
        cpapp = find_cpapp()
        if cpapp is None:
            self.skipTest("Set A6700_CPAPP_B (or A6700_FW_DIR) for Thumb-2 emulation")
        d = json.loads((DESIGNS / "hdmi32_pro_a6700_v1.json").read_text(encoding="utf8"))
        cave_addr = int(d["summary"]["cave_range"][0], 16)

        ram0 = make_ram_from_designs(cpapp)
        ram = bytearray(ram0)
        elves = {k: parse_elf64(a6700_run.S3 / a6700_run.WRITE_STEPS[k][0]) for k in ("O47", "O48")}
        txt, _ = run_elf_on_ram(elves["O47"], ram)
        self.assertIn("DONE:", txt)
        mu, STACK, STUB, STOP = make_thumb_uc(ram)

        # Test pillarbox_rect_3x2 @ cave_addr
        rect_p = STUB + 0x900
        for (x, y, w, h), exp in (
            ((0, 0, 1920, 1080), (150, 0, 1620, 1080)),
            ((0, 0, 3840, 2160), (300, 0, 3240, 2160)),
            ((150, 0, 1620, 1080), (150, 0, 1620, 1080)),
            ((0, 0, 1440, 1080), (0, 60, 1440, 960)),
        ):
            mu.mem_write(rect_p, struct.pack("<4H", x, y, w, h))
            mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
            mu.reg_write(UC_ARM_REG_R0, rect_p)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(cave_addr | 1, STOP, count=2000)
            self.assertEqual(struct.unpack("<4H", mu.mem_read(rect_p, 8)), exp)

        # Test Hook 1 @ 0x1f638c (r0 = *(u16*)(orig_sp + 0x40), sb == 4 already checked)
        for drv, applied_h32, osd_flag, dsq_on, exp_rect, exp_stop in (
            (0x0820, False, 0, False, (150, 0, 1620, 1080), 0x1F6440),
            (0x2820, False, 0, False, (150, 0, 1620, 1080), 0x1F6440),
            (0x0880, False, 0, False, (150, 0, 1620, 1080), 0x1F6440),
            (0x0890, False, 0, False, (150, 0, 1620, 1080), 0x1F6440),
            (0x08C0, False, 0, False, (150, 0, 1620, 1080), 0x1F6440),
            (0x08D0, False, 0, False, (150, 0, 1620, 1080), 0x1F6440),
            (0x28C0, False, 0, False, (150, 0, 1620, 1080), 0x1F6440),
            (0x0810, True,  0, False, (150, 0, 1620, 1080), 0x1F6440),
            (0x0810, False, 0, False, (0, 0, 1920, 1080),   0x1F6440),
            (0x0830, False, 0, False, (0, 0, 1920, 1080),   0x1F6440),
            (0x08C0, False, 0, True,  (0, 0, 1920, 1080),   0x1F641A),
            (0x08C0, False, 1, False, (0, 0, 1920, 1080),   0x1F6440),
        ):
            r2 = bytearray(ram)
            if applied_h32:
                apply_design_to_ram(r2, "hdmi32_a6700_v1")
            mu2, STACK2, STUB2, STOP2 = make_thumb_uc(r2)
            mu2.mem_write(DRIVE_MODE_ADDR, struct.pack("<H", drv))
            obj = setup_fake_obj(mu2, STUB2, dsq_code=(1 if dsq_on else 0), dsq_on=dsq_on)
            sp = STACK2 + 0x10000
            mu2.mem_write(sp + 0x48, struct.pack("<4H", 0, 0, 1920, 1080))
            mu2.reg_write(UC_ARM_REG_SP, sp)
            mu2.reg_write(UC_ARM_REG_R0, osd_flag)
            mu2.reg_write(UC_ARM_REG_R10, obj)
            mu2.emu_start(0x1F638C | 1, exp_stop, count=5000)
            self.assertEqual(mu2.reg_read(UC_ARM_REG_PC), exp_stop)
            self.assertEqual(struct.unpack("<4H", mu2.mem_read(sp + 0x48, 8)), exp_rect)

        # Test Hook 2 @ 0x6ba26a..0x6ba270: [sp, #0x20] holds panel_aspect, [sp, #0x40] holds OSD rect
        for panel_aspect, drv, dsq_on, exp_rect in (
            (2, 0x08C0, False, (150, 0, 1620, 1080)),
            (2, 0x0820, False, (150, 0, 1620, 1080)),
            (0, 0x08C0, False, (0, 0, 1440, 1080)),
            (2, 0x0810, False, (0, 0, 1920, 1080)),
            (2, 0x08C0, True,  (0, 0, 1920, 1080)),
        ):
            w_init = 1440 if panel_aspect == 0 else 1920
            mu2, STACK2, STUB2, STOP2 = make_thumb_uc(ram)
            mu2.mem_write(DRIVE_MODE_ADDR, struct.pack("<H", drv))
            seen_call = {}
            obj = setup_fake_obj(mu2, STUB2, dsq_code=(1 if dsq_on else 0), dsq_on=dsq_on, chunk_ret=seen_call)
            sp = STACK2 + 0x10000
            mu2.mem_write(sp + 0x20, struct.pack("<I", panel_aspect))
            mu2.mem_write(sp + 0x40, struct.pack("<4H", 0, 0, w_init, 1080))
            vtable = struct.unpack("<I", mu2.mem_read(obj, 4))[0]
            fn4a4 = struct.unpack("<I", mu2.mem_read(vtable + 0x4A4, 4))[0]
            mu2.reg_write(UC_ARM_REG_SP, sp)
            mu2.reg_write(UC_ARM_REG_R4, obj)
            mu2.reg_write(UC_ARM_REG_R2, fn4a4)
            mu2.emu_start(0x6BA26A | 1, 0x6BA270, count=5000)
            self.assertEqual(seen_call["r0"], obj)
            self.assertEqual(seen_call["r1"], sp + 0x40)
            self.assertEqual(seen_call["rect"], exp_rect)

        txt, _ = run_elf_on_ram(elves["O48"], ram)
        self.assertIn("DONE:", txt)
        self.assertEqual(ram, ram0)

    def test_launchers_and_cli_selftest(self):
        for sh in (
            ROOT / "macos/hdmi32_apply.command",
            ROOT / "macos/hdmi32_putback.command",
            ROOT / "macos/hdmi32_pro_apply.command",
            ROOT / "macos/hdmi32_pro_putback.command",
        ):
            self.assertTrue(sh.is_file())
            self.assertTrue(sh.stat().st_mode & stat.S_IXUSR, f"{sh.name} not executable")
        for cmdf in (
            ROOT / "windows/hdmi32_apply.cmd",
            ROOT / "windows/hdmi32_putback.cmd",
            ROOT / "windows/hdmi32_pro_apply.cmd",
            ROOT / "windows/hdmi32_pro_putback.cmd",
        ):
            raw = cmdf.read_bytes()
            self.assertIn(b"\r\n", raw, f"{cmdf.name} missing CRLF")
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), f"{cmdf.name} has bare LF")

        for args in (
            ["hdmi32-check", "--dry-run"],
            ["hdmi32", "--dry-run"],
            ["hdmi32-putback", "--dry-run"],
            ["hdmi32-pro-check", "--dry-run"],
            ["hdmi32-pro", "--dry-run"],
            ["hdmi32-pro-putback", "--dry-run"],
            ["hdmi32-check", "--selftest"],
            ["hdmi32", "--selftest"],
            ["hdmi32-putback", "--selftest"],
            ["hdmi32-pro-check", "--selftest"],
            ["hdmi32-pro", "--selftest"],
            ["hdmi32-pro-putback", "--selftest"],
            ["apply", "--hdmi32", "--hdmi32-pro", "--selftest"],
            ["putback", "--hdmi32", "--hdmi32-pro", "--selftest"],
            ["screen", "--hdmi32", "--hdmi32-pro", "--selftest"],
        ):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), *args],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 0, f"{args} failed:\n{r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
