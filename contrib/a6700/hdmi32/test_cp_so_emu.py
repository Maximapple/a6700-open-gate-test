"""Full libsencore-linked AArch64 run_cp_so Unicorn emulation tests for a6700 hdmi32/hdmi32_pro (m43..m48).
OFFLINE-EMULATED ONLY — not yet tested on physical hardware."""
import json
import os
import struct
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A64

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
HELPER_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_a6700"

FW_ROOT = Path(os.environ.get("ALPK_FW_ROOT", "")) if os.environ.get("ALPK_FW_ROOT") else None
CP_PATH = FW_ROOT / "a6700_200/0700_part_image/dev/nflasha8_unpacked/cpapp-b.bin" if FW_ROOT else None
SEN_PATH = FW_ROOT / "a6700_200/0700_part_image/dev/nflasha15/lib/libsencore.so" if FW_ROOT else None

LEAK_TOKENS = (b"/" + b"Users/", b"." + b"paradev", bytes.fromhex("443038443630314635334439"))
CP_BASE = 0x108000
R_AARCH64_ABS64 = 257
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT = 1026
R_AARCH64_RELATIVE = 1027

STEPS = ['libJit_a6700_m43.so', 'libJit_a6700_m44.so', 'libJit_a6700_m45.so', 'libJit_a6700_m46.so', 'libJit_a6700_m47.so', 'libJit_a6700_m48.so']


def _load_libsencore_exports(sen_path: Path, sen_base: int):
    exports = {}
    with open(sen_path, "rb") as f:
        ef = ELFFile(f)
        for sym in ef.get_section_by_name(".dynsym").iter_symbols():
            if sym.name and sym["st_shndx"] != "SHN_UNDEF":
                exports[sym.name] = sen_base + sym["st_value"]
        max_end = max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
    return exports, (max_end + 0xFFF) & ~0xFFF


def run_cp_so(so_path: Path, sen_path: Path, cp_ram: bytearray, cp_base: int = CP_BASE):
    so_base = 0x50000000
    sen_base = 0x48000000
    dmm_phys = 0x410000000
    dmm_va = 0x60000000
    dmm_size = 0x00010000
    sp_base = 0x70000000
    ret_addr = 0x7003F000

    sen_exports, sen_sz = _load_libsencore_exports(sen_path, sen_base)
    needed_syms = ("_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer")
    for nm in needed_syms:
        assert nm in sen_exports, f"{nm} missing from {sen_path.name}"
    sym_addrs = {sen_exports[nm]: nm for nm in needed_syms}

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    with open(sen_path, "rb") as f:
        ef = ELFFile(f)
        uc.mem_map(sen_base, sen_sz)
        for s in ef.iter_segments():
            if s["p_type"] == "PT_LOAD":
                f.seek(s["p_offset"])
                uc.mem_write(sen_base + s["p_vaddr"], f.read(s["p_filesz"]))

    with open(so_path, "rb") as f:
        ef = ELFFile(f)
        syms = list(ef.get_section_by_name(".dynsym").iter_symbols())
        max_end = max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
        uc.mem_map(so_base, (max_end + 0xFFF) & ~0xFFF)
        for s in ef.iter_segments():
            if s["p_type"] == "PT_LOAD":
                f.seek(s["p_offset"])
                uc.mem_write(so_base + s["p_vaddr"], f.read(s["p_filesz"]))
        for sec in ef.iter_sections():
            if sec["sh_type"] == "SHT_RELA":
                for rel in sec.iter_relocations():
                    rt = rel["r_info_type"]
                    off = so_base + rel["r_offset"]
                    if rt == R_AARCH64_RELATIVE:
                        uc.mem_write(off, struct.pack("<Q", so_base + rel["r_addend"]))
                    elif rt in (R_AARCH64_JUMP_SLOT, R_AARCH64_GLOB_DAT, R_AARCH64_ABS64):
                        sym = syms[rel["r_info_sym"]]
                        if sym["st_shndx"] == "SHN_UNDEF":
                            assert sym.name in sen_exports, f"unresolved import {sym.name}"
                            uc.mem_write(off, struct.pack("<Q", sen_exports[sym.name] + rel["r_addend"]))
                        else:
                            uc.mem_write(off, struct.pack("<Q", so_base + sym["st_value"] + rel["r_addend"]))
                    else:
                        raise RuntimeError(f"unhandled reloc {rt}")
        init_arr = ef.get_section_by_name(".init_array")
        ctor = struct.unpack("<Q", uc.mem_read(so_base + init_arr["sh_addr"], 8))[0]

    uc.mem_map(dmm_va, dmm_size)
    uc.mem_map(sp_base, 0x40000)
    uc.mem_write(ret_addr, struct.pack("<I", 0xD503201F))

    dma_ops = []
    alloc_live = [0]
    out_log = bytearray()
    fds = {}
    next_fd = [10]
    mem_fd_num = [None]
    forbidden_writes = []

    def cstr(addr):
        bs = bytearray()
        for i in range(512):
            c = uc.mem_read(addr + i, 1)[0]
            if c == 0:
                break
            bs.append(c)
        return bs.decode("utf-8", errors="replace")

    def on_sencore(uc_obj, addr, _sz, _):
        nm = sym_addrs.get(addr)
        if not nm:
            return
        lr = uc_obj.reg_read(A64.UC_ARM64_REG_X30)
        if nm == "_Z9dmm_allocjPj":
            sz = uc_obj.reg_read(A64.UC_ARM64_REG_X0)
            hp = uc_obj.reg_read(A64.UC_ARM64_REG_X1)
            assert 0 < sz <= dmm_size
            uc_obj.mem_write(hp, struct.pack("<I", 0x1234))
            alloc_live[0] += 1
            uc_obj.reg_write(A64.UC_ARM64_REG_X0, dmm_phys)
            uc_obj.reg_write(A64.UC_ARM64_REG_PC, lr)
        elif nm == "_Z8dmm_freej":
            alloc_live[0] -= 1
            uc_obj.reg_write(A64.UC_ARM64_REG_X0, 0)
            uc_obj.reg_write(A64.UC_ARM64_REG_PC, lr)
        elif nm == "sen_dma_transfer":
            direction = uc_obj.reg_read(A64.UC_ARM64_REG_X0)
            src = uc_obj.reg_read(A64.UC_ARM64_REG_X1)
            dst = uc_obj.reg_read(A64.UC_ARM64_REG_X2)
            sz = uc_obj.reg_read(A64.UC_ARM64_REG_X3)
            if direction == 0:
                assert dmm_phys <= dst and dst + sz <= dmm_phys + dmm_size
                off = src - cp_base
                assert 0 <= off and off + sz <= len(cp_ram)
                uc_obj.mem_write(dmm_va + (dst - dmm_phys), bytes(cp_ram[off:off + sz]))
                dma_ops.append((0, src, sz))
            elif direction == 1:
                assert dmm_phys <= src and src + sz <= dmm_phys + dmm_size
                off = dst - cp_base
                assert 0 <= off and off + sz <= len(cp_ram)
                cp_ram[off:off + sz] = bytes(uc_obj.mem_read(dmm_va + (src - dmm_phys), sz))
                dma_ops.append((1, dst, sz))
            else:
                raise AssertionError(f"unexpected DMA dir {direction}")
            uc_obj.reg_write(A64.UC_ARM64_REG_X0, 0)
            uc_obj.reg_write(A64.UC_ARM64_REG_PC, lr)

    def on_intr(uc_obj, intno, _):
        if intno != 2:
            uc_obj.emu_stop()
            return
        nr = uc_obj.reg_read(A64.UC_ARM64_REG_X8)
        x0, x1, x2, x4, x5 = (uc_obj.reg_read(r) for r in (
            A64.UC_ARM64_REG_X0, A64.UC_ARM64_REG_X1, A64.UC_ARM64_REG_X2,
            A64.UC_ARM64_REG_X4, A64.UC_ARM64_REG_X5))
        if nr == 56:
            path = cstr(x1)
            if path == "/tmp_wbshd/readcheck_result.txt":
                fd = next_fd[0]; next_fd[0] += 1; fds[fd] = "out"
                uc_obj.reg_write(A64.UC_ARM64_REG_X0, fd)
            elif path == "/dev/mem":
                fd = next_fd[0]; next_fd[0] += 1; fds[fd] = "mem"; mem_fd_num[0] = fd
                uc_obj.reg_write(A64.UC_ARM64_REG_X0, fd)
            else:
                if (x2 & 3) != 0:
                    forbidden_writes.append((path, x2))
                uc_obj.reg_write(A64.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:
            fds.pop(x0, None)
            uc_obj.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr in (61, 63):
            uc_obj.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 64:
            if fds.get(x0) == "out":
                out_log.extend(uc_obj.mem_read(x1, x2))
                uc_obj.reg_write(A64.UC_ARM64_REG_X0, x2)
            else:
                uc_obj.reg_write(A64.UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr in (174, 175, 215):
            uc_obj.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 222:
            if (x4 & 0xFFFFFFFF) == mem_fd_num[0] and dmm_phys <= x5 < dmm_phys + dmm_size:
                uc_obj.reg_write(A64.UC_ARM64_REG_X0, dmm_va + (x5 - dmm_phys))
            else:
                uc_obj.reg_write(A64.UC_ARM64_REG_X0, (-1) & 0xFFFFFFFFFFFFFFFF)
        elif nr in (48, 78, 79, 80, 113, 160, 178):
            uc_obj.reg_write(A64.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        else:
            raise RuntimeError(f"unexpected syscall {nr} in {so_path.name}")

    for addr in sym_addrs:
        uc.hook_add(UC_HOOK_CODE, on_sencore, begin=addr, end=addr)
    uc.hook_add(UC_HOOK_INTR, on_intr)
    uc.reg_write(A64.UC_ARM64_REG_SP, sp_base + 0x30000)
    uc.reg_write(A64.UC_ARM64_REG_X30, ret_addr)
    uc.emu_start(ctor, ret_addr)
    assert alloc_live[0] == 0, f"DMM leak in {so_path.name}"
    assert not forbidden_writes, f"forbidden writes in {so_path.name}: {forbidden_writes}"
    return out_log.decode(errors="replace"), dma_ops


def _check_net_bytes(ram: bytearray, design_path: Path):
    d = json.loads(design_path.read_text())
    net = {}
    for s in d["sites"]:
        net[int(s["ram_address"], 16) - CP_BASE] = bytes.fromhex(s["new"])
    for off, want in net.items():
        assert bytes(ram[off:off + len(want)]) == want, f"{design_path.name} mismatch at {hex(off + CP_BASE)}"


def test_step_sos_elf_and_zero_leaks():
    for so_name in STEPS:
        raw = (HELPER_DIR / so_name).read_bytes()
        assert raw[:4] == b"\x7fELF"
        assert struct.unpack_from("<H", raw, 18)[0] == 183
        for tok in LEAK_TOKENS:
            assert tok not in raw, f"leak token {tok!r} in {so_name}"


@pytest.mark.skipif(CP_PATH is None or not CP_PATH.exists(), reason="ALPK_FW_ROOT not set")
def test_full_libsencore_run_cp_so_lifecycle():
    stock = CP_PATH.read_bytes()
    ram = bytearray(stock)
    # Pair 1: hdmi32_a6700_v1 (m43 check, m44 apply, m45 putback)
    log43, ops43 = run_cp_so(HELPER_DIR / "libJit_a6700_m43.so", SEN_PATH, ram)
    assert sum(1 for d, _, _ in ops43 if d == 1) == 0
    assert "!!" not in _l16(log43) and "DIFFERS" not in _l16(log43)
    log44, ops44 = run_cp_so(HELPER_DIR / "libJit_a6700_m44.so", SEN_PATH, ram)
    assert sum(1 for d, _, _ in ops44 if d == 1) > 0
    _check_net_bytes(ram, HERE / "hdmi32_a6700_v1.json")
    assert "!!" not in _l16(log44) and "DIFFERS" not in _l16(log44)
    snap44 = bytes(ram)
    _, _ = run_cp_so(HELPER_DIR / "libJit_a6700_m44.so", SEN_PATH, ram)
    assert bytes(ram) == snap44
    log45, ops45 = run_cp_so(HELPER_DIR / "libJit_a6700_m45.so", SEN_PATH, ram)
    assert sum(1 for d, _, _ in ops45 if d == 1) > 0
    assert "!!" not in _l16(log45) and "DIFFERS" not in _l16(log45)
    assert bytes(ram) == stock

    # Pair 2: hdmi32_pro_a6700_v1 (m46 check, m47 apply, m48 putback)
    log46, ops46 = run_cp_so(HELPER_DIR / "libJit_a6700_m46.so", SEN_PATH, ram)
    assert sum(1 for d, _, _ in ops46 if d == 1) == 0
    assert "!!" not in _l16(log46) and "DIFFERS" not in _l16(log46)
    log47, ops47 = run_cp_so(HELPER_DIR / "libJit_a6700_m47.so", SEN_PATH, ram)
    assert sum(1 for d, _, _ in ops47 if d == 1) > 0
    _check_net_bytes(ram, HERE / "hdmi32_pro_a6700_v1.json")
    assert "!!" not in _l16(log47) and "DIFFERS" not in _l16(log47)
    snap47 = bytes(ram)
    _, _ = run_cp_so(HELPER_DIR / "libJit_a6700_m47.so", SEN_PATH, ram)
    assert bytes(ram) == snap47
    log48, ops48 = run_cp_so(HELPER_DIR / "libJit_a6700_m48.so", SEN_PATH, ram)
    assert sum(1 for d, _, _ in ops48 if d == 1) > 0
    assert "!!" not in _l16(log48) and "DIFFERS" not in _l16(log48)
    assert bytes(ram) == stock


def _l16(log: str) -> str:
    import re
    m = re.search(r"== level (?:16|17|4[3-8]):", log)
    assert m is not None, f"level16 did not run:\n{log}"
    return log[m.start():]


@pytest.mark.skipif(CP_PATH is None or not CP_PATH.exists(), reason="ALPK_FW_ROOT not set")
def test_bad_guard_refuses_dma_write():
    stock = CP_PATH.read_bytes()
    d = json.loads((HERE / "hdmi32_a6700_v1.json").read_text())
    g_off = int(d["guards"][0]["ram_address"], 16) - CP_BASE
    ram = bytearray(stock)
    ram[g_off] ^= 0xFF
    snap = bytes(ram)
    log, ops = run_cp_so(HELPER_DIR / "libJit_a6700_m44.so", SEN_PATH, ram)
    assert sum(1 for direction, _, _ in ops if direction == 1) == 0
    assert bytes(ram) == snap
    assert "!!" in _l16(log) or "DIFFERS" in _l16(log)
