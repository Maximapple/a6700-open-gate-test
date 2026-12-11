"""Offline Unicorn & structural tests for nrmenu_a6700_v1 (v2 async, A6700 2.00)."""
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
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile

import test_awb_fx2_a6700 as A

REPO = Path(__file__).resolve().parents[1]
HDIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_a6700"
DES = REPO / "windows/tools/modding/designs/nrmenu_a6700_v1.json"

RW_DELTA = 0x10000
APPFW_BASE = 0x7F10000000
LIBOBJ_BASE = 0x7F04000000
HELPER_BASE = 0x7F00000000
STUB_PAGE = 0x7000000000
ALLOC_VA = 0x7000000100
FREE_VA = 0x7000000200
XFER_VA = 0x7000000300
DLSYM_VA = 0x7000000400
RET_VA = 0x7000000F00
STACK_VA = 0x7000400000
BLOCK_CODE = 0x7F08000000
BLOCK_DATA = 0x7F08100000
SYSMODE_VA = 0x7000008000
DMM_PHYS = 0x401200000
DMM_HDL = 0x55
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


def _libobj_path() -> Path:
    env = os.environ.get("A6700_LIBOBJ")
    if env and Path(env).is_file():
        return Path(env)
    return _appfw_path().parent / "libObj.so"


def test_design_v2_async_and_binaries_clean():
    des = json.loads(DES.read_text(encoding="utf8"))
    assert des["design"] == "nrmenu_a6700_v1"
    assert des["build"] == "a6700_200"
    assert des["architecture"] == "v2_async"
    assert des["persistent_writes"] is False
    assert des["custom_key_slot"] == {"tab": "Shooting", "group_va": "0x376ac5c", "gid": 3, "slot": 5, "leaf": 927}

    for step in ("nrmenu36", "nrmenu37", "nrmenu38"):
        p = HDIR / f"libJit_a6700_{step}.so"
        raw = p.read_bytes()
        assert len(raw) <= 65520, (step, len(raw))
        txt = raw.decode("latin1")
        for pat in LEAK_PATTERNS:
            assert not pat.search(txt), f"Leak {pat.pattern} in {p.name}"


def test_nr_avail_and_nr_get_have_zero_dma_in_block():
    """Statically verify nr_avail and nr_get never call nr_lines or contain /dev/mem / sen_dma_transfer."""
    sys.path.insert(0, str(REPO / "windows/tools/modding/a6700")) if "sys" in globals() else None
    import sys as _sys
    _sys.path.insert(0, str(REPO / "windows/tools/modding/a6700"))
    import build_nrmenu_a6700 as B

    blob, syms = B.compile_block()
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    # Inspect instructions between nr_avail..nr_set: only label() / shooting() / data reads
    for fn_name, end_name in (("nr_avail", "nr_cond"), ("nr_get", "nr_set")):
        start, end = syms[fn_name], syms[end_name]
        for insn in md.disasm(blob[start:end], start):
            assert insn.mnemonic != "svc", f"Unexpected svc inside {fn_name}"
            if insn.mnemonic in ("bl", "b"):
                tgt = insn.operands[0].imm
                # Branch only within own function, into label_make/sysmode (above nr_commit), never into nr_lines
                assert (start <= tgt < end) or tgt > syms["nr_commit"], f"Unexpected branch {tgt:#x} from {fn_name}"


class _FullAppFwRig:
    """Full sparse Unicorn model of A6700 appFw.so + libObj.so + cpapp-b.bin + helper_so."""

    def __init__(self, appfw_bytes: bytes, libobj_bytes: bytes, cp_bytes: bytes):
        self.appfw = bytearray(appfw_bytes)
        self.libobj = bytearray(libobj_bytes)
        self.cp = bytearray(cp_bytes)
        self.mu = U.Uc(U.UC_ARCH_ARM64, U.UC_MODE_ARM)
        self.des = json.loads(DES.read_text(encoding="utf8"))

        # Identify exact pages needed from appFw.so seg0 and seg1 + BSS
        self.s0_pages = {0x0, 0x176B000, 0x22DA000, 0x2CA9000, 0x2F8C000, 0x30DB000, 0x376A000}
        self.ds_pages = {0x4BB3000, 0x4BB6000}
        for p in self.s0_pages:
            self.mu.mem_map(APPFW_BASE + p, 0x1000)
            self.mu.mem_write(APPFW_BASE + p, bytes(self.appfw[p : p + 0x1000]))
        for va in self.ds_pages:
            fo = va - RW_DELTA
            self.mu.mem_map(APPFW_BASE + va, 0x1000)
            self.mu.mem_write(APPFW_BASE + va, bytes(self.appfw[fo : fo + 0x1000]))

        # Apply RELRO relative relocations for PTRs in leaf 927 & rows 2756..2760
        for ptr in self.des["ptrs"]:
            va = int(ptr["va"], 16)
            ot = int(ptr["old_target"], 16)
            self.mu.mem_write(APPFW_BASE + va, struct.pack("<Q", APPFW_BASE + ot))

        # BSS for tree container 0x8394b50 + RELRO pointer 0x4e52448 -> 0x8394b50 + fake RB tree node for key 927 -> 0x39
        self.mu.mem_map(APPFW_BASE + 0x4E52000, 0x1000)
        self.mu.mem_write(APPFW_BASE + 0x4E52448, struct.pack("<Q", APPFW_BASE + 0x8394B50))
        self.mu.mem_map(APPFW_BASE + 0x8394000, 0x2000)
        self.node_va = APPFW_BASE + 0x8394000 + 0x100
        hdr_va = APPFW_BASE + 0x8394B50 + 8
        self.mu.mem_write(APPFW_BASE + 0x8394B50 + 0x10, struct.pack("<Q", self.node_va))
        self.mu.mem_write(APPFW_BASE + 0x8394B50 + 0x18, struct.pack("<Q", self.node_va))
        self.mu.mem_write(self.node_va + 0x20, struct.pack("<II", 927, 0x39))
        # Parent header sentinel
        self.mu.mem_write(self.node_va + 0x08, struct.pack("<Q", hdr_va))

        # Patch appFw.so PLT dlsym (0x176b3d0) & system_mode (0x2f8cab8) in Unicorn
        # dlsym: branch to DLSYM_VA stub; sysmode: return pointer to SYSMODE_VA
        self.mu.mem_map(STUB_PAGE, 0x10000)
        self.mu.mem_write(ALLOC_VA, struct.pack("<I", 0xD65F03C0) * 4)
        self.mu.mem_write(FREE_VA, struct.pack("<I", 0xD65F03C0) * 4)
        self.mu.mem_write(XFER_VA, struct.pack("<I", 0xD65F03C0) * 4)
        self.mu.mem_write(DLSYM_VA, struct.pack("<I", 0xD65F03C0) * 4)
        # appFw 0x176b3d0 -> load absolute addr of DLSYM_VA into x16, br x16
        dlsym_stub = struct.pack("<IIQ", 0x58000050, 0xD61F0200, DLSYM_VA)
        self.mu.mem_write(APPFW_BASE + 0x176B3D0, dlsym_stub)
        # appFw 0x2f8cab8 -> mov x0, literal SYSMODE_VA; ret
        sysmode_stub = struct.pack("<IIQ", 0x58000040, 0xD65F03C0, SYSMODE_VA)
        self.mu.mem_write(APPFW_BASE + 0x2F8CAB8, sysmode_stub)
        self.mu.mem_write(SYSMODE_VA, struct.pack("<I", 2))  # Shooting mode

        # Map libObj.so pages for G_INST (0x18dfcc), G_MKTEXT (0x13da88), LIBOBJ_IMPL (0x330390)
        for p in (0x13D000, 0x18D000):
            self.mu.mem_map(LIBOBJ_BASE + p, 0x2000)
            self.mu.mem_write(LIBOBJ_BASE + p, bytes(self.libobj[p : p + 0x2000]))
        self.mu.mem_map(LIBOBJ_BASE + 0x330000, 0x1000)
        self.libobj_impl = LIBOBJ_BASE + 0x330800
        self.libobj_table = LIBOBJ_BASE + 0x330900
        self.mu.mem_write(LIBOBJ_BASE + 0x330390, struct.pack("<Q", self.libobj_impl))
        self.mu.mem_write(self.libobj_impl + 0x20, struct.pack("<Q", self.libobj_table))

        self.mu.mem_map(STACK_VA - 0x40000, 0x50000)
        self.mu.mem_map(DMM_PHYS, 0x4000)

        self.block_code_at = 0
        self.block_data_at = 0
        self.next_text_id = 0x01001000
        self.texts_created: dict[int, str] = {}
        self.dma_reads = 0
        self.dma_writes = 0
        self._helper_span = 0
        self.files_out: dict[int, bytearray] = {}
        self.maps_pos = 0

        self.mu.hook_add(U.UC_HOOK_INTR, self._on_intr)
        self.mu.hook_add(U.UC_HOOK_CODE, self._on_libobj_mktext, begin=LIBOBJ_BASE + 0x13DA88, end=LIBOBJ_BASE + 0x13DA8C)
        self.mu.hook_add(U.UC_HOOK_CODE, self._on_stub, begin=STUB_PAGE, end=STUB_PAGE + 0x1000)

    def _maps_bytes(self) -> bytes:
        lines = [f"{APPFW_BASE:x}-{APPFW_BASE + 0x4480000:x} r-xp 00000000 00:01 10 /usr/lib/appFw.so\n"]
        for va in sorted(self.ds_pages):
            fo = va - RW_DELTA
            lines.append(f"{APPFW_BASE + va:x}-{APPFW_BASE + va + 0x1000:x} r--p {fo:08x} 00:01 10 /usr/lib/appFw.so\n")
        lines.append(f"{APPFW_BASE:x}-{APPFW_BASE + 0x8400000:x} rw-p 00000000 00:00 0 [appFw.so_anon]\n")
        return "".join(lines).encode()

    def _on_stub(self, uc, addr, size, user_data):
        if addr == DLSYM_VA:
            name = uc.mem_read(uc.reg_read(A64.UC_ARM64_REG_X1), 96).split(b"\x00", 1)[0].decode("ascii", "replace")
            table = {
                "_ZN2ux6resmgr15ResourceManager15sys_getInstanceEv": LIBOBJ_BASE + 0x18DFCC,
                "_Z9dmm_allocjPj": ALLOC_VA,
                "_Z8dmm_freej": FREE_VA,
                "sen_dma_transfer": XFER_VA,
            }
            uc.reg_write(A64.UC_ARM64_REG_X0, table.get(name, 0))
        elif addr == ALLOC_VA:
            uc.mem_write(uc.reg_read(A64.UC_ARM64_REG_X1), struct.pack("<I", DMM_HDL))
            uc.reg_write(A64.UC_ARM64_REG_X0, DMM_PHYS)
        elif addr == FREE_VA:
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif addr == XFER_VA:
            d = uc.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            src = uc.reg_read(A64.UC_ARM64_REG_X1)
            dst = uc.reg_read(A64.UC_ARM64_REG_X2)
            sz = uc.reg_read(A64.UC_ARM64_REG_X3) & 0xFFFFFFFF
            assert sz == 64
            if d == 0:
                self.dma_reads += 1
                uc.mem_write(DMM_PHYS, bytes(self.cp[src - CP_BASE : src - CP_BASE + 64]))
            elif d == 1:
                self.dma_writes += 1
                self.cp[dst - CP_BASE : dst - CP_BASE + 64] = bytes(uc.mem_read(DMM_PHYS, 64))
            else:
                raise AssertionError(f"bad dma dir {d}")
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)

    def _on_libobj_mktext(self, uc, addr, size, user_data):
        # Mock libObj::mktext(table, str, record_ptr) returning runtime text id 0x010010xx
        s = uc.mem_read(uc.reg_read(A64.UC_ARM64_REG_X1), 32).split(b"\x00", 1)[0].decode("ascii", "replace")
        tid = self.next_text_id
        self.next_text_id += 1
        self.texts_created[tid] = s
        uc.reg_write(A64.UC_ARM64_REG_X0, tid)
        uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))

    def _on_intr(self, uc, intno, user_data):
        x8 = uc.reg_read(A64.UC_ARM64_REG_X8)
        x0 = uc.reg_read(A64.UC_ARM64_REG_X0)
        x1 = uc.reg_read(A64.UC_ARM64_REG_X1)
        x2 = uc.reg_read(A64.UC_ARM64_REG_X2)
        if x8 == 56:  # openat
            p = uc.mem_read(x1, 128).split(b"\x00", 1)[0].decode("ascii", "replace")
            if p == "/tmp_wbshd/readcheck_result.txt":
                self.files_out[10] = bytearray()
                uc.reg_write(A64.UC_ARM64_REG_X0, 10)
            elif p == "/proc/self/maps":
                self.maps_pos = 0
                uc.reg_write(A64.UC_ARM64_REG_X0, 8)
            elif p in ("/proc/self/mem", "/dev/mem"):
                uc.reg_write(A64.UC_ARM64_REG_X0, 9)
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif x8 == 63:  # read
            if x0 == 8:
                mb = self._maps_bytes()
                chunk = mb[self.maps_pos : self.maps_pos + x2]
                self.maps_pos += len(chunk)
                uc.mem_write(x1, chunk)
                uc.reg_write(A64.UC_ARM64_REG_X0, len(chunk))
            else:
                uc.reg_write(A64.UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif x8 == 64:
            if x0 in self.files_out:
                self.files_out[x0].extend(uc.mem_read(x1, x2))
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
            prot = x2
            flags = uc.reg_read(A64.UC_ARM64_REG_X3)
            off = uc.reg_read(A64.UC_ARM64_REG_X5)
            if flags & 0x20:  # MAP_ANONYMOUS
                if (prot & 4) and not self.block_code_at:
                    self.block_code_at = BLOCK_CODE
                    uc.mem_map(BLOCK_CODE, max((x1 + 0xFFF) & ~0xFFF, 0x2000))
                    uc.reg_write(A64.UC_ARM64_REG_X0, BLOCK_CODE)
                else:
                    self.block_data_at = BLOCK_DATA
                    uc.mem_map(BLOCK_DATA, 0x1000)
                    uc.reg_write(A64.UC_ARM64_REG_X0, BLOCK_DATA)
            else:
                assert off == DMM_PHYS
                uc.reg_write(A64.UC_ARM64_REG_X0, DMM_PHYS)
        elif x8 in (215, 175):
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(A64.UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    def run_helper(self, so_bytes: bytes, at_va: int) -> str:
        ef = ELFFile(io.BytesIO(so_bytes))
        span = max((max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD") + 0xFFF) & ~0xFFF, 0x20000)
        if self._helper_span:
            self.mu.mem_unmap(at_va, self._helper_span)
        self.mu.mem_map(at_va, span)
        self._helper_span = span
        for seg in ef.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                self.mu.mem_write(at_va + seg["p_vaddr"], so_bytes[seg["p_offset"] : seg["p_offset"] + seg["p_filesz"]])
        for sname in (".rela.dyn", ".rela.plt"):
            sec = ef.get_section_by_name(sname)
            if sec:
                for r in sec.iter_relocations():
                    if r["r_info_type"] == 1027:
                        self.mu.mem_write(at_va + r["r_offset"], struct.pack("<Q", at_va + r["r_addend"]))

        self.files_out.clear()
        init_arr = ef.get_section_by_name(".init_array")
        ctors = struct.unpack("<" + "Q" * (init_arr["sh_size"] // 8), self.mu.mem_read(at_va + init_arr["sh_addr"], init_arr["sh_size"]))
        for caddr in ctors:
            if caddr:
                self.mu.reg_write(A64.UC_ARM64_REG_SP, STACK_VA)
                self.mu.reg_write(A64.UC_ARM64_REG_X30, RET_VA)
                self.mu.emu_start(caddr, RET_VA)
        return bytes(self.files_out.get(10, b"")).decode("utf8", "replace")

    def call(self, addr: int, *args: int) -> int:
        regs = (A64.UC_ARM64_REG_X0, A64.UC_ARM64_REG_X1, A64.UC_ARM64_REG_X2, A64.UC_ARM64_REG_X3)
        for reg, val in zip(regs, args):
            self.mu.reg_write(reg, val)
        self.mu.reg_write(A64.UC_ARM64_REG_SP, STACK_VA)
        self.mu.reg_write(A64.UC_ARM64_REG_X30, RET_VA)
        self.mu.emu_start(addr, RET_VA)
        return self.mu.reg_read(A64.UC_ARM64_REG_X0)


def test_unicorn_nrmenu_lifecycle_v2_async_and_appfw_integration():
    appfw = _appfw_path().read_bytes()
    libobj = _libobj_path().read_bytes()
    cp = A._cpapp_path().read_bytes()
    assert hashlib.sha256(appfw).hexdigest() == "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"

    rig = _FullAppFwRig(appfw, libobj, cp)
    so36 = (HDIR / "libJit_a6700_nrmenu36.so").read_bytes()
    so37 = (HDIR / "libJit_a6700_nrmenu37.so").read_bytes()
    so38 = (HDIR / "libJit_a6700_nrmenu38.so").read_bytes()

    # 1. Check READY on stock
    out36 = rig.run_helper(so36, HELPER_BASE)
    assert "verdict: READY:" in out36 and "label slots: 0 runtime text, 6 the file's" in out36

    # 2. Apply NR37 -> APPLIED with 0 runtime text, 6 file labels (runtime labels are created lazily on first UI callback)
    out37 = rig.run_helper(so37, HELPER_BASE)
    assert "DONE:" in out37
    out36_part = rig.run_helper(so36, HELPER_BASE)
    assert "verdict: APPLIED:" in out36_part and "label slots: 0 runtime text, 6 the file's" in out36_part

    # 3. Verify appFw ckey_grp(927) == 3, Custom Key slot 5 == 927 & count == 6, 2560p classifiers accept 2560
    assert (rig.call(APPFW_BASE + 0x22DAA5C, 0, 927) & 0xFFFFFFFF) == 3
    assert struct.unpack("<I", rig.mu.mem_read(APPFW_BASE + 0x376AF38, 4))[0] == 927
    assert struct.unpack("<I", rig.mu.mem_read(APPFW_BASE + 0x376AC64, 4))[0] == 6
    assert (rig.call(APPFW_BASE + 0x2CA9B14, 2560) & 0xFFFFFFFF) == 1
    assert (rig.call(APPFW_BASE + 0x2CA9B14, 2160) & 0xFFFFFFFF) == 1
    assert (rig.call(APPFW_BASE + 0x30DBEA4, 0, 3840, 2560) & 0xFFFFFFFF) == 2

    # 4. Invoke nr_avail & nr_get via leaf 927 PTRs -> must create all 6 runtime labels AND perform ZERO DMA!
    leaf_base = APPFW_BASE + 0x4BB3BB8
    ptr_get = struct.unpack("<Q", rig.mu.mem_read(leaf_base + 0x68, 8))[0]
    ptr_set = struct.unpack("<Q", rig.mu.mem_read(leaf_base + 0x70, 8))[0]
    ptr_com = struct.unpack("<Q", rig.mu.mem_read(leaf_base + 0x78, 8))[0]
    ptr_avl = struct.unpack("<Q", rig.mu.mem_read(leaf_base + 0x98, 8))[0]

    dma_before = (rig.dma_reads, rig.dma_writes)
    assert (rig.call(ptr_avl) & 0xFFFFFFFF) == 0  # Shooting mode active -> available (0)
    assert (rig.call(ptr_get) & 0xFFFFFFFF) == 0  # Cached d->active = 0
    assert (rig.dma_reads, rig.dma_writes) == dma_before, "nr_avail / nr_get MUST NOT perform any DMA!"
    assert list(rig.texts_created.values()) == ["Video NR", "Stock NR", "NR Off", "NR+LIM Off", "3DNR Off", "Spatial Off"]

    # Playback mode (sysmode=4): nr_avail inhibits (1), nr_commit refuses (0)
    rig.mu.mem_write(SYSMODE_VA, struct.pack("<I", 4))
    assert (rig.call(ptr_avl) & 0xFFFFFFFF) == 1
    assert (rig.call(ptr_com, 2757) & 0xFFFFFFFF) == 0
    rig.mu.mem_write(SYSMODE_VA, struct.pack("<I", 2))

    # 5. Re-check NR36 -> now APPLIED (0 FILE, 6 RUNTIME)!
    out36_app = rig.run_helper(so36, HELPER_BASE)
    assert "verdict: APPLIED:" in out36_app and "label slots: 6 runtime text, 0 the file's" in out36_app

    # 6. Test all 5 presets via nr_set + nr_commit and verify cpapp-b.bin words + cached nr_get!
    nrv_off = 0x4B2A0C - CP_BASE
    nrs_off = 0x380DA8 - CP_BASE
    lim_off = 0x38B1C0 - CP_BASE
    s_nrv, b_nrv = bytes.fromhex("022a0ad0"), bytes.fromhex("03e000bf")
    s_nrs, b_nrs = bytes.fromhex("7911f1b1"), bytes.fromhex("7911f6e7")
    s_lim, b_lim = bytes.fromhex("012801d1"), bytes.fromhex("012800bf")

    expected_presets = [
        (1, 2757, b_nrv, b_nrs, s_lim),
        (2, 2758, b_nrv, b_nrs, b_lim),
        (3, 2759, b_nrv, s_nrs, s_lim),
        (4, 2760, s_nrv, b_nrs, s_lim),
        (0, 2756, s_nrv, s_nrs, s_lim),
    ]
    for raw_idx, alias, w_nrv, w_nrs, w_lim in expected_presets:
        rig.call(ptr_set, raw_idx)
        assert (rig.call(ptr_get) & 0xFFFFFFFF) == raw_idx  # staged preview
        assert (rig.call(ptr_com, alias) & 0xFFFFFFFF) == 1
        assert bytes(rig.cp[nrv_off : nrv_off + 4]) == w_nrv
        assert bytes(rig.cp[nrs_off : nrs_off + 4]) == w_nrs
        assert bytes(rig.cp[lim_off : lim_off + 4]) == w_lim
        # Subsequent nr_get returns cached d->active with ZERO DMA!
        r_before = (rig.dma_reads, rig.dma_writes)
        assert (rig.call(ptr_get) & 0xFFFFFFFF) == raw_idx
        assert (rig.dma_reads, rig.dma_writes) == r_before

    # 7. Putback NR38 -> READY (restores stock pointers, label IDs, slot, 2560p classifiers, tree)
    out38 = rig.run_helper(so38, HELPER_BASE)
    assert "DONE:" in out38
    out36_back = rig.run_helper(so36, HELPER_BASE)
    assert "verdict: READY:" in out36_back and "label slots: 0 runtime text, 6 the file's" in out36_back
    assert (rig.call(APPFW_BASE + 0x22DAA5C, 0, 927) & 0xFFFFFFFF) == 0x39
