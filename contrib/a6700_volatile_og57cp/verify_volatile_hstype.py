#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline verifier for A6700 2.00 volatile HsTypeToIndex & drop-in volatile og57cp.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware (zero USB, zero flash, zero network):
1. Disassembles complete HsTypeToIndex (0x004b5104..0x004b51d4) and verifies both
   volatile_hstype_a6700_200.json and og57cp_volatile_a6700_v1.json +
   expected_sites_vol_hstype_a6700.h against unmodified cpapp-b.bin (SHA-256, 4x 16B
   code anchors, 0x0199eeb0==0 guard, and ZERO writes to 0x0199eeb0 / BKID 0x00030072).
2. Emulates HsTypeToIndex in Unicorn ARM32 Thumb-2 across Movie 4K (r0==1, r6 in {2,3}),
   Movie HD, Still modes, AND S&Q HD 240 fps paths (r0!=1), confirming Movie 4K returns
   idx=4 while Still & S&Q HD 240 fps stay 100% stock (never hitting 0x004b5198 FATAL).
3. Emulates all 4 compiled AArch64 ELF helpers (libJit_a6700_vol_hstype_{apply,putback}.so
   and libJit_a6700_og57cp_vol_{apply,putback}.so) in Unicorn ARM64 across apply,
   idempotent re-run, bit-for-bit putback, 0x0199eeb0!=0 NVRAM guard refusal,
   code-anchor refusal, RAM guard refusal, O_EXCL, and DMA write/readback failures +
   rollback, validating the readcheck_result.txt contract.
4. Verifies byte-for-byte build reproducibility across two isolated build.sh runs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    Uc,
    arm64_const as A64,
    arm_const as A32,
)

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
CP_BASE = 0x108000
EXPECTED_CP_SHA256 = "61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559"

HSTYPE_START, HSTYPE_END = 0x004B5104, 0x004B51D4
FATAL_INSN_ADDR = 0x004B5198
FATAL_LOG_FN = 0x00B287B4
CAMSHADOW_WORD = 0x0199EEB0

ELF_BASE = 0x40000000
STUB_BASE = 0x41000000
STACK_BASE = 0x42000000
STACK_SIZE = 0x20000
DMM_PHYS_BASE = 0x440000000
DMM_BUF_PAGES = 4
RESULT_PATH = "/tmp_wbshd/readcheck_result.txt"

SC_OPENAT = 56
SC_CLOSE = 57
SC_WRITE = 64
SC_GETEUID = 175
SC_MUNMAP = 215
SC_MMAP = 222

DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_JMPREL = 23
DT_PLTRELSZ = 2
DT_INIT_ARRAY = 25
DT_INIT_ARRAYSZ = 27
R_AARCH64_RELATIVE = 1027
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT = 1026


def find_cpapp(explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise FileNotFoundError(f"cpapp-b.bin not found at {p}")
        return p
    if os.environ.get("A6700_CPAPP"):
        p = Path(os.environ["A6700_CPAPP"])
        if p.is_file():
            return p
    candidates = []
    for env_key in ("A6700_FW_DIR", "SONY_FW_DIR"):
        env_dir = os.environ.get(env_key)
        if env_dir:
            d = Path(env_dir)
            candidates.extend([
                d / "cpapp-b.bin",
                d / "nflasha8" / "cpapp-b.bin",
                d / "nflasha8_unpacked" / "cpapp-b.bin",
            ])
    candidates.extend([
        REPO_ROOT.parent / "firmwares" / "a6700" / "ghidra_targets" / "cpapp-b.bin",
        REPO_ROOT / "work" / "extracted" / "a6700_200" / "0700_part_image" / "dev" / "nflasha8" / "cpapp-b.bin",
        REPO_ROOT / "work" / "extracted" / "a6700_200" / "0700_part_image" / "dev" / "nflasha8_unpacked" / "cpapp-b.bin",
    ])
    for c in candidates:
        if c.is_file():
            return c
    return None


def sparse_code_page_from_designs(standalone: dict) -> dict[int, bytearray]:
    page = bytearray(4096)
    for p in standalone["patches"]:
        a = int(p["ram_address"], 16)
        assert (a & ~0xFFF) == 0x004B5000
        page[a & 0xFFF : (a & 0xFFF) + 4] = bytes.fromhex(p["old"])
    for g in standalone["guards"]:
        if g.get("kind") == "code_anchor":
            a = int(g["ram_address"], 16)
            gb = bytes.fromhex(g["bytes"])
            page[a & 0xFFF : (a & 0xFFF) + len(gb)] = gb
    return {0x004B5000: page}


def verify_design_metadata(standalone: dict, combined: dict) -> None:
    assert standalone["artifact_sha256"]["cpapp-b.bin"] == combined["artifact_sha256"]["cpapp-b.bin"] == EXPECTED_CP_SHA256
    assert standalone["persistent_writes"] is False and combined["persistent_writes"] is False

    patch_addrs = set()
    for p in standalone["patches"]:
        ram = int(p["ram_address"], 16)
        foff = int(p["file_off"], 16)
        assert ram != CAMSHADOW_WORD, "Design MUST NOT write to 0x0199eeb0 (BKID 0x00030072)"
        assert ram - CP_BASE == foff
        old = bytes.fromhex(p["old"])
        new = bytes.fromhex(p["new"])
        assert len(old) == len(new) == p["length"] == 4
        patch_addrs.add(ram)

    code_guards = [g for g in standalone["guards"] if g.get("kind") == "code_anchor"]
    nvram_guards = [g for g in standalone["guards"] if g.get("kind") == "nvram_guard"]
    assert len(code_guards) == 4
    for g in code_guards:
        ram = int(g["ram_address"], 16)
        foff = int(g["file_off"], 16)
        assert ram - CP_BASE == foff
        assert len(bytes.fromhex(g["bytes"])) == 16
        for pa in patch_addrs:
            assert not (ram < pa + 4 and pa < ram + 16), f"guard {g['id']} overlaps patch"

    assert any(
        int(g["ram_address"], 16) == CAMSHADOW_WORD and g["bytes"] == "00000000"
        for g in nvram_guards
    ), "missing 0x0199eeb0 == 00000000 NVRAM guard"

    combined_addrs = [int(s["ram_address"], 16) for s in combined["sites"]]
    assert CAMSHADOW_WORD not in combined_addrs, "0x0199eeb0 MUST NOT be in combined sites"
    assert set(combined_addrs) == {
        0x004B515C, 0x004B5160, 0x004B5164, 0x004B5168,
        0x025B71DC, 0x025B71D8, 0x0199ECC8, 0x0199ECC4,
    }
    assert any(
        int(g["ram_address"], 16) == CAMSHADOW_WORD and g["bytes"] == "00000000"
        for g in combined["guards"]
    )

    hdr = (HERE / "expected_sites_vol_hstype_a6700.h").read_text(encoding="utf-8")
    for addr in ("0x004b515cU", "0x004b5160U", "0x004b5164U", "0x004b5168U", "0x0199eeb0U", "0x025b71dcU", "0x0199ecc4U"):
        assert addr in hdr, f"missing {addr} in header"


def verify_firmware_and_designs(cp_bytes: bytes, standalone: dict, combined: dict) -> None:
    sha = hashlib.sha256(cp_bytes).hexdigest()
    assert sha == EXPECTED_CP_SHA256, f"cpapp-b.bin SHA mismatch: {sha}"

    for p in standalone["patches"]:
        foff = int(p["file_off"], 16)
        assert cp_bytes[foff : foff + 4] == bytes.fromhex(p["old"]), f"stock mismatch at {p['ram_address']}"

    for g in standalone["guards"]:
        if g.get("kind") == "code_anchor":
            foff = int(g["file_off"], 16)
            assert cp_bytes[foff : foff + 16] == bytes.fromhex(g["bytes"])

    # Verify BKID 0x00030072 -> 0x0199eea0 (0x100 B) mapping in cpapp-b.bin
    bkids = struct.unpack_from("<15I", cp_bytes, 0x010DF638 - CP_BASE)
    cam_ptrs = struct.unpack_from("<15I", cp_bytes, 0x010DF5F0 - CP_BASE)
    cam_sizes = struct.unpack_from("<15I", cp_bytes, 0x010DF6B8 - CP_BASE)
    assert bkids[0] == 0x00030072 and cam_ptrs[0] == 0x0199EEA0 and cam_sizes[0] == 0x100

    # Disassemble complete HsTypeToIndex (0x004b5104..0x004b51d4)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    patched = bytearray(cp_bytes)
    for p in standalone["patches"]:
        foff = int(p["file_off"], 16)
        patched[foff : foff + 4] = bytes.fromhex(p["new"])

    stock_insns = list(md.disasm(cp_bytes[HSTYPE_START - CP_BASE : 0x004B51C6 - CP_BASE], HSTYPE_START))
    patch_pre = list(md.disasm(bytes(patched[HSTYPE_START - CP_BASE : 0x004B516C - CP_BASE]), HSTYPE_START))
    patch_post = list(md.disasm(bytes(patched[0x004B5176 - CP_BASE : 0x004B51C6 - CP_BASE]), 0x004B5176))
    assert len(stock_insns) == 80, f"unexpected insn count: {len(stock_insns)}"
    lit_table = struct.unpack_from("<3I", cp_bytes, 0x004B51C8 - CP_BASE)
    assert lit_table == (1, 2, 4)

    new_slot = [(i.address, f"{i.mnemonic} {i.op_str}") for i in patch_pre if 0x004B515C <= i.address < 0x004B516C]
    assert new_slot == [
        (0x004B515C, "cmp r0, #1"),
        (0x004B515E, "bne #0x4b5176"),
        (0x004B5160, "subs r2, r6, #2"),
        (0x004B5162, "cmp r2, #1"),
        (0x004B5164, "it ls"),
        (0x004B5166, "movls r1, #4"),
        (0x004B5168, "b.w #0x4b5176"),
    ], f"unexpected patched insns: {new_slot}"
    assert patch_post[0].address == 0x004B5176

    print(
        f"[PASS] Firmware & design checks: SHA-256 OK, 4 .text sites (16B at 0x004b515c..0x004b516c), "
        f"4x16B code anchors OK, 0x0199eeb0==0 guard OK, BKID 0x00030072->0x0199eea0 verified, "
        f"HsTypeToIndex 0x004b5104..0x004b51d4 ({len(stock_insns)} stock insns + table {lit_table}) verified"
    )


def run_hstype_thumb(
    cp_bytes: bytes,
    patches: list[tuple[int, bytes]],
    mode_id: int,
    hs_type: int,
    arg2: int,
    arg3: int,
    camshadow_val: int = 0,
) -> tuple[str, int]:
    buf = bytearray(cp_bytes)
    for addr, data in patches:
        buf[addr - CP_BASE : addr - CP_BASE + len(data)] = data

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x100000, 0x2000000)
    uc.mem_write(CP_BASE, bytes(buf))
    uc.mem_write(CAMSHADOW_WORD, struct.pack("<I", camshadow_val))

    sp = 0x2000000
    ret_addr = 0x108000
    uc.mem_write(sp, struct.pack("<I", 0))  # arg4 = 0
    uc.reg_write(A32.UC_ARM_REG_SP, sp)
    uc.reg_write(A32.UC_ARM_REG_LR, ret_addr | 1)
    uc.reg_write(A32.UC_ARM_REG_R0, mode_id)
    uc.reg_write(A32.UC_ARM_REG_R1, hs_type)
    uc.reg_write(A32.UC_ARM_REG_R2, arg2)
    uc.reg_write(A32.UC_ARM_REG_R3, arg3)

    fatal_hits: list[tuple[int, int]] = []
    pcs: list[int] = []

    def hook(emu, addr, size, _):
        if addr == FATAL_INSN_ADDR:
            pcs.append(addr)
        elif addr == FATAL_LOG_FN:
            fatal_hits.append((pcs[-1] if pcs else 0, emu.reg_read(A32.UC_ARM_REG_R2)))
            emu.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.emu_start(HSTYPE_START | 1, ret_addr, count=5000)
    if fatal_hits:
        return ("FATAL", fatal_hits[0][1])
    return ("OK", uc.reg_read(A32.UC_ARM_REG_R0))


def verify_arm32_unicorn(cp_bytes: bytes, design: dict) -> None:
    patches = [(int(p["ram_address"], 16), bytes.fromhex(p["new"])) for p in design["patches"]]

    # 1. Movie 4K (r0==1, r6 in {2,3}): stock=3 -> volatile=4 (even if 0x0199eeb0 is 0 or 3)
    for mode in (0x820, 0x830, 0x880, 0x890, 0x8C0, 0x8D0, 0x2820, 0x2830, 0x28C0, 0x28D0, 0x7E2):
        for hs in (2, 3):
            st = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=0)
            vol0 = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=0)
            vol3 = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=3)
            assert st == ("OK", 3)
            assert vol0 == ("OK", 4) and vol3 == ("OK", 4)

    # 2. Movie HD (r0==1, r6 not in {1,2,3}, e.g. 7): stays stock idx=3
    assert run_hstype_thumb(cp_bytes, [], 0x830, 7, 3, 0, 0) == ("OK", 3)
    assert run_hstype_thumb(cp_bytes, patches, 0x830, 7, 3, 0, 0) == ("OK", 3)
    assert run_hstype_thumb(cp_bytes, patches, 0x830, 7, 3, 0, 3) == ("OK", 3)

    # 3. Still modes (r0!=1): legacy k16=3 hits 0x004b5198 FATAL (0x4a0); volatile stays 100% stock!
    for mode in (0x5000, 0x5002, 0x5020, 0x5200, 0x5220, 0x5400, 0x8000, 0xC000, 0xC100):
        for hs in (2, 3):
            st = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=0)
            k16 = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=3)
            vol0 = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=0)
            vol3 = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=3)
            assert st == ("OK", 1)
            assert k16 == ("FATAL", 0x4A0), f"expected FATAL 0x4a0 on Still {mode:#x}, got {k16}"
            assert vol0 == ("OK", 1) and vol3 == ("OK", 1)
        for hs in (4, 5, 6, 7, 8, 12):
            st = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=0)
            vol = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=0)
            assert vol == st and vol[0] == "OK"

    # 4. S&Q HD 240 fps paths (0x0aa0, 0x0ae0, 0x0b20, 0x0bc0 -> 0x762414 returns r0==0 != 1):
    for mode in (0xAA0, 0xAE0, 0xB20, 0xBC0):
        for hs in (2, 3, 4, 7, 8):
            st = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=0)
            k16 = run_hstype_thumb(cp_bytes, [], mode, hs, 3, 0, camshadow_val=3)
            vol = run_hstype_thumb(cp_bytes, patches, mode, hs, 3, 0, camshadow_val=0)
            assert k16 == ("FATAL", 0x4A0), f"expected S&Q FATAL 0x4a0 on {mode:#x} hs={hs}"
            assert vol == st and vol[0] == "OK", f"S&Q regression on {mode:#x} hs={hs}: {st} vs {vol}"

    print(
        "[PASS] ARM32 Thumb-2 Unicorn: 22 Movie 4K cases -> idx=4 (4 scaler units), "
        "Movie HD -> stock idx=3, 72 Still + 20 S&Q HD 240fps cases -> 100% stock "
        "(0 FATALs vs 38 FATALs at 0x004b5198 under 0x0199eeb0=3)"
    )


def parse_a64_elf(so_bytes: bytes) -> dict:
    assert so_bytes[:4] == b"\x7fELF" and so_bytes[4] == 2 and so_bytes[5] == 1
    e_machine, = struct.unpack_from("<H", so_bytes, 18)
    assert e_machine == 183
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

    dyn = {}
    for off in range(dyn_off, dyn_off + dyn_size, 16):
        tag, val = struct.unpack_from("<qQ", so_bytes, off)
        if tag == 0:
            break
        dyn[tag] = val

    def va_to_off(va: int) -> int:
        for lv, lo, lfsz, _, _ in loads:
            if lv <= va < lv + lfsz:
                return lo + (va - lv)
        raise ValueError(f"VA {va:#x} not in PT_LOAD")

    strtab_off = va_to_off(dyn[DT_STRTAB])
    symtab_off = va_to_off(dyn[DT_SYMTAB])

    def sym_name(idx: int) -> str:
        st_name, = struct.unpack_from("<I", so_bytes, symtab_off + idx * 24)
        end = so_bytes.find(b"\x00", strtab_off + st_name)
        return so_bytes[strtab_off + st_name : end].decode("ascii")

    relas = []
    for tag_ptr, tag_sz in ((DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)):
        if tag_ptr in dyn and tag_sz in dyn:
            off = va_to_off(dyn[tag_ptr])
            for pos in range(off, off + dyn[tag_sz], dyn.get(DT_RELAENT, 24)):
                r_off, r_info, r_add = struct.unpack_from("<QqQ", so_bytes, pos)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))

    return {"loads": loads, "relas": relas, "sym_name": sym_name, "dyn": dyn}


def check_readcheck_contract(data: bytes, level: int) -> dict:
    text = data.decode("utf-8", "replace")
    lines = text.split("\n")
    head_re = re.match(rb"readcheck 1 level %d\neuid (\d+)\n" % level, data)
    done_re = re.search(rb"== done, bytes written before this line: (\d+)\n\Z", data)
    assert head_re, f"bad header for level {level}: {lines[:2]!r}"
    assert done_re, f"missing/malformed footer: {lines[-3:]!r}"
    assert int(done_re.group(1)) == done_re.start(1), "footer offset mismatch"
    pick = lambda s: next((ln for ln in lines if ln.startswith(s)), None)
    outcome = (
        "UNDO INCOMPLETE"
        if pick("!! UNDO INCOMPLETE") or pick("UNDO INCOMPLETE")
        else "DONE"
        if pick("DONE: ")
        else "NOTHING TO DO"
        if pick("NOTHING TO DO")
        else "NOT DONE"
        if pick("NOT DONE: ")
        else "UNKNOWN"
    )
    return {"bytes": len(data), "outcome": outcome, "text": text}


def run_a64_helper(
    so_bytes: bytes,
    cp_pages: dict[int, bytearray],
    *,
    existing_result: bytes | None = None,
    alloc_fail: bool = False,
    dma_fail_fn=None,
    read_corrupt_fn=None,
) -> tuple[bytes | None, dict[int, bytearray], list[tuple]]:
    info = parse_a64_elf(so_bytes)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 3 << 20)

    max_va = max(v + msz for v, _, _, msz, _ in info["loads"])
    uc.mem_map(ELF_BASE, ((max_va + 0xFFF) & ~0xFFF) + 0x2000)
    for vaddr, foff, filesz, _, _ in info["loads"]:
        if filesz:
            uc.mem_write(ELF_BASE + vaddr, so_bytes[foff : foff + filesz])

    uc.mem_map(STUB_BASE, 0x2000)
    ret_sentinel = STUB_BASE + 0x1000
    stubs = {
        "_Z9dmm_allocjPj": STUB_BASE + 0x100,
        "_Z8dmm_freej": STUB_BASE + 0x110,
        "sen_dma_transfer": STUB_BASE + 0x120,
    }
    for addr in list(stubs.values()) + [ret_sentinel]:
        uc.mem_write(addr, struct.pack("<I", 0xD4200000))

    for r_off, r_type, r_sym, r_add in info["relas"]:
        target_va = ELF_BASE + r_off
        if r_type == R_AARCH64_RELATIVE:
            uc.mem_write(target_va, struct.pack("<Q", ELF_BASE + r_add))
        elif r_type in (R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT):
            sname = info["sym_name"](r_sym)
            assert sname in stubs, f"unresolved symbol: {sname}"
            uc.mem_write(target_va, struct.pack("<Q", stubs[sname]))
        else:
            raise AssertionError(f"unsupported reloc {r_type}")

    init_va, init_sz = info["dyn"][DT_INIT_ARRAY], info["dyn"][DT_INIT_ARRAYSZ]
    ctor_addrs = [
        struct.unpack("<Q", uc.mem_read(ELF_BASE + init_va + i, 8))[0]
        for i in range(0, init_sz, 8)
    ]
    assert len(ctor_addrs) == 1

    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.reg_write(A64.UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)

    dmm_mapped_va = 0x50000000
    dmm_is_mapped = False
    files = {}
    if existing_result is not None:
        files[RESULT_PATH] = bytearray(existing_result)
    next_fd = 3
    open_fds: dict[int, str] = {}
    dma_log: list[tuple] = []

    def read_cstr(va: int) -> str:
        out = bytearray()
        while True:
            b = uc.mem_read(va + len(out), 1)[0]
            if b == 0:
                return out.decode("utf-8", "replace")
            out.append(b)

    def hook_intr(emu, intno, _):
        nonlocal next_fd, dmm_is_mapped
        pc = emu.reg_read(A64.UC_ARM64_REG_PC)
        if pc == ret_sentinel:
            emu.emu_stop()
            return
        if pc == stubs["_Z9dmm_allocjPj"]:
            sz = emu.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            h_ptr = emu.reg_read(A64.UC_ARM64_REG_X1)
            if alloc_fail or sz > DMM_BUF_PAGES * 4096:
                emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            else:
                emu.mem_write(h_ptr, struct.pack("<I", 0x1234))
                emu.reg_write(A64.UC_ARM64_REG_X0, DMM_PHYS_BASE)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return
        if pc == stubs["_Z8dmm_freej"]:
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return
        if pc == stubs["sen_dma_transfer"]:
            direction = emu.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF
            src = emu.reg_read(A64.UC_ARM64_REG_X1)
            dst = emu.reg_read(A64.UC_ARM64_REG_X2)
            sz = emu.reg_read(A64.UC_ARM64_REG_X3) & 0xFFFFFFFF
            assert 64 <= sz <= 4096 and (sz & 63) == 0
            dma_log.append((direction, src, dst, sz))
            seq = len(dma_log) - 1
            if dma_fail_fn and dma_fail_fn(seq, direction, src, dst, sz):
                emu.reg_write(A64.UC_ARM64_REG_X0, 1)
                emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
                return
            if direction == 0:
                assert dst == DMM_PHYS_BASE and (src & 63) == 0
                pg, off = src & ~0xFFF, src & 0xFFF
                chunk = bytearray(cp_pages[pg][off : off + sz])
                if read_corrupt_fn:
                    read_corrupt_fn(seq, src, chunk)
                emu.mem_write(dmm_mapped_va, bytes(chunk))
            elif direction == 1:
                assert src == DMM_PHYS_BASE and (dst & 63) == 0
                pg, off = dst & ~0xFFF, dst & 0xFFF
                cp_pages[pg][off : off + sz] = bytes(emu.mem_read(dmm_mapped_va, sz))
            else:
                raise AssertionError(f"bad DMA dir {direction}")
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
            emu.reg_write(A64.UC_ARM64_REG_PC, emu.reg_read(A64.UC_ARM64_REG_X30))
            return

        sc_num = emu.reg_read(A64.UC_ARM64_REG_X8)
        x0 = emu.reg_read(A64.UC_ARM64_REG_X0)
        x1 = emu.reg_read(A64.UC_ARM64_REG_X1)
        x2 = emu.reg_read(A64.UC_ARM64_REG_X2)
        x5 = emu.reg_read(A64.UC_ARM64_REG_X5)

        if sc_num == SC_OPENAT:
            path = read_cstr(x1)
            flags = x2
            if path == RESULT_PATH and (flags & 0x40) and (flags & 0x80) and path in files:
                emu.reg_write(A64.UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
            else:
                fd = next_fd
                next_fd += 1
                open_fds[fd] = path
                if path == RESULT_PATH:
                    files[path] = bytearray()
                emu.reg_write(A64.UC_ARM64_REG_X0, fd)
        elif sc_num == SC_WRITE:
            data = bytes(emu.mem_read(x1, x2))
            files[open_fds[x0]].extend(data)
            emu.reg_write(A64.UC_ARM64_REG_X0, len(data))
        elif sc_num == SC_CLOSE:
            open_fds.pop(x0, None)
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif sc_num == SC_GETEUID:
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif sc_num == SC_MMAP:
            assert x5 == DMM_PHYS_BASE
            if not dmm_is_mapped:
                emu.mem_map(dmm_mapped_va, ((x1 + 0xFFF) & ~0xFFF))
                dmm_is_mapped = True
            emu.reg_write(A64.UC_ARM64_REG_X0, dmm_mapped_va)
        elif sc_num == SC_MUNMAP:
            emu.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"unexpected syscall {sc_num}")

    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.reg_write(A64.UC_ARM64_REG_X30, ret_sentinel)
    uc.emu_start(ctor_addrs[0], ret_sentinel, count=5000000)
    assert uc.reg_read(A64.UC_ARM64_REG_PC) == ret_sentinel

    res = bytes(files[RESULT_PATH]) if RESULT_PATH in files else None
    return res, cp_pages, dma_log


def make_pages(standalone: dict, cp_bytes: bytes | None = None, combined_design: dict | None = None) -> dict[int, bytearray]:
    if cp_bytes is not None:
        code_pg = bytearray(cp_bytes[0x004B5000 - CP_BASE : 0x004B5000 - CP_BASE + 4096])
    else:
        code_pg = sparse_code_page_from_designs(standalone)[0x004B5000]
    pages = {
        0x004B5000: code_pg,
        0x0199E000: bytearray(4096),
        0x025B7000: bytearray(4096),
        0x025B9000: bytearray(4096),
    }
    if combined_design is not None:
        for s in combined_design["sites"]:
            if s["kind"] == "ram_table":
                a = int(s["ram_address"], 16)
                pages[a & ~0xFFF][a & 0xFFF : (a & 0xFFF) + 4] = bytes.fromhex(s["old"])
        for g in combined_design["guards"]:
            if g.get("kind") == "ram_guard":
                a = int(g["ram_address"], 16)
                b = bytes.fromhex(g["bytes"])
                pages[a & ~0xFFF][a & 0xFFF : (a & 0xFFF) + len(b)] = b
    return pages


def verify_arm64_helpers(standalone: dict, combined_design: dict, cp_bytes: bytes | None = None) -> None:
    so_apply = (HERE / "libJit_a6700_vol_hstype_apply.so").read_bytes()
    so_putback = (HERE / "libJit_a6700_vol_hstype_putback.so").read_bytes()
    so_og_apply = (HERE / "libJit_a6700_og57cp_vol_apply.so").read_bytes()
    so_og_putback = (HERE / "libJit_a6700_og57cp_vol_putback.so").read_bytes()
    for so in (so_apply, so_putback, so_og_apply, so_og_putback):
        assert len(so) <= 65520

    # Part A: standalone .text helpers (levels 41/42)
    pages = make_pages(standalone, cp_bytes)
    stock_code = bytes(pages[0x004B5000])
    res, pages, dmas = run_a64_helper(so_apply, pages)
    assert check_readcheck_contract(res, 41)["outcome"] == "DONE"
    assert pages[0x0199E000][0xEB0:0xEB4] == b"\x00\x00\x00\x00"
    assert pages[0x004B5000][0x15C:0x16C] == bytes.fromhex("01280ad1b21e012a98bf042100f005b8")
    assert not any(d[0] == 1 and (d[2] & ~0xFFF) == 0x0199E000 for d in dmas)

    res2, pages, dmas2 = run_a64_helper(so_apply, pages)
    assert check_readcheck_contract(res2, 41)["outcome"] == "NOTHING TO DO"
    assert not any(d[0] == 1 for d in dmas2)

    res3, pages, _ = run_a64_helper(so_putback, pages)
    assert check_readcheck_contract(res3, 42)["outcome"] == "DONE"
    assert bytes(pages[0x004B5000]) == stock_code

    res4, pages, dmas4 = run_a64_helper(so_putback, pages)
    assert check_readcheck_contract(res4, 42)["outcome"] == "NOTHING TO DO"
    assert not any(d[0] == 1 for d in dmas4)

    # Dirty 0x0199eeb0 refused
    bad_nv = make_pages(standalone, cp_bytes)
    bad_nv[0x0199E000][0xEB0:0xEB4] = bytes.fromhex("03000000")
    res_nv, _, dmas_nv = run_a64_helper(so_apply, bad_nv)
    assert check_readcheck_contract(res_nv, 41)["outcome"] == "NOT DONE"
    assert not any(d[0] == 1 for d in dmas_nv)

    # Bad code anchor refused
    bad_ca = make_pages(standalone, cp_bytes)
    bad_ca[0x004B5000][0x104] ^= 0xFF
    res_ca, _, dmas_ca = run_a64_helper(so_apply, bad_ca)
    assert check_readcheck_contract(res_ca, 41)["outcome"] == "NOT DONE"
    assert not any(d[0] == 1 for d in dmas_ca)

    # O_EXCL
    excl = make_pages(standalone, cp_bytes)
    res_ex, _, dmas_ex = run_a64_helper(so_apply, excl, existing_result=b"already")
    assert res_ex == b"already" and len(dmas_ex) == 0

    # DMA write failure & readback mismatch -> rollback restores bit-for-bit stock
    rb = make_pages(standalone, cp_bytes)
    res_wf, rb, _ = run_a64_helper(so_apply, rb, dma_fail_fn=lambda seq, d, src, dst, sz: d == 1 and seq == 5)
    assert check_readcheck_contract(res_wf, 41)["outcome"] == "NOT DONE"
    assert bytes(rb[0x004B5000]) == stock_code

    rb2 = make_pages(standalone, cp_bytes)
    res_rc, rb2, _ = run_a64_helper(
        so_apply, rb2, read_corrupt_fn=lambda seq, src, chunk: chunk.__setitem__(0x15C, 0xFF) if seq == 6 else None
    )
    assert check_readcheck_contract(res_rc, 41)["outcome"] == "NOT DONE"
    assert bytes(rb2[0x004B5000]) == stock_code

    # Part B: drop-in volatile og57cp helpers (levels 43/44)
    og_pages = make_pages(standalone, cp_bytes, combined_design)
    og_snap = {k: bytes(v) for k, v in og_pages.items()}
    res_og1, og_pages, dmas_og1 = run_a64_helper(so_og_apply, og_pages)
    assert check_readcheck_contract(res_og1, 43)["outcome"] == "DONE"
    # Confirm ZERO writes to 0x0199eeb0 (offset 0xeb0 in 0x0199e000, line 0x0199ee80)
    assert og_pages[0x0199E000][0xEB0:0xEB4] == b"\x00\x00\x00\x00"
    assert not any(d[0] == 1 and d[2] == 0x0199EE80 for d in dmas_og1)
    assert og_pages[0x004B5000][0x15C:0x16C] == bytes.fromhex("01280ad1b21e012a98bf042100f005b8")
    assert og_pages[0x0199E000][0xCC4:0xCCC] == bytes.fromhex("8016000f3f040000")
    assert og_pages[0x025B7000][0x1D8:0x1E0] == bytes.fromhex("3f040000b0925b02")

    # Idempotent og57cp apply
    res_og2, og_pages, dmas_og2 = run_a64_helper(so_og_apply, og_pages)
    assert check_readcheck_contract(res_og2, 43)["outcome"] == "NOTHING TO DO"
    assert not any(d[0] == 1 for d in dmas_og2)

    # Bit-for-bit putback
    res_og3, og_pages, _ = run_a64_helper(so_og_putback, og_pages)
    assert check_readcheck_contract(res_og3, 44)["outcome"] == "DONE"
    for pg, snap in og_snap.items():
        assert bytes(og_pages[pg]) == snap, f"og57cp putback mismatch on page {pg:#x}"

    # RAM guard refusal & rollback on RAM write failure
    bad_rg = make_pages(standalone, cp_bytes, combined_design)
    bad_rg[0x025B9000][0x2B0] = 0xAA
    res_rg, _, dmas_rg = run_a64_helper(so_og_apply, bad_rg)
    assert check_readcheck_contract(res_rg, 43)["outcome"] == "NOT DONE"
    assert not any(d[0] == 1 for d in dmas_rg)

    og_rb = make_pages(standalone, cp_bytes, combined_design)
    failed_once = []

    def fail_first_199ecc0(seq, d, src, dst, sz):
        if d == 1 and dst == 0x0199ECC0 and not failed_once:
            failed_once.append(seq)
            return True
        return False

    res_og_rb, og_rb, _ = run_a64_helper(
        so_og_apply, og_rb, dma_fail_fn=fail_first_199ecc0
    )
    assert check_readcheck_contract(res_og_rb, 43)["outcome"] == "NOT DONE"
    for pg, snap in og_snap.items():
        assert bytes(og_rb[pg]) == snap, f"og57cp rollback mismatch on page {pg:#x}"

    print(
        "[PASS] ARM64 .so Unicorn: 14/14 cases passed across standalone (L41/L42) & "
        "drop-in volatile og57cp (L43/L44) — bit-for-bit putback, 0x0199eeb0 untouched, guards & rollback verified"
    )


def verify_reproducibility() -> None:
    names = (
        "libJit_a6700_vol_hstype_apply.so",
        "libJit_a6700_vol_hstype_putback.so",
        "libJit_a6700_og57cp_vol_apply.so",
        "libJit_a6700_og57cp_vol_putback.so",
    )
    env = os.environ.copy()
    if "ZIG_PY" not in env and "ZIG" not in env:
        env["ZIG_PY"] = sys.executable
    with tempfile.TemporaryDirectory(prefix="a6700_vol_hstype_repro_") as tmp:
        b1 = Path(tmp) / "b1"
        b2 = Path(tmp) / "b2"
        subprocess.run(["sh", str(HERE / "build.sh"), str(b1)], check=True, env=env)
        subprocess.run(["sh", str(HERE / "build.sh"), str(b2)], check=True, env=env)
        for name in names:
            h_comm = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
            h1 = hashlib.sha256((b1 / name).read_bytes()).hexdigest()
            h2 = hashlib.sha256((b2 / name).read_bytes()).hexdigest()
            assert h_comm == h1 == h2, f"reproducibility mismatch for {name}: {h_comm} vs {h1} vs {h2}"
    print("[PASS] 2-build reproducibility: all 4 .so helpers match committed SHA-256 byte-for-byte")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", help="Path to A6700 2.00 cpapp-b.bin")
    ap.add_argument("--allow-missing-cpapp", action="store_true", help="Run metadata, ARM64 .so, and repro checks if cpapp-b.bin is absent")
    args = ap.parse_args()

    standalone = json.loads((HERE / "volatile_hstype_a6700_200.json").read_text(encoding="utf-8"))
    combined = json.loads((HERE / "og57cp_volatile_a6700_v1.json").read_text(encoding="utf-8"))
    verify_design_metadata(standalone, combined)

    cp_path = find_cpapp(args.cpapp)
    cp_bytes = cp_path.read_bytes() if cp_path is not None else None
    if cp_bytes is None:
        if not args.allow_missing_cpapp:
            raise FileNotFoundError("cpapp-b.bin not found; pass --cpapp <path> or set A6700_FW_DIR/SONY_FW_DIR")
        print("[INFO] cpapp-b.bin not on disk; skipping ARM32 Thumb-2 firmware emulation")
    else:
        verify_firmware_and_designs(cp_bytes, standalone, combined)
        verify_arm32_unicorn(cp_bytes, standalone)

    verify_arm64_helpers(standalone, combined, cp_bytes)
    verify_reproducibility()
    return 0


if __name__ == "__main__":
    sys.exit(main())
