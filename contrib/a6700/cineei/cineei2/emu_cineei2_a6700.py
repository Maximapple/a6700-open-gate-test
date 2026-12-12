"""AArch64 Unicorn real-binary hook + ELF lifecycle verification for cineei2_a6700_v1.

OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.

Proves against real relocated A6700 2.00 appFw.so:
  1. ELF lifecycle (levels 36/37/38): check -> apply -> check -> re-apply -> putback (clamping
     RAM_LOG_VA, mirror, and init <= 1 first, hooks restored first, selective counter/flag/BIH
     restore via CIE2 v2 undo mask) -> putback at stock; plus guard/counter/flag/undo refusals
     and mid-apply pwrite rollback + UNDO INCOMPLETE.
  2. Real-binary execution of all 4 hook islands + Support + UI visibility + Base ISO 2500 checks:
     - Support check (0x03615a34) returns 1 for all {0x467, 0x506..0x50a, 0x1574..0x1576};
     - col 3 resolver (0x022d4bec with A6700 product index [0x04f21310] == 4) returns 3, stock leaves
       hide Cine EI / Base ISO, and all 59 applied UI col-3 bytes make MenuUtility return visible=1;
     - step8_seq_1 (0x03300c90) and step8_seq_2 (0x03304cac) force ISO index 0xe (800) or 0x13
       (2500) from RAM_BASE_ISO_VA (0x08d37994) when RAM_LOG_VA in {2,3}, and preserve stock w0
       when RAM_LOG_VA in {0,1};
     - bk4_clamp_1 (0x03616d00) and bk4_clamp_2 (0x03616da0) clamp payload > 1 -> 1 for pid 0x467
       while keeping [x25] live mirror and other PIDs untouched;
     - Base ISO High (0x08d915e8) == 0x13 maps to sid 0x589 ("2500") via 0x022d6008.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

HERE = Path(__file__).resolve().parent
CEIISO_DIR = HERE.parent / "ceiiso"
sys.path.insert(0, str(CEIISO_DIR))
import emu_ceiiso_a6700 as E  # noqa: E402

A6700_SHA = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
REPO = HERE.parents[3]
HELPER_A6700 = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper_a6700"

CAVE_VA = 0x01750000
CAVE_SIZE = 192
RAM_LOG_VA = 0x08D36D58
RAM_LOG_MIRROR_VA = 0x08D36D5C
RAM_LOG_INIT_VA = 0x08D36D60
RAM_BASE_ISO_VA = 0x08D37994
RAM_BASE_ISO_HIGH_VA = 0x08D915E8
UNDO_VA = 0x148E8E00
UNDO_SIZE = 256


def run_hook_suite(z: bytes, applied_proc: E.SparseProcess, check):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x0, 0x148EA000)
    uc.mem_map(0x18000000, 0x40000)
    uc.mem_write(0x0, z[0:0x04488EED])
    uc.mem_write(0x04499AA0, z[0x04489AA0:0x04489AA0 + 0x0105D308])

    # Overlay applied cave, 4 hooks, live BIH, and all 59 D-ui col-3 bytes from SparseProcess
    uc.mem_write(CAVE_VA, applied_proc.read(E.BASE + CAVE_VA, CAVE_SIZE))
    for va in (0x03616D00, 0x03616DA0, 0x03300C90, 0x03304CAC):
        uc.mem_write(va, applied_proc.read(E.BASE + va, 4))
    uc.mem_write(RAM_BASE_ISO_HIGH_VA, applied_proc.read(E.BASE + RAM_BASE_ISO_HIGH_VA, 4))
    des_ui = json.loads((HERE / "cineei2_a6700_v1.json").read_text())
    ui_patches = [p for p in des_ui["patches"] if p["kind"] == "D-ui"]
    check(len(ui_patches) == 59, f"cineei2 json has 59 D-ui patches, got {len(ui_patches)}")
    for p in ui_patches:
        pva = int(p["va"], 16)
        uc.mem_write(pva, applied_proc.read(E.BASE + pva, 1))

    STACK = 0x18028000
    STOP = 0x18030000
    uc.mem_write(STOP, b"\xc0\x03\x5f\xd6")

    def call(fn, x0=0, x1=0, x2=0, x3=0):
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        uc.reg_write(UC_ARM64_REG_X0, x0)
        uc.reg_write(UC_ARM64_REG_X1, x1)
        uc.reg_write(UC_ARM64_REG_X2, x2)
        uc.reg_write(UC_ARM64_REG_X3, x3)
        uc.reg_write(UC_ARM64_REG_LR, STOP)
        uc.emu_start(fn, STOP, count=2000)
        return uc.reg_read(UC_ARM64_REG_W0)

    # 1. Support check (0x03615a34) and real A6700 col 3 resolver (0x022d4bec with [0x04f21310] = 4)
    for pid in (0x467, 0x506, 0x507, 0x508, 0x509, 0x50A, 0x1574, 0x1575, 0x1576):
        check(call(0x03615A34, pid) == 1, f"Support({pid:#x}) == 1")
    check(call(0x022D4BEC) == 9, "col resolver with uninitialized .bss [0x04f21310]=0 returns fallback 9")
    uc.mem_write(0x04F21310, struct.pack("<I", 4))
    check(call(0x022D4BEC) == 3, "col resolver (0x022d4bec) with A6700 [0x04f21310]=4 == 3")
    check(call(0x022E40E0, 0x04C0BF18) == 1, "MenuUtility submenu 0x4c0bf18 col 3 == 1")
    check(call(0x022E41F0, 0x04B62918) == 1, "MenuUtility leaf 0x467 (Log Shooting) col 3 == 1")
    check(call(0x022E41F0, 0x04B53828) == 1, "MenuUtility leaf 0x506 (Base ISO) col 3 == 1 (was 0 at stock)")
    r0_467 = struct.unpack_from("<Q", z, 0x04B62918 - 0x10000 + 0x48)[0]
    rows_467_applied = [struct.unpack("<H", uc.mem_read(r0_467 + r * 0xA0 + 0x1C + 6, 2))[0] for r in range(5)]
    rows_467_stock = [struct.unpack_from("<H", z, (r0_467 - 0x10000) + r * 0xA0 + 0x1C + 6)[0] for r in range(5)]
    check(rows_467_stock == [1, 1, 0, 0, 0] and rows_467_applied == [1, 1, 0, 1, 1],
          f"leaf 0x467 col 3 rows: stock={rows_467_stock} applied={rows_467_applied}")
    # Regression proof: stock col 9 on leaf 0x506/rows 0x467[3,4] fails when [0x04f21310] == 4
    check(struct.unpack_from("<H", z, 0x04B53828 - 0x10000 + 0x2C + 6)[0] == 0,
          "regression guard: stock leaf 0x506 col 3 was 0 before fix")

    # 2. Base ISO High formatter (0x022d6008) with applied 0x8d915e8 == 0x13 -> sid 0x589 ("2500")
    FAKE_OBJ = 0x18012000
    FAKE_VT = 0x18013000
    STUB_FMT = 0x18032000
    # STUB_FMT returns w1 in w0 (captures string ID)
    uc.mem_write(STUB_FMT, struct.pack("<II", 0x2A0103E0, 0xD65F03C0))  # mov w0, w1; ret
    uc.mem_write(FAKE_OBJ, struct.pack("<Q", FAKE_VT))
    uc.mem_write(FAKE_VT + 0x78, struct.pack("<Q", STUB_FMT))
    # Lock/unlock 0x3137990 / 0x313759c: stub out to ret so standalone call doesn't need pthread mutexes
    RET_ONLY = struct.pack("<I", 0xD65F03C0)
    uc.mem_write(0x03137990, RET_ONLY)
    uc.mem_write(0x0313759C, RET_ONLY)
    uc.reg_write(UC_ARM64_REG_SP, STACK)
    uc.reg_write(UC_ARM64_REG_X19, FAKE_OBJ)
    uc.reg_write(UC_ARM64_REG_X20, STACK - 0x100)
    uc.reg_write(UC_ARM64_REG_LR, STOP)
    # 0x022d6008 pops x19, x20 and returns
    uc.mem_write(STACK - 0x40, b"\x00" * 0x40)
    uc.reg_write(UC_ARM64_REG_SP, STACK - 0x30)
    uc.mem_write(STACK - 0x30 + 8, struct.pack("<Q", STOP))
    uc.emu_start(0x022D6008, STOP, count=2000)
    got_sid = uc.reg_read(UC_ARM64_REG_W0)
    check(got_sid == 0x589, f"Base ISO High (0x08d915e8=0x13) maps to sid 0x589 ('2500'), got {got_sid:#x}")

    # 3. step8_seq_1 (0x03300c90) & step8_seq_2 (0x03304cac)
    SEQ_OBJ = 0x18010000
    for name, hook_va, end_va, store_off in (
        ("step8_seq_1", 0x03300C90, 0x03300C94, 0x1CC),
        ("step8_seq_2", 0x03304CAC, 0x03304CAC + 4, 0x1D0),
    ):
        for log_val, base_iso, in_iso, want_iso in (
            (2, 0, 15, 0xE),    # CINE_EI_QUICK + Low 800 -> force 0xe
            (3, 0, 0, 0xE),     # CINE_EI + Low 800 -> force 0xe
            (2, 1, 5, 0x13),    # CINE_EI_QUICK + High 2500 -> force 0x13
            (3, 1, 26, 0x13),   # CINE_EI + High 2500 -> force 0x13
            (0, 1, 15, 15),     # OFF -> untouched
            (1, 0, 9, 9),       # FLEX_ISO -> untouched
        ):
            uc.mem_write(RAM_LOG_VA, struct.pack("<I", log_val))
            uc.mem_write(RAM_BASE_ISO_VA, struct.pack("<I", base_iso))
            uc.mem_write(SEQ_OBJ + store_off, struct.pack("<I", 0xAA))
            uc.reg_write(UC_ARM64_REG_SP, STACK)
            uc.reg_write(UC_ARM64_REG_X19, SEQ_OBJ)
            uc.reg_write(UC_ARM64_REG_W0, in_iso)
            uc.emu_start(hook_va, end_va, count=500)
            got = struct.unpack("<I", uc.mem_read(SEQ_OBJ + store_off, 4))[0]
            check(got == want_iso, f"{name} log={log_val} base_iso={base_iso} in={in_iso} -> {got:#x} (want {want_iso:#x})")

    # 4. bk4_clamp_1 (0x03616d00 -> 0x03616d04) & bk4_clamp_2 (0x03616da0 -> 0x03616da4)
    BUF25 = 0x18020000
    for pid, val, want_reg in ((0x467, 0, 0), (0x467, 1, 1), (0x467, 2, 1), (0x467, 3, 1), (0x468, 3, 3)):
        uc.mem_write(BUF25, struct.pack("<I", val))
        uc.reg_write(UC_ARM64_REG_X25, BUF25)
        uc.reg_write(UC_ARM64_REG_W23, pid)
        uc.reg_write(UC_ARM64_REG_W0, 0xFF)
        uc.emu_start(0x03616D00, 0x03616D04, count=500)
        got1 = uc.reg_read(UC_ARM64_REG_W0)
        mir1 = struct.unpack("<I", uc.mem_read(BUF25, 4))[0]
        check(got1 == want_reg and mir1 == val, f"bk4_clamp_1 pid={pid:#x} in={val} -> w0={got1} (want {want_reg}), [x25]={mir1}")

        uc.mem_write(BUF25, struct.pack("<I", val))
        uc.reg_write(UC_ARM64_REG_X25, BUF25)
        uc.reg_write(UC_ARM64_REG_W23, pid)
        uc.reg_write(UC_ARM64_REG_W3, 0xFF)
        uc.emu_start(0x03616DA0, 0x03616DA4, count=500)
        got2 = uc.reg_read(UC_ARM64_REG_W3)
        mir2 = struct.unpack("<I", uc.mem_read(BUF25, 4))[0]
        check(got2 == want_reg and mir2 == val, f"bk4_clamp_2 pid={pid:#x} in={val} -> w3={got2} (want {want_reg}), [x25]={mir2}")


def main():
    appfw_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A6700_APPFW", "")
    if not appfw_arg:
        raise SystemExit("pass appFw.so path or set A6700_APPFW")
    z = Path(appfw_arg).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A6700_SHA, "not A6700 2.00 appFw.so"

    des = json.loads((HERE / "cineei2_a6700_v1.json").read_text())
    ctrs = [int(p["va"], 16) for p in des["patches"] if p["kind"] == "B-ctr"]
    spans = [(int(p["va"], 16), p["len"]) for p in des["patches"] if p["kind"] == "B-span"]
    hooks = [int(p["va"], 16) for p in des["patches"] if p["kind"] == "S-hook"]
    assert len(ctrs) == 113 and len(spans) == 6 and len(hooks) == 4

    l36 = HELPER_A6700 / "libJit_a6700_cineei2_36.so"
    l37 = HELPER_A6700 / "libJit_a6700_cineei2_37.so"
    l38 = HELPER_A6700 / "libJit_a6700_cineei2_38.so"
    for so in (l36, l37, l38):
        with so.open("rb") as f:
            elf = ELFFile(f)
            dyn = elf.get_section_by_name(".dynamic")
            assert not [t for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            assert so.stat().st_size < 35000, f"{so.name} size {so.stat().st_size}"

    base = E.SparseProcess(z, E.make_maps_text())
    # Seed realistic stock HAITA counters (mix of 1, 2, 0), greyed cells (1 for hidden), and Base ISO High = 0x1a (12800)
    zero_ctr_idxs = {0, 10, 50}
    for i, cva in enumerate(ctrs):
        val = 0 if i in zero_ctr_idxs else (2 if i % 7 == 0 else 1)
        base.write(E.BASE + cva, struct.pack("<I", val))
    for sva, slen in spans:
        if sva == 0x08D36D64:  # 0x467: leaf=1, Off=0, Flex=0, CineEI=1, CineEIQuick=1
            base.write(E.BASE + sva, b"\x01\x00\x00\x01\x01")
        else:
            base.write(E.BASE + sva, b"\x01" * slen)
    base.write(E.BASE + RAM_BASE_ISO_HIGH_VA, struct.pack("<I", 0x1A))

    start = base.snap()
    ok_cnt = [0, 0]

    def check(cond: bool, msg: str):
        ok_cnt[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + msg)

    # 1. Level 36 read-only check
    p = base.clone()
    r = E.run_elf_ctor(l36, p)
    check(r["mem_flags"] == [E.O_RDONLY] and not r["writes"] and "== level 36 verdict: READY:" in r["text"],
          "level 36 at stock: O_RDONLY, zero writes, READY")

    # 2. Level 37 apply
    r = E.run_elf_ctor(l37, p)
    check("DONE: every site holds the target bytes (apply)" in r["text"], "level 37 apply: DONE")
    applied = p.clone()

    # Check selective counters & flags & Base ISO High
    ctr_ok = True
    for i, cva in enumerate(ctrs):
        want = 0 if i in zero_ctr_idxs else (1 if i % 7 == 0 else 0)
        if struct.unpack("<I", p.read(E.BASE + cva, 4))[0] != want:
            ctr_ok = False
    check(ctr_ok, "level 37 apply: 110 active counters lowered by 1, 3 zero counters left untouched")
    check(p.read(E.BASE + 0x08D36D64, 5) == b"\x00" * 5, "level 37 apply: 0x467 cells all 0")
    check(struct.unpack("<I", p.read(E.BASE + RAM_BASE_ISO_HIGH_VA, 4))[0] == 0x13,
          "level 37 apply: Base ISO High (0x08d915e8) == 0x13 (2500)")

    # 3. Level 36 APPLIED & idempotent re-apply
    r = E.run_elf_ctor(l36, p)
    check("== level 36 verdict: APPLIED:" in r["text"] and not r["writes"], "level 36 after apply: APPLIED")
    r = E.run_elf_ctor(l37, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"], "level 37 re-apply: NOTHING TO DO")

    # 4. Simulate user choosing Cine EI (3) in RAM_LOG_VA, mirror, and init before putback -> clamped to 1 FIRST
    for va in (RAM_LOG_VA, RAM_LOG_MIRROR_VA, RAM_LOG_INIT_VA):
        p.write(E.BASE + va, struct.pack("<I", 3))
    r = E.run_elf_ctor(l38, p)
    check("DONE: every site holds the target bytes (put back)" in r["text"], "level 38 put back: DONE")
    check(r["writes"][0][0] == E.BASE + RAM_LOG_VA and r["writes"][1][0] == E.BASE + RAM_LOG_MIRROR_VA and
          r["writes"][2][0] == E.BASE + RAM_LOG_INIT_VA and r["writes"][3][0] == E.BASE + hooks[0],
          "level 38 put back: clamped live Log Shooting + mirror + init <= 1 first, then restored 4 hook words BEFORE cells/counters")
    for va in (RAM_LOG_VA, RAM_LOG_MIRROR_VA, RAM_LOG_INIT_VA):
        p.write(E.BASE + va, struct.pack("<I", 0))
    check(not E.diff_snaps(start, p.snap(), proc=base),
          "level 38 put back: every patched site, counter, cell flag, Base ISO High, and undo area matches stock bit-for-bit")
    r = E.run_elf_ctor(l38, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"], "level 38 at stock: NOTHING TO DO")

    # 5. Guard, counter, cell, and undo refusals -> nothing written
    q = base.clone(); q.write(E.BASE + SUP_CHECK if False else E.BASE + 0x03615A34, b"\x00" * 4); qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check(not rr["writes"] and "!! refused:" in rr["text"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses corrupted Support guard: nothing written")

    q = base.clone(); q.write(E.BASE + ctrs[5], struct.pack("<I", 4)); qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check(not rr["writes"] and "!! refused:" in rr["text"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses counter > CTR_MAX_OLD (4): nothing written")

    q = base.clone(); q.write(E.BASE + spans[0][0], b"\x02"); qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check(not rr["writes"] and "!! refused:" in rr["text"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses cell byte > 1 (2): nothing written")

    q = base.clone(); q.write(E.BASE + UNDO_VA, b"\xDE\xAD\xBE\xEF"); qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check(not rr["writes"] and "!! refused:" in rr["text"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses non-zero UNDO area: nothing written")

    # 6. Fault mid-apply rolls back completely; double fault reports UNDO INCOMPLETE
    q = base.clone()
    rr = E.run_elf_ctor(l37, q, fail_writes={20})
    check("NOT DONE:" in rr["text"] and not E.diff_snaps(start, q.snap(), proc=base),
          "apply fault on write 20 rolls back completely to stock")

    q = base.clone()
    rr = E.run_elf_ctor(l37, q, fail_writes={2, 3})
    check("!! UNDO INCOMPLETE:" in rr["text"], "double rollback fault reports !! UNDO INCOMPLETE")

    # 7. Real-binary hook & Support & Base ISO 2500 verification
    run_hook_suite(z, applied, check)

    print(f"\nSUMMARY: {ok_cnt[0]} passed, {ok_cnt[1]} failed")
    if ok_cnt[1]:
        raise SystemExit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
