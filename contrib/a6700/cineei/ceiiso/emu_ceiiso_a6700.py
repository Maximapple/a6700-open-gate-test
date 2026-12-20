"""AArch64 Unicorn ELF lifecycle + refusal + rollback harness for ceiiso_a6700_v1.

OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.

Loads the compiled helper_a6700 shared libraries (levels 36/37/38) into Unicorn, executes
their ELF constructors against a relocated in-memory image of A6700 2.00 appFw.so,
and proves:
  * level 36 opens /proc/self/mem read-only, verifies 8 guards + empty A6700 tbl[6] slot -> READY;
  * level 37 writes 8 bytes at 0x051bff68 = live LAX pointer (base + 0x04585258), verified;
  * level 36 -> APPLIED; level 37 again -> NOTHING TO DO; level 38 -> puts back bit-for-bit;
  * level 38 at stock -> NOTHING TO DO;
  * refusals write nothing (64 single-byte guard corruptions + bad slot values + bad maps +
    unopenable /proc/self/mem + pre-existing result file);
  * pwrite failure & unseen write trigger full rollback ("NOT DONE ... put back"),
    and failed rollback reports "!! UNDO INCOMPLETE".
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

A6700_SHA = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
REPO = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
HELPER_A6700 = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper_a6700"

BASE = 0x7F60000000
LIB_BASE = 0x7F90000000
STACK_TOP = 0x7FA0000000
STOP_LR = 0x7F9FF00000

DST_VA = 0x051BFF68
SRC_VA = 0x051BFF40
SRC_ADD = 0x04585258
ALT_ADD = 0x04589848

AT_FDCWD = -100
NR_OPENAT = 56
NR_CLOSE = 57
NR_READ = 63
NR_WRITE = 64
NR_PREAD64 = 67
NR_PWRITE64 = 68
NR_PRCTL = 167
NR_GETEUID = 175
O_RDONLY = 0
O_RDWR = 2
O_CREAT = 0x40
O_EXCL = 0x80
RESULT_PATH = "/tmp_wbshd/readcheck_result.txt"
MAPS_PATH = "/proc/self/maps"
MEM_PATH = "/proc/self/mem"


class SparseProcess:
    """Simulated appFw.so memory backed by sparse 4KB pages over file + relocations."""

    PAGE = 4096

    def __init__(self, fw_bytes: bytes, maps_text: str):
        self.fw = fw_bytes
        self.maps_text = maps_text
        self.pages: dict[int, bytearray] = {}
        self.segs = self._parse_segs(fw_bytes)
        self._apply_relocs(fw_bytes)

    @staticmethod
    def _parse_segs(z: bytes):
        phoff = struct.unpack_from("<Q", z, 0x20)[0]
        es, n = struct.unpack_from("<HH", z, 0x36)
        out = []
        for i in range(n):
            t, fl, off, va, _pa, fsz, msz, _al = struct.unpack_from("<IIQQQQQQ", z, phoff + i * es)
            if t == 1:
                out.append((off, va, fsz, msz, fl))
        return out

    def _apply_relocs(self, z: bytes):
        shoff = struct.unpack_from("<Q", z, 0x28)[0]
        es, n, si = struct.unpack_from("<HHH", z, 0x3A)
        secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
        shstr = secs[si][4]

        def nm(s):
            end = z.find(b"\x00", shstr + s, shstr + s + 128)
            return z[shstr + s:end].decode()

        rd = [s for s in secs if nm(s[0]) == ".rela.dyn"][0]
        for k in range(rd[5] // 24):
            off, info, add = struct.unpack_from("<QQq", z, rd[4] + 24 * k)
            if (info & 0xFFFFFFFF) == 1027:
                self.write(BASE + off, struct.pack("<Q", BASE + add))

    def raw_page(self, pa: int) -> bytes:
        va = pa - BASE
        for off, sva, fsz, msz, _fl in self.segs:
            end_va = (sva + msz + self.PAGE - 1) & ~(self.PAGE - 1)
            if sva <= va + self.PAGE - 1 and va < end_va:
                buf = bytearray(self.PAGE)
                lo_va = max(va, sva)
                hi_va = min(va + self.PAGE, sva + fsz)
                if hi_va > lo_va:
                    fo = off + (lo_va - sva)
                    buf[lo_va - va:hi_va - va] = self.fw[fo:fo + (hi_va - lo_va)]
                return bytes(buf)
        return bytes(self.PAGE)

    def _get_page(self, pa: int) -> bytearray | None:
        if pa in self.pages:
            return self.pages[pa]
        va = pa - BASE
        for off, sva, fsz, msz, _fl in self.segs:
            end_va = (sva + msz + self.PAGE - 1) & ~(self.PAGE - 1)
            if sva <= va + self.PAGE - 1 and va < end_va:
                buf = bytearray(self.PAGE)
                lo_va = max(va, sva)
                hi_va = min(va + self.PAGE, sva + fsz)
                if hi_va > lo_va:
                    fo = off + (lo_va - sva)
                    buf[lo_va - va:hi_va - va] = self.fw[fo:fo + (hi_va - lo_va)]
                self.pages[pa] = buf
                return buf
        return None

    def read(self, addr: int, n: int) -> bytes | None:
        out = bytearray()
        cur = 0
        while cur < n:
            a = addr + cur
            pa = a & ~(self.PAGE - 1)
            po = a & (self.PAGE - 1)
            take = min(n - cur, self.PAGE - po)
            pg = self._get_page(pa)
            if pg is None:
                return None
            out.extend(pg[po:po + take])
            cur += take
        return bytes(out)

    def write(self, addr: int, data: bytes) -> bool:
        cur = 0
        while cur < len(data):
            a = addr + cur
            pa = a & ~(self.PAGE - 1)
            po = a & (self.PAGE - 1)
            take = min(len(data) - cur, self.PAGE - po)
            pg = self._get_page(pa)
            if pg is None:
                return False
            pg[po:po + take] = data[cur:cur + take]
            cur += take
        return True

    def clone(self) -> "SparseProcess":
        c = SparseProcess.__new__(SparseProcess)
        c.fw = self.fw
        c.maps_text = self.maps_text
        c.segs = self.segs
        c.pages = {pa: bytearray(buf) for pa, buf in self.pages.items()}
        return c

    def snap(self) -> dict[int, bytes]:
        return {pa: bytes(buf) for pa, buf in self.pages.items()}


def diff_snaps(a: dict[int, bytes], b: dict[int, bytes], proc: SparseProcess | None = None) -> set[int]:
    out = set()
    for pa in set(a) | set(b):
        x, y = a.get(pa), b.get(pa)
        if x != y:
            default_pg = proc.raw_page(pa) if proc is not None else bytes(SparseProcess.PAGE)
            bx = x if x is not None else default_pg
            by = y if y is not None else default_pg
            for k in range(SparseProcess.PAGE):
                if bx[k] != by[k]:
                    out.add(pa + k)
    return out


def run_elf_ctor(
    so_path: Path,
    proc: SparseProcess,
    *,
    fail_writes: set[int] = (),
    unseen_writes: set[int] = (),
    mem_open_fail: bool = False,
    preexisting_result: bytes | None = None,
    override_maps: str | None = None,
):
    """Load an AArch64 shared library ELF in Unicorn and run its DT_INIT_ARRAY constructors."""
    raw = so_path.read_bytes()
    with so_path.open("rb") as f:
        elf = ELFFile(f)
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.mem_map(LIB_BASE, 0x100000)
        uc.mem_map(STACK_TOP - 0x40000, 0x40000)
        uc.mem_map(STOP_LR, 0x1000)
        uc.mem_write(STOP_LR, b"\x00\x00\x20\xd4")

        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                va = LIB_BASE + seg["p_vaddr"]
                fo = seg["p_offset"]
                fs = seg["p_filesz"]
                if fs:
                    uc.mem_write(va, raw[fo:fo + fs])

        rela = elf.get_section_by_name(".rela.dyn")
        if rela is not None:
            for r in rela.iter_relocations():
                if r["r_info_type"] == 1027:
                    uc.mem_write(LIB_BASE + r["r_offset"], struct.pack("<Q", LIB_BASE + r["r_addend"]))

        init_arr = elf.get_section_by_name(".init_array")
        ctors = []
        for off in range(0, init_arr.header["sh_size"], 8):
            ptr = struct.unpack("<Q", uc.mem_read(LIB_BASE + init_arr.header["sh_addr"] + off, 8))[0]
            if ptr:
                ctors.append(ptr)

    maps_bytes = (override_maps if override_maps is not None else proc.maps_text).encode()
    files: dict[int, dict] = {}
    next_fd = 10
    result_buf = bytearray(preexisting_result) if preexisting_result is not None else None
    mem_open_flags: list[int] = []
    writes: list[tuple[int, int, bytes]] = []
    write_call_idx = 0

    def read_cstr(addr: int) -> str:
        out = bytearray()
        for k in range(512):
            b = uc.mem_read(addr + k, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("utf8", "replace")

    def hook_svc(uc_obj, intno, _user_data):
        nonlocal next_fd, result_buf, write_call_idx
        if intno != 2:
            uc_obj.emu_stop()
            return
        nr = uc_obj.reg_read(UC_ARM64_REG_X8)
        a0 = uc_obj.reg_read(UC_ARM64_REG_X0)
        a1 = uc_obj.reg_read(UC_ARM64_REG_X1)
        a2 = uc_obj.reg_read(UC_ARM64_REG_X2)
        a3 = uc_obj.reg_read(UC_ARM64_REG_X3)

        if nr == NR_GETEUID or nr == NR_PRCTL:
            uc_obj.reg_write(UC_ARM64_REG_X0, 0)
            return
        if nr == NR_OPENAT:
            path = read_cstr(a1)
            flags = a2
            if path == RESULT_PATH:
                if (flags & O_CREAT) and (flags & O_EXCL) and result_buf is not None:
                    uc_obj.reg_write(UC_ARM64_REG_X0, (-17) & 0xFFFFFFFFFFFFFFFF)
                    return
                result_buf = bytearray()
                fd = next_fd
                next_fd += 1
                files[fd] = {"kind": "result", "pos": 0, "flags": flags}
                uc_obj.reg_write(UC_ARM64_REG_X0, fd)
                return
            if path == MAPS_PATH:
                fd = next_fd
                next_fd += 1
                files[fd] = {"kind": "maps", "pos": 0, "data": maps_bytes}
                uc_obj.reg_write(UC_ARM64_REG_X0, fd)
                return
            if path == MEM_PATH:
                if mem_open_fail:
                    uc_obj.reg_write(UC_ARM64_REG_X0, (-13) & 0xFFFFFFFFFFFFFFFF)
                    return
                mem_open_flags.append(flags)
                fd = next_fd
                next_fd += 1
                files[fd] = {"kind": "mem", "flags": flags}
                uc_obj.reg_write(UC_ARM64_REG_X0, fd)
                return
            uc_obj.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
            return
        if nr == NR_CLOSE:
            files.pop(a0, None)
            uc_obj.reg_write(UC_ARM64_REG_X0, 0)
            return
        if nr == NR_READ:
            st = files.get(a0)
            if not st or st["kind"] != "maps":
                uc_obj.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            pos = st["pos"]
            chunk = st["data"][pos:pos + a2]
            if chunk:
                uc_obj.mem_write(a1, chunk)
                st["pos"] += len(chunk)
            uc_obj.reg_write(UC_ARM64_REG_X0, len(chunk))
            return
        if nr == NR_WRITE:
            st = files.get(a0)
            if not st or st["kind"] != "result":
                uc_obj.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            chunk = bytes(uc_obj.mem_read(a1, a2))
            result_buf.extend(chunk)
            uc_obj.reg_write(UC_ARM64_REG_X0, len(chunk))
            return
        if nr == NR_PREAD64:
            st = files.get(a0)
            if not st or st["kind"] != "mem":
                uc_obj.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            got = proc.read(a3, a2)
            if got is None:
                uc_obj.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
                return
            uc_obj.mem_write(a1, got)
            uc_obj.reg_write(UC_ARM64_REG_X0, len(got))
            return
        if nr == NR_PWRITE64:
            st = files.get(a0)
            if not st or st["kind"] != "mem" or st["flags"] == O_RDONLY:
                uc_obj.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            write_call_idx += 1
            payload = bytes(uc_obj.mem_read(a1, a2))
            if write_call_idx in fail_writes:
                uc_obj.reg_write(UC_ARM64_REG_X0, (-5) & 0xFFFFFFFFFFFFFFFF)
                return
            writes.append((a3, a2, payload))
            if write_call_idx in unseen_writes:
                uc_obj.reg_write(UC_ARM64_REG_X0, a2)
                return
            if not proc.write(a3, payload):
                uc_obj.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
                return
            uc_obj.reg_write(UC_ARM64_REG_X0, a2)
            return
        raise AssertionError(f"unexpected syscall {nr}")

    uc.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in ctors:
        uc.reg_write(UC_ARM64_REG_SP, STACK_TOP - 16)
        uc.reg_write(UC_ARM64_REG_LR, STOP_LR)
        uc.emu_start(fn, STOP_LR, count=2_000_000)

    return {
        "text": result_buf.decode("utf8", "replace") if result_buf is not None else None,
        "writes": writes,
        "mem_flags": mem_open_flags,
    }


def make_maps_text() -> str:
    return (
        f"{BASE:x}-{BASE + 0x4489000:x} r-xp 00000000 b3:0f 1234 /lib/appFw.so\n"
        f"{BASE + 0x4499000:x}-{BASE + 0x54f7000:x} rw-p 04489000 b3:0f 1234 /lib/appFw.so\n"
        f"{BASE + 0x54f7000:x}-{BASE + 0x148e9000:x} rw-p 00000000 00:00 0 \n"
    )


def main():
    appfw_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A6700_APPFW", "")
    if not appfw_arg:
        raise SystemExit("pass appFw.so path or set A6700_APPFW")
    z = Path(appfw_arg).read_bytes()
    assert hashlib.sha256(z).hexdigest() == A6700_SHA, "not A6700 2.00 appFw.so"

    l36 = HELPER_A6700 / "libJit_a6700_ceiiso_36.so"
    l37 = HELPER_A6700 / "libJit_a6700_ceiiso_37.so"
    l38 = HELPER_A6700 / "libJit_a6700_ceiiso_38.so"
    for so in (l36, l37, l38):
        with so.open("rb") as f:
            elf = ELFFile(f)
            dyn = elf.get_section_by_name(".dynamic")
            needed = [t for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"] if dyn else []
            assert not needed, f"{so.name} has DT_NEEDED"
            assert so.stat().st_size < 35000, f"{so.name} too large"

    base = SparseProcess(z, make_maps_text())
    start = base.snap()

    ok_cnt = [0, 0]

    def check(cond: bool, msg: str):
        ok_cnt[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + msg)

    # 1. Level 36 read-only check at stock
    p = base.clone()
    r = run_elf_ctor(l36, p)
    check(r["mem_flags"] == [O_RDONLY] and not r["writes"] and "== level 36 verdict: READY:" in r["text"],
          "level 36 at stock opens /proc/self/mem O_RDONLY, writes nothing, says READY")

    # 2. Level 37 apply
    p = base.clone()
    r = run_elf_ctor(l37, p)
    want_ptr = struct.pack("<Q", BASE + SRC_ADD)
    check("DONE: every site holds the target bytes (apply)" in r["text"] and r["writes"] == [(BASE + DST_VA, 8, want_ptr)],
          "level 37 apply writes 8 bytes at 0x051bff68 = BASE + 0x04585258 and says DONE")
    changed = diff_snaps(start, p.snap(), proc=base)
    check(bool(changed) and changed <= set(range(BASE + DST_VA, BASE + DST_VA + 8)), "apply changes ONLY the 8 target bytes")

    # 3. Level 36 after apply & idempotent re-apply
    r = run_elf_ctor(l36, p)
    check(r["mem_flags"] == [O_RDONLY] and not r["writes"] and "== level 36 verdict: APPLIED:" in r["text"],
          "level 36 after apply says APPLIED")
    r = run_elf_ctor(l37, p)
    check(not r["writes"] and "NOTHING TO DO:" in r["text"], "level 37 idempotent re-apply says NOTHING TO DO")

    # 4. Level 38 putback & idempotent re-putback
    r = run_elf_ctor(l38, p)
    check("DONE: every site holds the target bytes (put back)" in r["text"] and r["writes"] == [(BASE + DST_VA, 8, b"\x00" * 8)],
          "level 38 put back zeroes 0x051bff68 and says DONE")
    check(not diff_snaps(start, p.snap(), proc=base), "after put back, process matches stock bit-for-bit")
    r = run_elf_ctor(l38, p)
    check(not r["writes"] and "NOTHING TO DO:" in r["text"], "level 38 at stock says NOTHING TO DO")

    # 5. Guard corruptions (all 64 single-byte corruptions across 8 guards) -> refuse, write nothing
    guard_vas = [SRC_VA, 0x051BFF48, 0x051BFF50, 0x051BFF80, 0x051BFF88, 0x051BFF90, 0x045414D8, 0x045414E0]
    guard_refused = 0
    for gva in guard_vas:
        for b_off in range(8):
            q = base.clone()
            orig = q.read(BASE + gva + b_off, 1)[0]
            q.write(BASE + gva + b_off, bytes([orig ^ 0x01]))
            qb = q.snap()
            rr = run_elf_ctor(l37, q)
            if not rr["writes"] and "!! refused:" in rr["text"] and not diff_snaps(qb, q.snap(), proc=base):
                guard_refused += 1
    check(guard_refused == 64, f"all {guard_refused}/64 single-byte guard corruptions refused with 0 writes")

    # 6. Bad slot values + wrong maps + mem failure + preexisting result
    for bad_val, lbl in [(0x12345678, "random"), (BASE + ALT_ADD, "ALCIN_UUD ptr")]:
        q = base.clone()
        q.write(BASE + DST_VA, struct.pack("<Q", bad_val))
        qb = q.snap()
        for so in (l37, l38):
            rr = run_elf_ctor(so, q)
            check(not rr["writes"] and "!! refused:" in rr["text"] and not diff_snaps(qb, q.snap(), proc=base),
                  f"refuses invalid slot value ({lbl}) with {so.name}")

    q = base.clone()
    rr = run_elf_ctor(l37, q, override_maps=make_maps_text() * 2)
    check(not rr["writes"] and "!! refused:" in rr["text"], "refuses duplicate r-xp appFw.so maps")
    rr = run_elf_ctor(l37, q, mem_open_fail=True)
    check(not rr["writes"] and "!! refused:" in rr["text"], "refuses when /proc/self/mem open fails")
    rr = run_elf_ctor(l37, q, preexisting_result=b"old")
    check(rr["text"] == "old" and not rr["writes"], "O_EXCL refuses when result file exists")

    # 7. Write failure & unseen write -> rollback; rollback failure -> UNDO INCOMPLETE
    for kw, lbl in [(dict(fail_writes={1}), "pwrite -EIO"), (dict(unseen_writes={1}), "unseen write")]:
        q = base.clone()
        rr = run_elf_ctor(l37, q, **kw)
        check("NOT DONE:" in rr["text"] and not diff_snaps(start, q.snap(), proc=base),
              f"level 37 {lbl} rolls back cleanly")

    q = base.clone()
    rr = run_elf_ctor(l37, q, fail_writes={1, 2})
    check("!! UNDO INCOMPLETE:" in rr["text"], "level 37 failed rollback reports !! UNDO INCOMPLETE")

    # Also rollback on putback unseen write
    q = base.clone()
    run_elf_ctor(l37, q)
    snap_app = q.snap()
    rr = run_elf_ctor(l38, q, unseen_writes={1})
    check("NOT DONE:" in rr["text"] and not diff_snaps(snap_app, q.snap(), proc=base),
          "level 38 unseen write restores applied pointer")

    print(f"\nSUMMARY: {ok_cnt[0]} passed, {ok_cnt[1]} failed")
    if ok_cnt[1]:
        raise SystemExit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
