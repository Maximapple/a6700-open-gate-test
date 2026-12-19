"""Standalone Unicorn emulation of ftpbkclamp_a6700_v1 (f36 check / f37 apply / f38 putback).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Usage:
  python -B emu_ftpbkclamp_a6700.py DESIGN_JSON LIB36 LIB37 LIB38 APPFW [BKCLAMP3_JSON]
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_W1,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X29,
    UC_ARM64_REG_X30,
)

EXPECTED_SHA = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
APP_BASE = 0x7F50220000
STUB = 0x176B6D0
GOT_BW = 0x4F1FC60
WRAPPER = 0x356EED0
WRAPPER_CALLERS = (0x31EC3D0, 0x31EC78C, 0x31ECFA8)
THREAD_STP = 0x356EE4C
THREAD_CALL = 0x356EE80
THREAD_RET = 0x356EE94
BKID_FTP_FUNC = 0x02CF03E0
BKID_AUTO_FTP = 0x02CF03E8
CAVE = 0x1753000
CONST_OFF = CAVE + 20 * 4


def _read_cstr(uc: Uc, addr: int, limit: int = 256) -> str:
    out = bytearray()
    for i in range(limit):
        b = bytes(uc.mem_read(addr + i, 1))
        if b == b"\x00":
            break
        out.extend(b)
    return out.decode("ascii", "replace")


class SimProc:
    def __init__(self, appfw: bytes, base: int = APP_BASE) -> None:
        self.base = base
        self.pages: dict[int, bytearray] = {}
        self.written: set[int] = set()
        self.appfw = appfw
        ef = ELFFile(BytesIO(appfw))
        segs = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
        lines = []
        for s in segs:
            va_s = (base + s["p_vaddr"]) & ~0xFFF
            va_e = (base + s["p_vaddr"] + s["p_memsz"] + 0xFFF) & ~0xFFF
            fo = s["p_offset"] & ~0xFFF
            f = s["p_flags"]
            perms = ("r" if f & 4 else "-") + ("w" if f & 2 else "-") + ("x" if f & 1 else "-") + "p"
            lines.append(f"{va_s:x}-{va_e:x} {perms} {fo:08x} 00:00 0 /usr/lib/appFw.so")
        self.maps_text = ("\n".join(lines) + "\n").encode("ascii")

    def _get_page(self, pa: int) -> bytearray:
        if pa not in self.pages:
            off = pa - self.base
            if 0 <= off < len(self.appfw):
                chunk = self.appfw[off:off + 0x1000]
                self.pages[pa] = bytearray(chunk.ljust(0x1000, b"\x00"))
            else:
                self.pages[pa] = bytearray(0x1000)
        return self.pages[pa]

    def read(self, addr: int, n: int) -> bytes:
        out = bytearray()
        cur, rem = addr, n
        while rem > 0:
            pa = cur & ~0xFFF
            po = cur & 0xFFF
            take = min(rem, 0x1000 - po)
            out.extend(self._get_page(pa)[po:po + take])
            cur += take
            rem -= take
        return bytes(out)

    def write(self, addr: int, data: bytes, record: bool = True) -> None:
        cur, pos = addr, 0
        while pos < len(data):
            pa = cur & ~0xFFF
            po = cur & 0xFFF
            take = min(len(data) - pos, 0x1000 - po)
            pg = self._get_page(pa)
            pg[po:po + take] = data[pos:pos + take]
            if record:
                self.written.add(pa)
            cur += take
            pos += take

    def snap(self, vas: list[tuple[int, int]]) -> dict[int, bytes]:
        return {va: self.read(self.base + va, ln) for va, ln in vas}

    def clone(self) -> "SimProc":
        c = SimProc.__new__(SimProc)
        c.base = self.base
        c.appfw = self.appfw
        c.maps_text = self.maps_text
        c.pages = {k: bytearray(v) for k, v in self.pages.items()}
        c.written = set(self.written)
        return c


def run_so(so_path: Path, proc: SimProc, fail_write: int | None = None, unseen_write: int | None = None) -> dict:
    so = so_path.read_bytes()
    ef = ELFFile(BytesIO(so))
    base, stack, ret_trap = 0x10000000, 0x30000000, 0x40000000
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(base, 0x200000, UC_PROT_ALL)
    uc.mem_map(stack, 0x100000, UC_PROT_ALL)
    uc.mem_map(ret_trap, 0x1000, UC_PROT_ALL)
    uc.mem_write(ret_trap, b"\xc0\x03\x5f\xd6")
    for s in ef.iter_segments():
        if s["p_type"] == "PT_LOAD":
            uc.mem_write(base + s["p_vaddr"], s.data())
    rela = ef.get_section_by_name(".rela.dyn")
    if rela:
        for r in rela.iter_relocations():
            if r["r_info_type"] == 1027:
                uc.mem_write(base + r["r_offset"], struct.pack("<Q", base + r["r_addend"]))
    ia = ef.get_section_by_name(".init_array")
    ctor = struct.unpack("<Q", uc.mem_read(base + ia["sh_addr"], 8))[0]

    fds: dict[int, tuple[str, int]] = {}
    res_buf = bytearray()
    next_fd = 10
    writes: list[tuple[int, int, bytes]] = []
    bad: list[str] = []
    w_idx = 0

    def hook_intr(uc_: Uc, intno: int, _ud) -> None:
        nonlocal next_fd, w_idx
        if intno != 2:
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        a0 = uc_.reg_read(UC_ARM64_REG_X0)
        a1 = uc_.reg_read(UC_ARM64_REG_X1)
        a2 = uc_.reg_read(UC_ARM64_REG_X2)
        a3 = uc_.reg_read(UC_ARM64_REG_X3)
        if nr == 175:  # geteuid
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 56:  # openat
            path = _read_cstr(uc_, a1)
            if path.endswith("/readcheck_result.txt"):
                fd = next_fd; next_fd += 1
                fds[fd] = ("result", 0)
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            elif path.endswith("/proc/self/maps"):
                fd = next_fd; next_fd += 1
                fds[fd] = ("maps", 0)
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            elif path.endswith("/proc/self/mem"):
                fd = next_fd; next_fd += 1
                fds[fd] = ("mem", 0)
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            elif path.startswith(("/proc/", "/sys/")):
                uc_.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
            else:
                bad.append(f"openat:{path}")
                uc_.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:  # close
            fds.pop(a0 & 0xFFFFFFFF, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 63:  # read
            kind, pos = fds.get(a0 & 0xFFFFFFFF, ("", 0))
            if kind == "maps":
                ch = proc.maps_text[pos:pos + a2]
                uc_.mem_write(a1, ch)
                fds[a0 & 0xFFFFFFFF] = ("maps", pos + len(ch))
                uc_.reg_write(UC_ARM64_REG_X0, len(ch))
            else:
                bad.append(f"read:{kind}")
                uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:  # write
            kind, _ = fds.get(a0 & 0xFFFFFFFF, ("", 0))
            if kind == "result":
                res_buf.extend(uc_.mem_read(a1, a2))
                uc_.reg_write(UC_ARM64_REG_X0, a2)
            else:
                bad.append(f"write:{kind}")
                uc_.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 67:  # pread64
            kind, _ = fds.get(a0 & 0xFFFFFFFF, ("", 0))
            if kind == "mem":
                uc_.mem_write(a1, proc.read(a3, a2))
                uc_.reg_write(UC_ARM64_REG_X0, a2)
            else:
                bad.append(f"pread64:{kind}")
                uc_.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 68:  # pwrite64
            kind, _ = fds.get(a0 & 0xFFFFFFFF, ("", 0))
            if kind != "mem":
                bad.append(f"pwrite64:{kind}")
                uc_.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
                return
            w_idx += 1
            data = bytes(uc_.mem_read(a1, a2))
            if fail_write == w_idx:
                uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
                return
            writes.append((a3, a2, data))
            if unseen_write != w_idx:
                proc.write(a3, data)
            uc_.reg_write(UC_ARM64_REG_X0, a2)
        else:
            bad.append(f"syscall:{nr}")
            uc_.reg_write(UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    def hook_code(uc_: Uc, addr: int, _sz: int, _ud) -> None:
        if addr == ret_trap:
            uc_.emu_stop()

    uc.hook_add(UC_HOOK_INTR, hook_intr)
    uc.hook_add(UC_HOOK_CODE, hook_code, begin=ret_trap, end=ret_trap + 4)
    uc.reg_write(UC_ARM64_REG_SP, stack + 0xF0000)
    uc.reg_write(UC_ARM64_REG_LR, ret_trap)
    uc.emu_start(ctor, ret_trap)
    return {"text": res_buf.decode("utf8", "replace"), "writes": writes, "bad": bad}


def parse_outcome(text: str) -> str:
    m = re.search(r"== level \d+ verdict:\s*(.+)", text)
    if m:
        v = m.group(1).lower()
    else:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("== done,")]
        v = lines[-1].lower().lstrip("! ") if lines else ""
    if "rolled back" in text.lower() or "put back" in v and "not done" in v:
        if v.startswith(("not done", "fail")) or "rolled back" in v:
            return "rolled back"
    for tag in ("already applied", "applied", "nothing to do", "rolled back", "not done", "refused", "ready", "done"):
        if v.startswith(tag):
            return tag
    return v[:60]


def run_live_appfw(z: bytes, design: dict, bkclamp3: dict | None, base: int) -> int:
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mapped: set[int] = set()

    def map_page(va: int, prot: int = UC_PROT_ALL) -> None:
        pg = va & ~0xFFF
        if pg not in mapped:
            mu.mem_map(pg, 0x1000, prot)
            mapped.add(pg)

    img = bytearray(z)
    for p in design["patches"]:
        va = int(p["va"], 16)
        old_b, new_b = bytes.fromhex(p["old"]), bytes.fromhex(p["new"])
        assert img[va:va + len(old_b)] == old_b
        img[va:va + len(new_b)] = new_b
    if bkclamp3 is not None:
        for p in bkclamp3["patches"]:
            va = int(p["va"], 16)
            old_b, new_b = bytes.fromhex(p["old"]), bytes.fromhex(p["new"])
            assert img[va:va + len(old_b)] == old_b
            img[va:va + len(new_b)] = new_b

    code_vas = [CAVE, STUB, WRAPPER, THREAD_STP, THREAD_CALL, THREAD_RET] + list(WRAPPER_CALLERS)
    if bkclamp3 is not None:
        code_vas.append(int(bkclamp3["window"][0], 16))
    for va in code_vas:
        pg = (base + va) & ~0xFFF
        if pg not in mapped:
            mu.mem_map(pg, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
            mapped.add(pg)
            fpg = va & ~0xFFF
            mu.mem_write(pg, bytes(img[fpg:fpg + 0x1000]))

    fake_bw, stack, buf = 0x70000000, 0x71000000, 0x72000000
    map_page(base + GOT_BW, UC_PROT_ALL)
    mu.mem_write(base + GOT_BW, struct.pack("<Q", fake_bw))
    map_page(fake_bw, UC_PROT_READ | UC_PROT_EXEC)
    mu.mem_write(fake_bw, b"\xc0\x03\x5f\xd6")
    map_page(stack, UC_PROT_ALL)
    map_page(buf, UC_PROT_ALL)
    if bkclamp3 is not None:
        ram_base = int(bkclamp3["ram"][0], 16)
        map_page(base + ram_base, UC_PROT_ALL)

    calls = []

    def hook_bw(uc, addr, sz, _):
        w0 = uc.reg_read(UC_ARM64_REG_W0)
        w1 = uc.reg_read(UC_ARM64_REG_W1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        lr = uc.reg_read(UC_ARM64_REG_X30)
        pay = bytes(uc.mem_read(x2, 8)) if x2 else None
        calls.append((w0, w1, x2, pay, lr - base))
        uc.reg_write(UC_ARM64_REG_X0, 0)

    mu.hook_add(UC_HOOK_CODE, hook_bw, begin=fake_bw, end=fake_bw + 4)

    def test_caller(cva: int, bkid: int, payload: bytes | None):
        calls.clear()
        mu.mem_write(buf, payload.ljust(8, b"\0") if payload is not None else b"\0" * 8)
        mu.reg_write(UC_ARM64_REG_SP, stack + 0x800)
        mu.reg_write(UC_ARM64_REG_X0, bkid)
        mu.reg_write(UC_ARM64_REG_X1, buf if payload is not None else 0)
        mu.reg_write(UC_ARM64_REG_X2, 1)
        for idx, reg in enumerate(range(UC_ARM64_REG_X19, UC_ARM64_REG_X29)):
            mu.reg_write(reg, 0xCAFE0000 + idx)
        mu.emu_start(base + cva, base + cva + 4, count=100)
        for idx, reg in enumerate(range(UC_ARM64_REG_X19, UC_ARM64_REG_X29)):
            assert mu.reg_read(reg) == 0xCAFE0000 + idx
        if payload is not None:
            assert bytes(mu.mem_read(buf, 8)) == payload.ljust(8, b"\0")
        assert len(calls) == 1
        return calls[0]

    def test_thread(bkid: int, payload: bytes):
        calls.clear()
        mu.reg_write(UC_ARM64_REG_SP, stack + 0x800)
        mu.reg_write(UC_ARM64_REG_X29, stack + 0x800)
        mu.reg_write(UC_ARM64_REG_X4, bkid)
        mu.reg_write(UC_ARM64_REG_X5, struct.unpack("<Q", payload.ljust(8, b"\0"))[0])
        mu.emu_start(base + THREAD_STP, base + THREAD_STP + 4, count=100)
        mu.emu_start(base + THREAD_CALL, base + THREAD_RET, count=100)
        assert len(calls) == 1
        return calls[0]

    n = 0
    for cva in WRAPPER_CALLERS:
        for bkid in (BKID_FTP_FUNC, BKID_AUTO_FTP):
            w0, w1, x2, pay, r = test_caller(cva, bkid, b"\x00\x55\x66\x77")
            assert (w0, w1, pay[0], r) == (0x02CF, bkid, 1, cva + 4) and x2 == base + CONST_OFF
            n += 1
            w0, w1, x2, pay, r = test_caller(cva, bkid, b"\x01\x55\x66\x77")
            assert (w0, w1, x2, pay[:4], r) == (0x02CF, bkid, buf, b"\x01\x55\x66\x77", cva + 4)
            n += 1
        w0, w1, x2, pay, r = test_caller(cva, BKID_FTP_FUNC, None)
        assert (w0, w1, x2, pay, r) == (0x02CF, BKID_FTP_FUNC, 0, None, cva + 4)
        n += 1
    for other in (0x02CF03E1, 0x02CF03E2, 0x02CF03E4, 0x02CF03E9, 0x02CF03EC, 0x02CF122B):
        w0, w1, x2, pay, _ = test_caller(WRAPPER_CALLERS[-1], other, b"\x00\xaa\xbb\xcc")
        assert (w0, w1, x2, pay[:4]) == (0x02CF, other, buf, b"\x00\xaa\xbb\xcc")
        n += 1
    for bkid in (BKID_FTP_FUNC, BKID_AUTO_FTP):
        w0, w1, x2, pay, r = test_thread(bkid, b"\x00\xde\xad\xbe")
        assert (w0, w1, pay[:4], r) == (0x02CF, bkid, b"\x01\xde\xad\xbe", THREAD_RET)
        n += 1
        w0, w1, x2, pay, r = test_thread(bkid, b"\x01\xde\xad\xbe")
        assert (w0, w1, pay[:4], r) == (0x02CF, bkid, b"\x01\xde\xad\xbe", THREAD_RET)
        n += 1
    w0, w1, x2, pay, r = test_thread(0x02CF03E1, b"\x00\x11\x22\x33")
    assert (w0, w1, pay[:4], r) == (0x02CF, 0x02CF03E1, b"\x00\x11\x22\x33", THREAD_RET)
    n += 1
    if bkclamp3 is not None:
        w0, w1, x2, pay, r = test_caller(0x31EC78C, 0x02CF1018, b"\x03\x02\x00\x00")
        assert (w0, w1, pay[:4], r) == (0x02CF, 0x02CF1018, b"\x01\x02\x00\x00", 0x31EC790)
        n += 1
        w0, w1, x2, pay, r = test_thread(0x02CF1018, b"\x03\x02\x00\x00")
        assert (w0, w1, pay[:4], r) == (0x02CF, 0x02CF1018, b"\x01\x02\x00\x00", THREAD_RET)
        n += 1
    return n


def main() -> None:
    a = sys.argv[1:]
    if len(a) not in (5, 6):
        raise SystemExit(__doc__)
    design = json.loads(Path(a[0]).read_text(encoding="utf8"))
    l36, l37, l38 = Path(a[1]), Path(a[2]), Path(a[3])
    appfw = Path(a[4]).read_bytes()
    assert hashlib.sha256(appfw).hexdigest() == EXPECTED_SHA
    bk3 = json.loads(Path(a[5]).read_text(encoding="utf8")) if len(a) == 6 else None

    sites = [(int(p["va"], 16), bytes.fromhex(p["old"]), bytes.fromhex(p["new"])) for p in design["patches"]]
    guards = [(0x0, 16), (WRAPPER, 16), (THREAD_STP - 8, 8), (THREAD_STP + 4, 8)] + [(c - 8, 8) for c in WRAPPER_CALLERS]
    all_ranges = [(va, len(o)) for va, o, _ in sites] + guards
    n_hook = sum(1 for p in design["patches"] if p["kind"] == "S-hook")
    n_chunk = len(sites) - n_hook
    tmpl = SimProc(appfw)
    ok = [0, 0]

    def check(cond: bool, msg: str) -> None:
        ok[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + msg, flush=True)

    check(n_hook == len(WRAPPER_CALLERS) + 1 and n_chunk == 6, f"design: {len(sites)} sites ({n_chunk} cave chunks + {n_hook} hooks)")
    r36 = run_so(l36, tmpl.clone())
    check(parse_outcome(r36["text"]) == "ready" and not r36["writes"] and not r36["bad"], f"check at stock (f36): READY, 0 writes, 0 bad")

    p = tmpl.clone()
    r37 = run_so(l37, p)
    ws = [(w[0] - APP_BASE, w[1]) for w in r37["writes"]]
    check(parse_outcome(r37["text"]) == "done" and not r37["bad"] and len(ws) == len(sites), f"apply (f37): DONE, {len(ws)} writes")
    check(ws[:n_chunk] == [(va, len(o)) for va, o, _ in sites[:n_chunk]] and [w[0] for w in ws[-n_hook:]] == [va for va, _, _ in sites[-n_hook:]],
          "apply (f37): cave chunks written first in order, hooks last")
    check(all(p.read(APP_BASE + va, len(n)) == n for va, _, n in sites), "apply (f37): all sites match new bytes bit-exact")

    r36b = run_so(l36, p.clone())
    check(parse_outcome(r36b["text"]) == "applied" and not r36b["writes"], "check after apply (f36): APPLIED, 0 writes")
    r37b = run_so(l37, p.clone())
    check(parse_outcome(r37b["text"]) == "nothing to do" and not r37b["writes"], "re-apply (f37): NOTHING TO DO, 0 writes")

    p_pb = p.clone()
    r38 = run_so(l38, p_pb)
    pws = [w[0] - APP_BASE for w in r38["writes"]]
    check(parse_outcome(r38["text"]) == "done" and not r38["bad"] and len(pws) == len(sites), f"put back (f38): DONE, {len(pws)} writes")
    check(pws[:n_hook] == [va for va, _, _ in sites[-n_hook:]][::-1] and pws[n_hook:] == [va for va, _, _ in sites[:-n_hook]][::-1],
          "put back (f38): hooks restored first in reverse, then cave chunks in reverse")
    check(all(p_pb.read(APP_BASE + va, len(o)) == o for va, o, _ in sites), "put back (f38): all sites restored bit-exact to stock")

    r38s = run_so(l38, tmpl.clone())
    check(parse_outcome(r38s["text"]) == "nothing to do" and not r38s["writes"], "put back at stock (f38): NOTHING TO DO")

    # 1-bit flip refusals across all sites + guards
    cases = [(va, k) for va, o, _ in sites for k in sorted({0, len(o) // 2, len(o) - 1})]
    cases += [(va, k) for va, ln in guards for k in sorted({0, ln // 2, ln - 1})]
    bad_ref = []
    for va, k in cases:
        q = tmpl.clone()
        b = q.read(APP_BASE + va + k, 1)[0]
        q.write(APP_BASE + va + k, bytes([b ^ 1]), record=False)
        before = q.snap(all_ranges)
        rr = run_so(l37, q)
        if parse_outcome(rr["text"]) != "refused" or rr["writes"] or rr["bad"] or q.snap(all_ranges) != before:
            bad_ref.append((hex(va), k, parse_outcome(rr["text"])))
    check(not bad_ref, f"refusal (1-bit flip): {len(cases)}/{len(cases)} cases refused with 0 writes {bad_ref[:3]}")

    # Rollback on every write index (fail & unseen, apply & putback)
    bad_rb = []
    n_rb = 0
    for which, sp in ((37, l37), (38, l38)):
        for n in range(1, len(sites) + 1):
            for mode in ("fail", "unseen"):
                n_rb += 1
                q = tmpl.clone()
                if which == 38:
                    for va, _, new in sites:
                        q.write(APP_BASE + va, new, record=False)
                before = q.snap(all_ranges)
                kw = {"fail_write": n} if mode == "fail" else {"unseen_write": n}
                rr = run_so(sp, q, **kw)
                if parse_outcome(rr["text"]) not in ("rolled back", "not done") or rr["bad"] or q.snap(all_ranges) != before:
                    bad_rb.append((which, n, mode, parse_outcome(rr["text"])))
    check(not bad_rb, f"rollback: {n_rb}/{n_rb} fault-injected cases restored cleanly {bad_rb[:3]}")

    # Live appFw.so execution across 3 ASLR bases
    modes = [(False, None)] + ([(True, bk3)] if bk3 is not None else [])
    for with_bk, bk in modes:
        for base in (0x0, 0x7F80000000, 0x5555000000):
            cnt = run_live_appfw(appfw, design, bk, base)
            check(cnt > 0, f"live appFw.so Backup clamp at {base:#x} ({'co-resident w/ bkclamp3' if with_bk else 'solo'}): {cnt}/{cnt} passed")

    print(f"\n{ok[0]} passed, {ok[1]} failed")
    sys.exit(1 if ok[1] else 0)


if __name__ == "__main__":
    main()
