"""Unicorn ARM64 ELF + semantic emulation of cardspeed_off_a6700_v1 (W36 check, W37 apply, W38 put back).

OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X8,
)

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_A6700 = CT6 / "helper_a6700"
DESIGN_PATH = REPO / "windows/tools/modding/designs/cardspeed_off_a6700_v1.json"

PAGE = 0x1000
LIB_BASE, STACK_TOP, STOP = 0x40000000, 0x7FF00000, 0x7FFF0000
LOAD_BASE = 0x7F90000000
RESULT = "/tmp_wbshd/readcheck_result.txt"
O_NEW, O_RDWR = 1 | 0x40 | 0x80, 2
EIO, EEXIST, ENOENT, EBADF = -5, -17, -2, -9

DEFAULT_MAPS = "\n".join([
    "00400000-00410000 r-xp 00000000 00:01 1 /usr/bin/im.elf",
    f"{LOAD_BASE:x}-{LOAD_BASE + 0x292000:x} r-xp 00000000 b3:0f 42 /usr/lib/libmpr.so",
    f"{LOAD_BASE + 0x2a1000:x}-{LOAD_BASE + 0x3f8000:x} rw-p 00291000 b3:0f 42 /usr/lib/libmpr.so",
]) + "\n"


def sparse_libmpr_from_design(design: dict) -> bytes:
    img = bytearray(0x292000)
    elf = bytes.fromhex(design["elf_header"]["stock"])
    img[0:len(elf)] = elf
    g_fo = int(design["guard"]["file_off"], 16)
    g_bytes = bytes.fromhex(design["guard"]["stock"])
    img[g_fo:g_fo + len(g_bytes)] = g_bytes
    return bytes(img)


class MprProcess:
    def __init__(self, libmpr: bytes, maps_text: str = DEFAULT_MAPS):
        self.pages = {}
        self.regions = []
        for line in maps_text.splitlines():
            if not line.strip():
                continue
            p = line.split(None, 5)
            lo, hi = (int(x, 16) for x in p[0].split("-"))
            self.regions.append([lo, hi, p[1], int(p[2], 16), p[5].strip() if len(p) > 5 else ""])
        for lo, hi, _, foff, path in self.regions:
            if path.endswith("/libmpr.so"):
                for va in range(lo, hi, PAGE):
                    fo = foff + (va - lo)
                    chunk = libmpr[fo:fo + PAGE]
                    if len(chunk) < PAGE:
                        chunk = chunk.ljust(PAGE, b"\0")
                    self.pages[va] = bytearray(chunk)

    def clone(self):
        c = object.__new__(MprProcess)
        c.regions = [list(r) for r in self.regions]
        c.pages = {a: bytearray(b) for a, b in self.pages.items()}
        return c

    def _check_mapped(self, addr, n):
        for k in range(n):
            va = (addr + k) & ~(PAGE - 1)
            if va not in self.pages:
                return False
        return True

    def read(self, addr, n):
        if not self._check_mapped(addr, n):
            return None
        return bytes(self.pages[(addr + k) & ~(PAGE - 1)][(addr + k) & 0xFFF] for k in range(n))

    def write(self, addr, data):
        if not self._check_mapped(addr, len(data)):
            return False
        for k, v in enumerate(data):
            self.pages[(addr + k) & ~(PAGE - 1)][(addr + k) & 0xFFF] = v
        return True


def run_elf(so_path: Path, proc: MprProcess, maps_override=None, fail_mem_open=False, result_exists=False, pwrite_lost=()):
    elf_b = so_path.read_bytes()
    assert elf_b[:4] == b"\x7fELF" and len(elf_b) <= 65520
    off, es, num = struct.unpack_from("<Q", elf_b, 0x20)[0], *struct.unpack_from("<HH", elf_b, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf_b, off + k * es) for k in range(num)]

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(LIB_BASE, 0x100000)
    mu.mem_map(STACK_TOP - 0x40000, 0x40000)
    mu.mem_map(STOP, PAGE)

    for p in ph:
        if p[0] == 1:
            mu.mem_write(LIB_BASE + p[3], elf_b[p[2]:p[2] + p[5]])

    dyn = next(p for p in ph if p[0] == 2)
    tags = {}
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf_b, o)
        if t == 0:
            break
        assert t != 1, "unexpected DT_NEEDED"
        tags[t] = v
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf_b, o)
            assert info & 0xFFFFFFFF == 1027
            mu.mem_write(LIB_BASE + where, struct.pack("<Q", LIB_BASE + add))
    ctor = struct.unpack("<Q", mu.mem_read(LIB_BASE + tags[25], 8))[0]

    maps_bytes = (maps_override if maps_override is not None else DEFAULT_MAPS).encode("utf8")
    st = {"out": bytearray(), "fds": {}, "next": 10, "pwrites": [], "lost": set(pwrite_lost), "bad": False}

    def cstr(va):
        out = bytearray()
        while (ch := mu.mem_read(va + len(out), 1)[0]):
            out.append(ch)
        return out.decode()

    def svc(uc, *_):
        nr = uc.reg_read(UC_ARM64_REG_X8)
        a = [uc.reg_read(reg) for reg in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3)]
        ret = 0
        if nr == 56:
            path, flags = cstr(a[1]), a[2]
            if path == RESULT and result_exists and (flags & 0x80):
                ret = EEXIST
            elif path == "/proc/self/mem" and fail_mem_open:
                ret = ENOENT
            elif path in (RESULT, "/proc/self/maps", "/proc/self/mem"):
                ret = st["next"]
                st["next"] += 1
                st["fds"][ret] = [path, 0, flags]
            else:
                st["bad"] = True
                ret = ENOENT
        elif nr == 57:
            st["fds"].pop(a[0], None)
        elif nr == 63:
            info = st["fds"].get(a[0])
            if not info or info[0] != "/proc/self/maps":
                ret = EBADF
            else:
                chunk = maps_bytes[info[1]:info[1] + a[2]]
                if chunk:
                    uc.mem_write(a[1], chunk)
                info[1] += len(chunk)
                ret = len(chunk)
        elif nr == 64:
            info = st["fds"].get(a[0])
            if not info or info[0] != RESULT:
                ret = EBADF
            else:
                st["out"] += uc.mem_read(a[1], a[2])
                ret = a[2]
        elif nr == 67:
            info = st["fds"].get(a[0])
            if not info or info[0] != "/proc/self/mem":
                ret = EBADF
            else:
                data = proc.read(a[3], a[2])
                if data is None:
                    ret = EIO
                else:
                    uc.mem_write(a[1], data)
                    ret = len(data)
        elif nr == 68:
            info = st["fds"].get(a[0])
            if not info or info[0] != "/proc/self/mem" or info[2] != O_RDWR:
                st["bad"] = True
                ret = EBADF
            else:
                raw = bytes(uc.mem_read(a[1], a[2]))
                st["pwrites"].append((a[3], raw))
                if len(st["pwrites"]) in st["lost"]:
                    ret = EIO
                else:
                    ret = len(raw) if proc.write(a[3], raw) else EIO
        elif nr == 175:
            ret = 0
        else:
            st["bad"] = True
            ret = -38
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, svc)
    mu.reg_write(UC_ARM64_REG_SP, STACK_TOP - 0x1000)
    mu.reg_write(UC_ARM64_REG_LR, STOP)
    mu.emu_start(ctor, STOP, count=500_000)
    return st["out"].decode("utf8", "replace"), st["pwrites"], st["bad"]


def run_all(mpr_path: Path = None, write_log: bool = False):
    design = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
    raw_mpr = mpr_path.read_bytes() if mpr_path else sparse_libmpr_from_design(design)
    w36 = HELPER_A6700 / "libJit_a6700_W36.so"
    w37 = HELPER_A6700 / "libJit_a6700_W37.so"
    w38 = HELPER_A6700 / "libJit_a6700_W38.so"

    base = MprProcess(raw_mpr)
    sites = [(LOAD_BASE + int(s["va"], 16), bytes.fromhex(s["stock"]), bytes.fromhex(s["new"])) for s in design["sites"]]
    log = ["=== Emulation of cardspeed_off_a6700_v1 (W36/W37/W38) — OFFLINE-EMULATED ONLY ==="]

    # 1. W36 check on stock -> READY
    p = base.clone()
    out, pw, bad = run_elf(w36, p)
    assert not bad and out.startswith("readcheck 1 level 36\n") and "== level 36 verdict: READY:" in out and not pw, out
    log.append("PASS C1: W36 check on stock -> READY (0 writes)")

    # 2. W37 apply -> writes both sites in address order, then idempotent re-apply -> NOTHING TO DO
    p = base.clone()
    out, pw, bad = run_elf(w37, p)
    assert not bad and "DONE: every site holds the target bytes (apply)" in out
    assert [a for a, _ in pw] == sorted(a for a, _, _ in sites)
    for a, st, nw in sites:
        assert p.read(a, 4) == nw
    out2, pw2, bad2 = run_elf(w37, p)
    assert not bad2 and "NOTHING TO DO" in out2 and not pw2
    log.append("PASS C2: W37 apply -> 2 NOP sites in order, re-apply -> NOTHING TO DO")

    # 3. W36 check while applied -> APPLIED
    out, pw, bad = run_elf(w36, p)
    assert not bad and "== level 36 verdict: APPLIED:" in out and not pw
    log.append("PASS C3: W36 check while applied -> APPLIED")

    # 4. W38 putback -> exact reverse restore, re-putback -> NOTHING TO DO
    out, pw, bad = run_elf(w38, p)
    assert not bad and "DONE: every site holds the target bytes (put back)" in out
    assert [a for a, _ in pw] == sorted((a for a, _, _ in sites), reverse=True)
    for a, st, nw in sites:
        assert p.read(a, 4) == st
    out2, pw2, bad2 = run_elf(w38, p)
    assert not bad2 and "NOTHING TO DO" in out2 and not pw2
    log.append("PASS C4: W38 putback reverse order -> exact stock restore, re-putback -> NOTHING TO DO")

    # 5. Guard refusals: V90 threshold flip, compare helper flip, ELF header flip, cardspeed400 conflict, foreign site, non-exec map, missing lib, /proc/self/mem failure
    bad_cases = []
    # V90 threshold 0xe40f4
    p1 = base.clone()
    assert p1.write(LOAD_BASE + 0xE40F4, bytes.fromhex("00328052"))
    bad_cases.append(("V90 threshold modified", p1, {}))
    # Compare helper 0xe3eec
    p2 = base.clone()
    assert p2.write(LOAD_BASE + 0xE3EEC, b"\x00\x00\x00\x00")
    bad_cases.append(("compare helper modified", p2, {}))
    # ELF header byte 0x10
    p3 = base.clone()
    assert p3.write(LOAD_BASE + 0x10, b"\x09")
    bad_cases.append(("ELF header modified", p3, {}))
    # cardspeed400 conflict (0xe40c0 modified)
    p4 = base.clone()
    assert p4.write(LOAD_BASE + 0xE40C0, bytes.fromhex("000f8052"))
    bad_cases.append(("cardspeed400 already applied", p4, {}))
    # Foreign site byte
    p5 = base.clone()
    assert p5.write(sites[0][0], bytes.fromhex("1f2003d6"))
    bad_cases.append(("site holds foreign instruction", p5, {}))
    # Non-executable mapping
    noexec = DEFAULT_MAPS.replace("r-xp", "r--p")
    bad_cases.append(("non-executable mapping", base.clone(), {"maps_override": noexec}))
    # Missing libmpr.so
    nompr = "\n".join(l for l in DEFAULT_MAPS.splitlines() if "libmpr" not in l) + "\n"
    bad_cases.append(("libmpr.so missing", base.clone(), {"maps_override": nompr}))
    # /proc/self/mem open failed
    bad_cases.append(("/proc/self/mem open failed", base.clone(), {"fail_mem_open": True}))

    for label, mp, kw in bad_cases:
        snap = mp.clone()
        out, pw, bad = run_elf(w37, mp, **kw)
        assert not bad and "nothing is written" in out and "DONE:" not in out and not pw
        assert mp.pages == snap.pages, label
    log.append(f"PASS C5: all {len(bad_cases)} guard/env/cardspeed400 conflict refusals -> 0 writes")

    # 6. Lost second write triggers exact rollback
    p_rb = base.clone()
    out, pw, bad = run_elf(w37, p_rb, pwrite_lost=(2,))
    assert not bad and "NOT DONE: a step failed; every site this run touched was put back" in out
    assert p_rb.pages == base.pages
    log.append("PASS C6: pwrite64 failure on site 2 -> bit-exact rollback to stock")

    # 7. Partial state: 1 site applied -> W36 NOT READY, W37 finishes, W38 restores stock
    p_half = base.clone()
    assert p_half.write(sites[0][0], sites[0][2])
    out36, _, _ = run_elf(w36, p_half)
    assert "== level 36 verdict: NOT READY" in out36
    out37, pw37, _ = run_elf(w37, p_half)
    assert "DONE:" in out37 and [a for a, _ in pw37] == [sites[1][0]]
    assert p_half.read(sites[1][0], 4) == sites[1][2]
    log.append("PASS C7: partial state handled cleanly (W36 NOT READY, W37 completes remaining site)")

    # 8. End-to-end RateCheck::GetMediaTransferRateInh execution on W37-applied memory when real libmpr.so provided
    if mpr_path is not None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import build_cardspeed_a6700 as B
        p_full = MprProcess(raw_mpr)
        out, _, _ = run_elf(w37, p_full)
        assert "DONE:" in out
        patched_raw = bytearray(raw_mpr)
        for lo, hi, _, foff, path in p_full.regions:
            if not path.endswith("/libmpr.so"):
                continue
            for va in range(lo, hi, PAGE):
                fo = foff + (va - lo)
                chunk = bytes(p_full.pages[va])
                take = min(len(chunk), len(patched_raw) - fo)
                if take > 0:
                    patched_raw[fo:fo + take] = chunk[:take]
        with mpr_path.open("rb") as f:
            elf = ELFFile(f)
            mu_p, img_p, fs_p, mc_p = B.load_libmpr_into_unicorn(bytes(patched_raw), elf)
        for cap, codec, vq, fps, want in ((0, 0, 10, 1, 0), (0, 0, 12, 1, 0), (0, 5, 46, 9, 0), (0, 9, 17, 7, 0), (1, 9, 15, 1, 0), (2, 0, 0, 0, 0x400)):
            got, _ = B.eval_rate_check(mu_p, img_p, fs_p, mc_p, 1, 3, cap, codec, vq, fps, 0, 120 if cap == 1 else 6)
            assert got == want, (cap, codec, vq, got, want)
        log.append("PASS C8: end-to-end RateCheck::GetMediaTransferRateInh on W37-applied libmpr.so (V10..VPG400 pass, missing setting -> 0x400)")

    log.append("ALL PASS")
    txt = "\n".join(log) + "\n"
    print(txt, end="")
    if write_log:
        (HERE / "emulation_result_cardspeed.txt").write_bytes(txt.encode("utf8"))
    return log


if __name__ == "__main__":
    mpr = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    run_all(mpr_path=mpr)
