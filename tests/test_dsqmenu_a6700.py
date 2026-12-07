"""Offline checks and Unicorn emulation for dsqmenu_a6700_v1 (ILCE-6700 / A6700 2.00).

OFFLINE-EMULATED ONLY -- NOT YET TESTED ON PHYSICAL HARDWARE.
100% volatile RAM-only (zero flash, NVRAM, or Backup writes).

Always runs (no firmware files required):
  - Design JSON, generated C headers (expected_pb_dsqmenu_a6700_v1.h, pool_a6700.h), SHA-256 library pins, ELF DT_NEEDED
  - a6700_run (LEVELS["D36"] = 5036 .. 5038, PB_BUILD) / a6700_apply / desktop/kit_options.json / macOS & Windows launchers
  - Static check that Sony's forbidden addresses never appear in pb_block, and case-safe .so uniqueness across WRITE_STEPS
  - Full AArch64 Unicorn ELF lifecycle of compiled libJit_a6700_dsqmenu36.so, 37.so, 38.so against synthetic appFw.so memory:
    read-only check (D36), apply (D37: seg0, trees, mmap block + data page, ptrs, data sites), idempotency,
    post-apply check with runtime 0x01xxxxxx data label slots, putback (D38) bit-exact restore, guard/site/ptr/tree
    refusals ("nothing is written"), and pwrite64 fail/unseen/short readback undo rollbacks.

Runs additionally when A6700_APPFW and A6700_CPAPP_B are configured:
  - Full build_dsqmenu_a6700.py checks on real appFw.so + libObj.so + cpapp-b.bin (109 block cases, 6 full menu scenarios,
    9 ARM32 Thumb-2 cpapp-b.bin panel geometry states covering 3:2 LCD and 4:3 EVF)
  - Real appFw.so ELF Unicorn lifecycle (relocated at 0x7f00000000 + menu_tables_static_init): D36 -> D37 -> D36 -> D38.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DES = ROOT / "windows/tools/modding/designs"
HLP = CT6 / "helper"
HA67 = CT6 / "helper_a6700"
CONTRIB = ROOT / "contrib/a6700/dsqmenu"
DESIGN = DES / "dsqmenu_a6700_v1.json"
HEADER = HLP / "expected_pb_dsqmenu_a6700_v1.h"
POOL_H = CONTRIB / "pool_a6700.h"

sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CONTRIB))
import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import ct1_common as c  # noqa: E402
import ct6_level1_run  # noqa: E402

try:
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR
    from unicorn import arm64_const as A
    import build_dsqmenu_a6700 as bds
    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False
    bds = None

STEPS = ("D36", "D37", "D38")
FORBIDDEN_BYTES = (0x2365EA0, 0x23705FC, 0x2D0D52C, 0x2D0C930, 0x2D553E4)
SEG0_MAP_END = 0x04489000     # PT_LOAD[0] page-aligned end (filesz 0x4488eed)
DATA_MAP_START = 0x04499000   # PT_LOAD[1] page-aligned start (p_vaddr 0x4499aa0, p_offset 0x4489aa0)
DATA_FOFF_BIAS = 0x10000      # PT_LOAD[1]: p_vaddr - p_offset == 0x10000
APP_END = 0x148F0000          # PT_LOAD[1] end (0x4499aa0 + 0x1044f120 = 0x148e8bc0)
MENU_STATIC_INIT = 0x17E10DC  # A6700 2.00 start-up RB-tree populator for GROUP_CONTAINER


def _find_fw_files() -> tuple[Path, Path, Path] | None:
    if not HAS_UNICORN:
        return None
    appfw_env = os.environ.get("A6700_APPFW")
    cpapp_env = os.environ.get("A6700_CPAPP_B")
    if appfw_env and cpapp_env:
        appfw = Path(appfw_env)
        cpapp = Path(cpapp_env)
        libobj = appfw.parent / "libObj.so"
        if appfw.is_file() and cpapp.is_file() and libobj.is_file():
            return appfw, libobj, cpapp
    return None


def _parse_header():
    text = HEADER.read_text(encoding="ascii")

    def parse_sites(name):
        m = re.search(rf"pb_{name}\[\d+\] = \{{(.*?)\n\}};", text, re.S)
        assert m, f"missing pb_{name}"
        out = []
        for entry in re.finditer(
            r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*(\d+),\s*\{\s*([^}]+)\},\s*\{\s*([^}]+)\}\s*\}",
            m.group(1),
        ):
            va, ln, kind = int(entry.group(1), 16), int(entry.group(2)), int(entry.group(3))
            stock = bytes(int(x.strip(), 16) for x in entry.group(4).split(","))[:ln]
            changed = bytes(int(x.strip(), 16) for x in entry.group(5).split(","))[:ln]
            out.append({"va": va, "len": ln, "kind": kind, "stock": stock, "changed": changed})
        return out

    def parse_ptrs():
        m = re.search(r"pb_ptr\[\d+\] = \{(.*?)\n\};", text, re.S)
        assert m
        return [
            {
                "va": int(e.group(1), 16),
                "foff": int(e.group(2), 16),
                "old_target": int(e.group(3), 16),
                "new_off": int(e.group(4), 16),
            }
            for e in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)\s*\}", m.group(1))
        ]

    def parse_trees():
        m = re.search(r"pb_trees\[\d+\] = \{(.*?)\n\};", text, re.S)
        assert m
        return [
            {
                "va": int(e.group(1), 16),
                "key": int(e.group(2)),
                "old": int(e.group(3)),
                "new": int(e.group(4)),
            }
            for e in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(-?\d+),\s*(-?\d+),\s*(-?\d+)\s*\}", m.group(1))
        ]

    m_blk = re.search(r"pb_block\[\d+\] = \{(.*?)\n\};", text, re.S)
    assert m_blk
    block = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", m_blk.group(1)))
    return {
        "text": text,
        "s0": parse_sites("s0"),
        "ds": parse_sites("ds"),
        "ptrs": parse_ptrs(),
        "trees": parse_trees(),
        "block": block,
    }


def _elf_needed(so_path: Path) -> list[str]:
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    return [cstr(va2off(tags[5]) + n) for n in needed]


def _build_synthetic_mem(hdr, app_base: int) -> tuple[dict[int, bytes], dict[tuple[int, int], int]]:
    """Create sparse writable initial memory for synthetic appFw.so + BST nodes."""
    writes: list[tuple[int, bytes]] = []
    for e in hdr["s0"] + hdr["ds"]:
        writes.append((app_base + e["va"], e["stock"]))
    for p in hdr["ptrs"]:
        writes.append((app_base + p["va"], struct.pack("<Q", app_base + p["old_target"])))

    by_cont: dict[int, list[dict]] = {}
    for t in hdr["trees"]:
        by_cont.setdefault(t["va"], []).append(t)

    node_vas: dict[tuple[int, int], int] = {}
    node_cursor = app_base + APP_END
    for cont_va, items in by_cont.items():
        items_sorted = sorted(items, key=lambda x: x["key"])
        prev_va = 0
        for item in items_sorted:
            nva = node_cursor
            node_cursor += 0x40
            node_vas[(cont_va, item["key"])] = nva
            if prev_va == 0:
                writes.append((app_base + cont_va + 0x10, struct.pack("<Q", nva)))
            else:
                writes.append((prev_va + 0x18, struct.pack("<Q", nva)))
            node_buf = bytearray(0x40)
            struct.pack_into("<ii", node_buf, 0x20, item["key"], item["old"])
            writes.append((nva, bytes(node_buf)))
            prev_va = nva

    pages: dict[int, bytearray] = {}
    for addr, data in writes:
        for i, b in enumerate(data):
            a = addr + i
            pg = a & ~0xFFF
            if pg not in pages:
                pages[pg] = bytearray(0x1000)
            pages[pg][a & 0xFFF] = b
    return {pg: bytes(buf) for pg, buf in pages.items()}, node_vas


def _load_pb_so(uc, so_base: int, so_path: Path) -> int:
    """Load an AArch64 shared object ELF into Unicorn at `so_base`, apply R_AARCH64_RELATIVE, return DT_INIT_ARRAY[0]."""
    elf = so_path.read_bytes()
    assert elf[:4] == b"\x7fELF" and struct.unpack_from("<H", elf, 0x12)[0] == 183 and len(elf) <= 65520
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    for p in ph:
        if p[0] == 1:
            uc.mem_write(so_base + p[3], elf[p[2]:p[2] + p[5]])
    dyn = next(p for p in ph if p[0] == 2)
    tags = {}
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        assert t != 1
        tags[t] = v
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert info & 0xFFFFFFFF == 1027
            uc.mem_write(so_base + where, struct.pack("<Q", so_base + add))
    return struct.unpack("<Q", uc.mem_read(so_base + tags[25], 8))[0]


def _run_pb_elf(
    so_path: Path,
    app_base: int,
    pages: dict[int, bytes],
    existing_maps: list[tuple[int, int, int, bytes]] | None = None,
    fault_mode: str | None = None,
    fault_write_idx: int | None = None,
):
    """Run libJit_a6700_dsqmenu*.so in Unicorn AArch64; returns (text, pages_after, mmaps, pmem_writes, uc)."""
    SO, STACK, STOP, MMAP_BASE = 0x10000000, 0x20000000, 0x30000000, 0x40000000
    assert app_base > 0x50000000
    X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SO, 0x100000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)

    mapped_ranges: list[tuple[int, int]] = []

    def ensure_page(pg: int):
        for lo, hi in mapped_ranges:
            if lo <= pg < hi:
                return
        mu.mem_map(pg, 0x1000)
        mapped_ranges.append((pg, pg + 0x1000))

    mu.mem_map(app_base, APP_END)
    mapped_ranges.append((app_base, app_base + APP_END))
    for pg, buf in pages.items():
        if not (app_base <= pg < app_base + APP_END):
            ensure_page(pg)
        mu.mem_write(pg, buf)

    mmaps: list[tuple[int, int, int, bytes]] = []
    if existing_maps:
        for base, sz, prot, content in existing_maps:
            mu.mem_map(base, sz)
            mu.mem_write(base, content)
            mapped_ranges.append((base, base + sz))
            mmaps.append((base, sz, prot, content))

    ctor = _load_pb_so(mu, SO, so_path)

    seg0_lo, seg0_hi = app_base, app_base + SEG0_MAP_END
    data_lo, data_hi = app_base + DATA_MAP_START, app_base + APP_END
    maps_bytes = (
        f"{seg0_lo:x}-{seg0_hi:x} r-xp 00000000 fd:00 42 /usr/lib/appFw.so\n"
        f"{data_lo:x}-{data_hi:x} rw-p {DATA_MAP_START - DATA_FOFF_BIAS:08x} fd:00 42 /usr/lib/appFw.so\n"
    ).encode()

    st = {
        "out": bytearray(),
        "pmem_writes": [],
        "mmap_next": MMAP_BASE + len(mmaps) * 0x10000,
        "files": {},
        "next_fd": 10,
        "write_idx": 0,
    }

    def cstr(va):
        out = bytearray()
        while True:
            b = mu.mem_read(va + len(out), 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode()

    def is_app_write(addr: int) -> bool:
        return app_base <= addr < app_base + APP_END + 0x100000

    def svc(uc, *_):
        nr, a = uc.reg_read(X(8)), [uc.reg_read(X(i)) for i in range(6)]
        ret = 0
        if nr == 56:  # openat
            ret = st["next_fd"]
            st["next_fd"] += 1
            st["files"][ret] = [cstr(a[1]), 0]
        elif nr == 57:  # close
            st["files"].pop(a[0], None)
            ret = 0
        elif nr == 63:  # read
            name, pos = st["files"][a[0]]
            chunk = maps_bytes[pos:pos + a[2]] if name == "/proc/self/maps" else b""
            if chunk:
                uc.mem_write(a[1], chunk)
            st["files"][a[0]][1] += len(chunk)
            ret = len(chunk)
        elif nr == 64:  # write
            assert st["files"][a[0]][0].endswith("readcheck_result.txt")
            st["out"] += uc.mem_read(a[1], a[2])
            ret = a[2]
        elif nr == 67:  # pread64
            assert st["files"][a[0]][0] == "/proc/self/mem"
            uc.mem_write(a[1], bytes(uc.mem_read(a[3], a[2])))
            ret = a[2]
        elif nr == 68:  # pwrite64
            assert st["files"][a[0]][0] == "/proc/self/mem"
            target, ln = a[3], a[2]
            data = bytes(uc.mem_read(a[1], ln))
            if is_app_write(target):
                st["write_idx"] += 1
                st["pmem_writes"].append((target, data))
                if fault_write_idx is not None and st["write_idx"] == fault_write_idx:
                    if fault_mode == "eio":
                        ret = -5
                    elif fault_mode == "unseen":
                        ret = ln
                    elif fault_mode == "short":
                        if ln > 1:
                            uc.mem_write(target, data[:-1])
                            ret = ln - 1
                        else:
                            ret = 0
                    else:
                        raise AssertionError(f"unknown fault_mode {fault_mode}")
                else:
                    uc.mem_write(target, data)
                    ret = ln
            else:
                uc.mem_write(target, data)
                ret = ln
        elif nr in (61, 174, 175):  # geteuid / getuid
            ret = 0
        elif nr == 222:  # mmap
            sz = (a[1] + 0xFFF) & ~0xFFF
            va = st["mmap_next"]
            st["mmap_next"] += max(sz, 0x10000)
            mu.mem_map(va, sz)
            mapped_ranges.append((va, va + sz))
            mmaps.append((va, sz, a[2], bytes(sz)))
            ret = va
        elif nr == 215:  # munmap
            ret = 0
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(X(0), ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, svc)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0x80000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.emu_start(ctor, STOP, count=20_000_000)
    assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP

    updated_pages: dict[int, bytes] = {}
    for pg in pages:
        updated_pages[pg] = bytes(mu.mem_read(pg, 0x1000))
    updated_mmaps = [(base, sz, prot, bytes(mu.mem_read(base, sz))) for base, sz, prot, _ in mmaps]
    return st["out"].decode("utf8", "replace"), updated_pages, updated_mmaps, st["pmem_writes"], mu


class DsqMenuA6700Tests(unittest.TestCase):
    def test_libraries_pinned_and_standalone(self):
        self.assertEqual(a6700_run.LEVELS["D36"], 5036)
        self.assertEqual(a6700_run.LEVELS["D37"], 5037)
        self.assertEqual(a6700_run.LEVELS["D38"], 5038)
        self.assertEqual(a6700_run.READ_ONLY_STEPS, ("D36",))
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        want_build = design["block_sha256"][:32]
        self.assertEqual(ct6_level1_run.DESIGN_BUILD.get("dsqmenu_a6700_v1"), want_build)

        so_lower = [v[0].lower() for v in a6700_run.WRITE_STEPS.values()]
        self.assertEqual(len(so_lower), len(set(so_lower)), "case-insensitive duplicate .so names in WRITE_STEPS")
        self.assertEqual(len(a6700_run.LEVELS), len(set(a6700_run.LEVELS.values())), "duplicate numeric LEVELS")

        for step in STEPS:
            self.assertEqual(a6700_run.DESIGN_BUILD[step], want_build)
            name, sha, desc = a6700_run.WRITE_STEPS[step]
            self.assertEqual(a6700_run.PINS[step], (name, sha))
            so = HA67 / name
            self.assertTrue(so.is_file(), so)
            data = so.read_bytes()
            self.assertEqual(c.sha256(data), sha, step)
            self.assertLessEqual(len(data), 65520, step)
            self.assertEqual(struct.unpack_from("<H", data, 0x12)[0], 183, step)  # EM_AARCH64
            self.assertEqual([x for x in _elf_needed(so) if x], [], f"{step} must have zero DT_NEEDED")
            self.assertIn("dsqmenu_a6700_v1", desc)

    def test_design_header_pool_forbidden_and_disjoint(self):
        raw_design = DESIGN.read_text(encoding="utf8")
        design = json.loads(raw_design)
        self.assertEqual(design["design"], "dsqmenu_a6700_v1")
        self.assertEqual(design["steps"], {"check": "D36", "apply": "D37", "putback": "D38"})
        self.assertIn("OFFLINE-EMULATED ONLY", design["status"])
        self.assertIn("100% volatile RAM-only", design["status"])
        hdr = _parse_header()
        self.assertIn('#define PB_DESIGN "dsqmenu_a6700_v1"', hdr["text"])
        self.assertIn("#define PB_MAX 64", hdr["text"])
        self.assertEqual(bytes.fromhex(design["block"]), hdr["block"])
        self.assertEqual(hashlib.sha256(hdr["block"]).hexdigest(), design["block_sha256"])
        self.assertEqual(len(hdr["block"]), 5592)
        self.assertTrue(POOL_H.is_file())
        pool_text = POOL_H.read_text(encoding="utf8")
        self.assertIn("ILCE-6700 2.00", pool_text)
        self.assertIn("#define STATES 9", pool_text)
        for addr in FORBIDDEN_BYTES:
            self.assertNotIn(addr.to_bytes(4, "little"), hdr["block"], hex(addr))

        # Build ID check in a6700_run.write_result
        a6700_run.use("D36")
        good_out = (
            "readcheck 1 level 36\n"
            "== level 36: check (read-only) the sites of dsqmenu_a6700_v1 in appFw.so\n"
            f"build {design['block_sha256'][:32]}\n"
            "== level 36 verdict: READY: every guard is as in the file\n"
            "== done, bytes written before this line: 0\n"
        ).encode()
        res_good = a6700_run.write_result(good_out)
        self.assertEqual(res_good["s3"]["outcome"], "READY")
        self.assertTrue(res_good["s3"]["ok"])
        self.assertEqual(res_good["problems"], 0)

        bad_build = good_out.replace(design["block_sha256"][:32].encode(), b"0" * 32)
        res_bad = a6700_run.write_result(bad_build)
        self.assertFalse(res_bad["s3"]["ok"])
        self.assertGreater(res_bad["problems"], 0)
        a6700_run.use("check")

    def test_cli_wiring_launchers_and_selftests(self):
        self.assertEqual(a6700_apply.STEPS["dsqmenu-check"], ("D36",))
        self.assertEqual(a6700_apply.STEPS["dsqmenu"], ("D36", "D37"))
        self.assertEqual(a6700_apply.STEPS["dsqmenu-putback"], ("D38",))
        self.assertEqual(a6700_apply.one_session_plan(a6700_apply.STEPS["dsqmenu-check"], False), ("D36",))
        self.assertEqual(a6700_apply.one_session_plan(a6700_apply.STEPS["dsqmenu"], False), ("D36", "D37"))
        self.assertEqual(a6700_apply.one_session_plan(a6700_apply.STEPS["dsqmenu-putback"], False), ("D38",))
        self.assertEqual(a6700_apply.one_session_plan(a6700_apply.STEPS["apply"], True)[0], "check")

        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        actions = {tuple(a["args"]): a for a in d["actions"]}
        for arg in ("dsqmenu-check", "dsqmenu", "dsqmenu-putback"):
            self.assertIn((arg,), actions)
            self.assertIn("OFFLINE-EMULATED ONLY", actions[(arg,)]["text"])

        for stem in ("dsqmenu_check", "dsqmenu_apply", "dsqmenu_putback"):
            mac = ROOT / "macos" / f"{stem}.command"
            win = ROOT / "windows" / f"{stem}.cmd"
            self.assertTrue(mac.is_file(), mac)
            self.assertTrue(win.is_file(), win)
            self.assertTrue(os.access(mac, os.X_OK), f"{mac} must be executable")
            raw_mac = mac.read_bytes()
            raw_win = win.read_bytes()
            self.assertNotIn(b"\r\n", raw_mac, f"{mac} must use LF line endings")
            self.assertIn(b"\r\n", raw_win, f"{win} must use CRLF line endings")
            self.assertEqual(raw_win.replace(b"\r\n", b"").find(b"\n"), -1, f"{win} has bare LF")
            self.assertIn(b"OFFLINE-EMULATED ONLY", raw_mac)
            self.assertIn(b"OFFLINE-EMULATED ONLY", raw_win)

        for what, flag in (
            ("dsqmenu-check", "--selftest"),
            ("dsqmenu", "--selftest"),
            ("dsqmenu-putback", "--selftest"),
            ("dsqmenu", "--dry-run"),
            ("dsqmenu-check", "--dry-run"),
            ("dsqmenu-putback", "--dry-run"),
        ):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), what, flag],
                capture_output=True,
                text=True,
                encoding="utf8",
            )
            self.assertEqual(r.returncode, 0, f"{what} {flag}:\n{r.stdout}\n{r.stderr}")

        bad = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), "dsqmenu-check", "--no-screen", "--selftest"],
            capture_output=True,
            text=True,
            encoding="utf8",
        )
        self.assertNotEqual(bad.returncode, 0)

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_elf_lifecycle_synthetic_appfw(self):
        hdr = _parse_header()
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        want_build = design["block_sha256"][:32]
        APP = 0x7F00000000
        so36 = HA67 / a6700_run.WRITE_STEPS["D36"][0]
        so37 = HA67 / a6700_run.WRITE_STEPS["D37"][0]
        so38 = HA67 / a6700_run.WRITE_STEPS["D38"][0]
        stock_pages, node_vas = _build_synthetic_mem(hdr, APP)

        # 1. D36 check on stock -> VERDICT READY, zero writes
        out36, pg36, _, wr36, _ = _run_pb_elf(so36, APP, stock_pages)
        self.assertEqual(wr36, [])
        self.assertIn(f"build {want_build}", out36)
        self.assertIn("== level 36 verdict: READY:", out36)
        self.assertIn("== done, bytes written before this line:", out36)
        self.assertEqual(pg36, stock_pages)

        # 2. D37 apply -> DONE, 1 anonymous RX code + RW data mmap, all sites/ptrs/trees updated
        out37, applied_pages, applied_maps, wr37, mu_applied = _run_pb_elf(so37, APP, stock_pages)
        self.assertIn("DONE: every site holds the target bytes (apply)", out37)
        self.assertEqual(len(applied_maps), 2)
        self.assertGreater(len(wr37), 0)
        for e in hdr["s0"] + hdr["ds"]:
            got = bytes(mu_applied.mem_read(APP + e["va"], e["len"]))
            want = e["changed"] if e["kind"] == 1 else e["stock"]
            self.assertEqual(got, want, f"site {hex(e['va'])}")
        blk_va = applied_maps[0][0]
        for p in hdr["ptrs"]:
            got_q = struct.unpack("<Q", mu_applied.mem_read(APP + p["va"], 8))[0]
            self.assertEqual(got_q, blk_va + p["new_off"], f"ptr {hex(p['va'])}")
        for t in hdr["trees"]:
            got_v = struct.unpack("<i", mu_applied.mem_read(node_vas[(t["va"], t["key"])] + 0x24, 4))[0]
            self.assertEqual(got_v, t["new"])

        # 3. D37 idempotency -> NOTHING TO DO, 0 writes
        out37_id, pg37_id, _, wr37_id, _ = _run_pb_elf(so37, APP, applied_pages, existing_maps=applied_maps)
        self.assertEqual(wr37_id, [])
        self.assertIn("NOTHING TO DO: every site already holds the target bytes (apply)", out37_id)
        self.assertEqual(pg37_id, applied_pages)

        # 4. D36 check after apply with simulated runtime 0x01xxxxxx label slots (in RELRO pb_ds!) -> VERDICT APPLIED
        rt_pages = {k: bytearray(v) for k, v in applied_pages.items()}
        n_labels = 0
        for e in hdr["s0"] + hdr["ds"]:
            if e["kind"] == 2:
                va = APP + e["va"]
                struct.pack_into("<I", rt_pages[va & ~0xFFF], va & 0xFFF, 0x01801234)
                n_labels += 1
        self.assertEqual(n_labels, 12)
        rt_pages_ro = {k: bytes(v) for k, v in rt_pages.items()}

        out36_app, _, _, wr36_app, _ = _run_pb_elf(so36, APP, rt_pages_ro, existing_maps=applied_maps)
        self.assertEqual(wr36_app, [])
        self.assertIn("block in place at", out36_app)
        self.assertIn("12 runtime text", out36_app)
        self.assertIn("== level 36 verdict: APPLIED:", out36_app)

        # 5. D38 putback (including runtime 0x01xxxxxx label slots in pb_ds) -> exact stock restoration
        out38, putback_pages, _, wr38, _ = _run_pb_elf(so38, APP, rt_pages_ro, existing_maps=applied_maps)
        self.assertIn("DONE: every site holds the target bytes (put back)", out38)
        self.assertGreater(len(wr38), 0)
        self.assertEqual(putback_pages, stock_pages)

        # 6. D38 idempotency -> NOTHING TO DO, 0 writes
        out38_id, _, _, wr38_id, _ = _run_pb_elf(so38, APP, putback_pages)
        self.assertEqual(wr38_id, [])
        self.assertIn("NOTHING TO DO: every site already holds the target bytes (put back)", out38_id)

    @unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
    def test_elf_refusals_and_rollbacks(self):
        hdr = _parse_header()
        APP = 0x7F00000000
        so36 = HA67 / a6700_run.WRITE_STEPS["D36"][0]
        so37 = HA67 / a6700_run.WRITE_STEPS["D37"][0]
        so38 = HA67 / a6700_run.WRITE_STEPS["D38"][0]
        stock_pages, node_vas = _build_synthetic_mem(hdr, APP)

        def mutate(pages_in, va: int, val: bytes) -> dict[int, bytes]:
            mut = {k: bytearray(v) for k, v in pages_in.items()}
            for i, b in enumerate(val):
                a = va + i
                mut[a & ~0xFFF][a & 0xFFF] = b
            return {k: bytes(v) for k, v in mut.items()}

        g_s0 = hdr["s0"][0]
        g_ds = next(e for e in hdr["ds"] if e["kind"] == 0)
        s_ds = next(e for e in hdr["ds"] if e["kind"] == 1)
        p_0 = hdr["ptrs"][0]
        t_0 = hdr["trees"][0]
        refusal_cases = [
            ("s0_elf_hdr_guard", mutate(stock_pages, APP + g_s0["va"], b"\xfe" * g_s0["len"])),
            ("ds_guard", mutate(stock_pages, APP + g_ds["va"], b"\xfe" * g_ds["len"])),
            ("ds_site", mutate(stock_pages, APP + s_ds["va"], b"\xfe" * s_ds["len"])),
            ("ptr_other", mutate(stock_pages, APP + p_0["va"], struct.pack("<Q", APP + 0x123456))),
            ("tree_other", mutate(stock_pages, node_vas[(t_0["va"], t_0["key"])] + 0x24, struct.pack("<i", 99999))),
        ]
        for label, bad_pages in refusal_cases:
            with self.subTest(refusal=label):
                o36, _, _, w36, _ = _run_pb_elf(so36, APP, bad_pages)
                self.assertIn("NOT READY", o36)
                self.assertEqual(w36, [])
                for so in (so37, so38):
                    out, _, _, wr, _ = _run_pb_elf(so, APP, bad_pages)
                    self.assertIn("nothing is written", out)
                    self.assertEqual(wr, [])

        _, applied_pages, applied_maps, full_wr37, _ = _run_pb_elf(so37, APP, stock_pages)
        # Put back from state with runtime 0x01xxxxxx labels in RELRO so label undo path is exercised too
        rt_pages = {k: bytearray(v) for k, v in applied_pages.items()}
        for e in hdr["ds"]:
            if e["kind"] == 2:
                va = APP + e["va"]
                struct.pack_into("<I", rt_pages[va & ~0xFFF], va & 0xFFF, 0x01801234)
        rt_applied = {k: bytes(v) for k, v in rt_pages.items()}
        _, _, _, full_wr38, _ = _run_pb_elf(so38, APP, rt_applied, existing_maps=applied_maps)
        n37, n38 = len(full_wr37), len(full_wr38)

        for mode in ("eio", "unseen", "short"):
            for idx in (1, 10, n37 // 2, n37 - 1, n37):
                with self.subTest(op="apply", mode=mode, idx=idx):
                    out, pg, _, _, _ = _run_pb_elf(so37, APP, stock_pages, fault_mode=mode, fault_write_idx=idx)
                    self.assertIn("NOT DONE:", out)
                    self.assertNotIn("UNDO INCOMPLETE", out)
                    self.assertEqual(pg, stock_pages)

        for mode in ("eio", "unseen"):
            for idx in (1, 5, n38 // 2, n38 - 1, n38):
                with self.subTest(op="putback", mode=mode, idx=idx):
                    out, pg, _, _, _ = _run_pb_elf(
                        so38, APP, rt_applied, existing_maps=applied_maps, fault_mode=mode, fault_write_idx=idx
                    )
                    self.assertIn("NOT DONE:", out)
                    self.assertNotIn("UNDO INCOMPLETE", out)
                    self.assertEqual(pg, rt_applied)

    def test_real_firmware_emulation_and_elf(self):
        fw = _find_fw_files()
        if fw is None:
            self.skipTest("A6700_APPFW / A6700_CPAPP_B not configured")
        appfw_p, libobj_p, cpapp_p = fw
        appfw = appfw_p.read_bytes()
        libobj = libobj_p.read_bytes()
        cpapp = cpapp_p.read_bytes()

        opt_idx, elf_meta = bds.verify_appfw_and_libobj(appfw, libobj)
        words, cp_rows = bds.build_cp_descriptors(cpapp)
        bds.rows_global = cp_rows
        labs, g_sget = bds.build_pool_h(appfw, libobj, opt_idx, words, cp_rows)
        rows_blob = bds.build_rows_blob(appfw, opt_idx)
        image, entries = bds.compile_block(rows_blob)
        geom = bds.emulate_cp_geometry(cpapp, cp_rows)
        doc = bds.build_design_json(appfw, cpapp, opt_idx, labs, image, entries, cp_rows, elf_meta, geom)
        committed_doc = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(doc["block_sha256"], committed_doc["block_sha256"])
        self.assertEqual(len(geom), 9)
        self.assertEqual(bds.run_block_emulation(image, entries, cpapp, libobj, cp_rows, opt_idx, labs, g_sget), 109)
        self.assertEqual(bds.emulate_appfw_menu(appfw, doc, libobj, cpapp, cp_rows, opt_idx, labs, g_sget), 6)

        # Full D36 -> D37 -> D36 -> D38 on real initialized appFw.so memory (PT_LOAD + menu_tables_static_init)
        from elftools.elf.elffile import ELFFile
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

        ef = ELFFile(io.BytesIO(appfw))
        APP = 0x7F00000000
        loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
        max_end = max(s["p_vaddr"] + s["p_memsz"] for s in loads)
        APP_MEM_SZ = (max_end + 0xFFFF) & ~0xFFFF
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(A.UC_ARM64_REG_CPACR_EL1, uc.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
        uc.mem_map(APP, APP_MEM_SZ)
        segs = []
        for s in loads:
            segs.append((APP + s["p_vaddr"], APP + s["p_vaddr"] + s["p_memsz"], s["p_offset"], s["p_flags"]))
            uc.mem_write(APP + s["p_vaddr"], appfw[s["p_offset"]:s["p_offset"] + s["p_filesz"]])
        rela = ef.get_section_by_name(".rela.dyn")
        if rela:
            for r in rela.iter_relocations():
                if r["r_info_type"] == 1027:
                    uc.mem_write(APP + r["r_offset"], struct.pack("<Q", APP + r["r_addend"]))

        STACK_INIT, STOP_INIT, BRK_INIT = 0x20000000, 0x30000000, [0x40000000]
        uc.mem_map(STACK_INIT, 0x100000)
        uc.mem_map(STOP_INIT, 0x1000)
        uc.mem_map(BRK_INIT[0], 0x4000000)
        plt = ef.get_section_by_name(".plt")
        pltr = (APP + plt["sh_addr"], APP + plt["sh_addr"] + plt["sh_size"])
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True
        rel_plt = ef.get_section_by_name(".rela.plt")
        dynsym = ef.get_section_by_name(".dynsym")
        got_sym = {APP + r["r_offset"]: dynsym.get_symbol(r["r_info_sym"]).name for r in rel_plt.iter_relocations()}
        plt_name = {}
        for i in range(plt["sh_addr"], plt["sh_addr"] + plt["sh_size"], 4):
            ins = list(md.disasm(appfw[i:i + 8], APP + i))
            if len(ins) == 2 and ins[0].mnemonic == "adrp" and ins[1].mnemonic == "ldr":
                sym = got_sym.get(ins[0].operands[1].imm + ins[1].operands[1].mem.disp)
                if sym:
                    plt_name[APP + i] = sym

        rq = lambda a: struct.unpack("<Q", uc.mem_read(a, 8))[0]
        wq = lambda a, v: uc.mem_write(a, struct.pack("<Q", v))
        color = lambda x: struct.unpack("<I", uc.mem_read(x, 4))[0]
        set_color = lambda x, col: uc.mem_write(x, struct.pack("<I", col))

        def rot_left(x, root_ptr):
            y = rq(x + 24)
            wq(x + 24, rq(y + 16))
            if rq(y + 16):
                wq(rq(y + 16) + 8, x)
            wq(y + 8, rq(x + 8))
            if x == rq(root_ptr):
                wq(root_ptr, y)
            elif x == rq(rq(x + 8) + 16):
                wq(rq(x + 8) + 16, y)
            else:
                wq(rq(x + 8) + 24, y)
            wq(y + 16, x)
            wq(x + 8, y)

        def rot_right(x, root_ptr):
            y = rq(x + 16)
            wq(x + 16, rq(y + 24))
            if rq(y + 24):
                wq(rq(y + 24) + 8, x)
            wq(y + 8, rq(x + 8))
            if x == rq(root_ptr):
                wq(root_ptr, y)
            elif x == rq(rq(x + 8) + 24):
                wq(rq(x + 8) + 24, y)
            else:
                wq(rq(x + 8) + 16, y)
            wq(y + 24, x)
            wq(x + 8, y)

        def on_plt_init(u, addr, _sz, _):
            nm = plt_name.get(addr, "")
            if nm == "_Znwm":
                sz = u.reg_read(A.UC_ARM64_REG_X0)
                p = BRK_INIT[0]
                BRK_INIT[0] += (sz + 15) & ~15
                u.reg_write(A.UC_ARM64_REG_X0, p)
            elif "insert_and_rebalance" in nm:
                left, n, p, h = (u.reg_read(getattr(A, f"UC_ARM64_REG_X{k}")) for k in range(4))
                set_color(n, 0)
                wq(n + 8, p); wq(n + 16, 0); wq(n + 24, 0)
                if left & 1:
                    wq(p + 16, n)
                    if p == h:
                        wq(h + 8, n); wq(h + 24, n)
                    elif p == rq(h + 16):
                        wq(h + 16, n)
                else:
                    wq(p + 24, n)
                    if p == rq(h + 24):
                        wq(h + 24, n)
                x = n
                root_ptr = h + 8
                while x != rq(root_ptr) and color(rq(x + 8)) == 0:
                    xp = rq(x + 8)
                    xpp = rq(xp + 8)
                    if xp == rq(xpp + 16):
                        y = rq(xpp + 24)
                        if y and color(y) == 0:
                            set_color(xp, 1); set_color(y, 1); set_color(xpp, 0)
                            x = xpp
                        else:
                            if x == rq(xp + 24):
                                x = xp
                                rot_left(x, root_ptr)
                                xp = rq(x + 8); xpp = rq(xp + 8)
                            set_color(xp, 1); set_color(xpp, 0)
                            rot_right(xpp, root_ptr)
                    else:
                        y = rq(xpp + 16)
                        if y and color(y) == 0:
                            set_color(xp, 1); set_color(y, 1); set_color(xpp, 0)
                            x = xpp
                        else:
                            if x == rq(xp + 16):
                                x = xp
                                rot_right(x, root_ptr)
                                xp = rq(x + 8); xpp = rq(xp + 8)
                            set_color(xp, 1); set_color(xpp, 0)
                            rot_left(xpp, root_ptr)
                set_color(rq(root_ptr), 1)
            elif "Rb_tree_increment" in nm:
                n = u.reg_read(A.UC_ARM64_REG_X0)
                if rq(n + 24):
                    n = rq(n + 24)
                    while rq(n + 16):
                        n = rq(n + 16)
                else:
                    y = rq(n + 8)
                    while n == rq(y + 24):
                        n, y = y, rq(y + 8)
                    if rq(n + 24) != y:
                        n = y
                u.reg_write(A.UC_ARM64_REG_X0, n)
            elif "Rb_tree_decrement" in nm:
                n = u.reg_read(A.UC_ARM64_REG_X0)
                if struct.unpack("<I", u.mem_read(n, 4))[0] == 0 and rq(rq(n + 8) + 8) == n:
                    n = rq(n + 24)
                elif rq(n + 16):
                    y = rq(n + 16)
                    while rq(y + 24):
                        y = rq(y + 24)
                    n = y
                else:
                    y = rq(n + 8)
                    while n == rq(y + 16):
                        n, y = y, rq(y + 8)
                    n = y
                u.reg_write(A.UC_ARM64_REG_X0, n)
            elif nm in ("memcpy", "memmove"):
                dst, src, ln = (u.reg_read(getattr(A, f"UC_ARM64_REG_X{k}")) for k in range(3))
                if ln:
                    u.mem_write(dst, bytes(u.mem_read(src, ln)))
                u.reg_write(A.UC_ARM64_REG_X0, dst)
            elif nm == "memset":
                dst, val, ln = (u.reg_read(getattr(A, f"UC_ARM64_REG_X{k}")) for k in range(3))
                if ln:
                    u.mem_write(dst, bytes([val & 0xFF]) * ln)
                u.reg_write(A.UC_ARM64_REG_X0, dst)
            u.reg_write(A.UC_ARM64_REG_PC, u.reg_read(A.UC_ARM64_REG_X30))

        uc.hook_add(UC_HOOK_CODE, on_plt_init, begin=pltr[0], end=pltr[1])
        uc.reg_write(A.UC_ARM64_REG_SP, STACK_INIT + 0x80000)
        uc.reg_write(A.UC_ARM64_REG_X30, STOP_INIT)
        uc.emu_start(APP + MENU_STATIC_INIT, STOP_INIT, count=50_000_000)
        self.assertEqual(uc.reg_read(A.UC_ARM64_REG_PC), STOP_INIT)

        snap_s0 = [(int(e["va"], 16), e["len"], bytes(uc.mem_read(APP + int(e["va"], 16), e["len"]))) for e in doc["s0_patches"]]
        snap_ds = [(int(e["va"], 16), e["len"], bytes(uc.mem_read(APP + int(e["va"], 16), e["len"]))) for e in doc["ds_patches"] + doc["label_slots"]]
        snap_ptr = [(int(p["va"], 16), bytes(uc.mem_read(APP + int(p["va"], 16), 8))) for p in doc["ptrs"]]

        map_lines = []
        for lo, hi, foff, flags in segs:
            perm = ("r" if flags & 4 else "-") + ("w" if flags & 2 else "-") + ("x" if flags & 1 else "-") + "p"
            map_lines.append(f"{lo & ~0xFFF:x}-{(hi + 0xFFF) & ~0xFFF:x} {perm} {foff & ~0xFFF:08x} fd:00 42 /usr/lib/appFw.so\n")
        maps_real = "".join(map_lines).encode()

        SO_BASE, MMAP_VA = [0x10000000], [0x50000000]

        def run_in_live_uc(so_path: Path) -> bytes:
            base = SO_BASE[0]
            SO_BASE[0] += 0x100000
            uc.mem_map(base, 0x100000)
            ctor = _load_pb_so(uc, base, so_path)
            state = {"out": bytearray(), "files": {}, "fd": 10}
            X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")

            def cstr(va):
                b = bytearray()
                while (c0 := uc.mem_read(va + len(b), 1)[0]):
                    b.append(c0)
                return b.decode()

            def svc(u, *_):
                nr, a = u.reg_read(X(8)), [u.reg_read(X(i)) for i in range(6)]
                ret = 0
                if nr == 56:
                    ret = state["fd"]
                    state["fd"] += 1
                    state["files"][ret] = [cstr(a[1]), 0]
                elif nr == 57:
                    state["files"].pop(a[0], None)
                elif nr == 63:
                    nm, pos = state["files"][a[0]]
                    chunk = maps_real[pos:pos + a[2]] if nm == "/proc/self/maps" else b""
                    if chunk:
                        u.mem_write(a[1], chunk)
                    state["files"][a[0]][1] += len(chunk)
                    ret = len(chunk)
                elif nr == 64:
                    state["out"] += u.mem_read(a[1], a[2])
                    ret = a[2]
                elif nr == 67:
                    u.mem_write(a[1], bytes(u.mem_read(a[3], a[2])))
                    ret = a[2]
                elif nr == 68:
                    u.mem_write(a[3], bytes(u.mem_read(a[1], a[2])))
                    ret = a[2]
                elif nr in (61, 174, 175):
                    ret = 0
                elif nr == 222:
                    sz = (a[1] + 0xFFF) & ~0xFFF
                    va = MMAP_VA[0]
                    MMAP_VA[0] += max(sz, 0x10000)
                    u.mem_map(va, sz)
                    ret = va
                elif nr == 215:
                    ret = 0
                else:
                    raise AssertionError(f"unexpected svc {nr}")
                u.reg_write(X(0), ret & 0xFFFFFFFFFFFFFFFF)

            hk = uc.hook_add(UC_HOOK_INTR, svc)
            try:
                uc.reg_write(A.UC_ARM64_REG_SP, STACK_INIT + 0x80000)
                uc.reg_write(A.UC_ARM64_REG_X30, STOP_INIT)
                uc.emu_start(ctor, STOP_INIT, count=20_000_000)
                pc_now = uc.reg_read(A.UC_ARM64_REG_PC)
                self.assertEqual(pc_now, STOP_INIT, f"pc={pc_now:#x}\n{state['out'].decode('utf8', 'replace')[-1500:]}")
            finally:
                uc.hook_del(hk)
            return bytes(state["out"])

        so36 = HA67 / a6700_run.WRITE_STEPS["D36"][0]
        so37 = HA67 / a6700_run.WRITE_STEPS["D37"][0]
        so38 = HA67 / a6700_run.WRITE_STEPS["D38"][0]

        out_pre = run_in_live_uc(so36)
        self.assertIn(b"== level 36 verdict: READY:", out_pre)
        a6700_run.use("D36")
        r_pre = a6700_run.write_result(out_pre)
        self.assertEqual(r_pre["s3"]["outcome"], "READY")
        self.assertTrue(r_pre["s3"]["ok"])
        self.assertEqual(r_pre["problems"], 0)
        self.assertTrue(r_pre["header_ok"])
        self.assertTrue(r_pre["complete"])

        out_apply = run_in_live_uc(so37)
        self.assertIn(b"DONE: every site holds the target bytes (apply)", out_apply)
        a6700_run.use("D37")
        r_apply = a6700_run.write_result(out_apply)
        self.assertEqual(r_apply["s3"]["outcome"], "DONE")
        self.assertTrue(r_apply["s3"]["ok"])
        self.assertEqual(r_apply["problems"], 0)

        out_post = run_in_live_uc(so36)
        self.assertIn(b"== level 36 verdict: APPLIED:", out_post)
        self.assertIn(b"sites: 0 stock, 47 target; label slots: 0 runtime text, 12 the file's", out_post)
        a6700_run.use("D36")
        r_post = a6700_run.write_result(out_post)
        self.assertEqual(r_post["s3"]["outcome"], "APPLIED")
        self.assertTrue(r_post["s3"]["ok"])
        self.assertEqual(r_post["problems"], 0)

        out_put = run_in_live_uc(so38)
        self.assertIn(b"DONE: every site holds the target bytes (put back)", out_put)
        a6700_run.use("D38")
        r_put = a6700_run.write_result(out_put)
        self.assertEqual(r_put["s3"]["outcome"], "DONE")
        self.assertTrue(r_put["s3"]["ok"])
        self.assertEqual(r_put["problems"], 0)
        a6700_run.use("check")

        for va, ln, old_b in snap_s0 + snap_ds:
            self.assertEqual(bytes(uc.mem_read(APP + va, ln)), old_b, hex(va))
        for va, old_q in snap_ptr:
            self.assertEqual(bytes(uc.mem_read(APP + va, 8)), old_q, hex(va))


if __name__ == "__main__":
    unittest.main()
