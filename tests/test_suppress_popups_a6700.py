# SPDX-License-Identifier: GPL-3.0-only
"""Offline Unicorn and lifecycle tests for suppress_popups on Sony A6700 (ILCE-6700, firmware 2.00).

Covers Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  - hs10bit_a6700_v1 (68 sites: 55 seg0 + 13 .data.rel.ro, 0x3e1 -> 0x42b): immediate in RAM
  - ntscpal_a6700_v1 (2 sites, 0x325 / 0x32d): warm standby/resume cycles only

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import a6700_run as F  # noqa: E402

CONTRIB = ROOT / "contrib/a6700/suppress_popups"
DESIGNS = ROOT / "windows/tools/modding/designs"
S3 = CT6 / "helper_a6700"
LIB_MAX = 65520
SEG1_DELTA = 0x10000

NTSC1_SNIP = (0x02883B3C, bytes.fromhex(
    "150040b9e00313aa96ce229415070034f90400343f070071e0040054147c00f0766d00f0946e0191d6b23e91e10314aa"
    "e00316aa021b8052137c00f035b200d07342049198573694b5a21891e10313aae00315aa94573694e10314aae00316aa"
    "021b8052c3463694e10313aae00315aac0463694021b8052606d00f0e10314aa00f03e91ac9cbb97606d00f0e10313aa"
    "00343f91a89cbb9700d490522000a0728d9ebb973dac339460ffff17a264805236ffff17a265805234ffff17e00314aa"
))
NTSC2_SNIP = (0x02883FC4, bytes.fromhex(
    "150040b9e00313aa74cd229455040034790300343f070071a0030054147c00f0766d00f0946e0191d6b23e91e10314aa"
    "e00316aa22398052137c00f035b200b07342049176563694b5a21891e10313aae00315aa72563694e10314aae00316aa"
    "22398052a1453694e10313aae00315aa9e45369422398052defeff17a2648052df060071e1c3ff5438ffff17a2658052"
    "fcffff17df06007161deff546285805232ffff17"
))
HS_REC_SNIP = (0x021BA984, bytes.fromhex(
    "ff020371e1020054207c8052e30314aaa2130191a1030191a04300b960858052a0830829e00315aa4bffff970d000014"
    "7fca007180fdff547fee107140fdff54d9ffff17e00314aabc812d94e103162ae00314aa0c482f94e00314aabb812d94"
    "a0464091019c4cb9"
))
HS_FMT_SNIP = (0x021C9794, bytes.fromhex(
    "df02037161040054207c805296464091d6822c91b8030191a04300b960858052e20318aaa0830829a09645f9010040f9"
    "230040f9e10316aa60003fd6a04740b91fac107160020054a09645f9b7130191e30318aae20317aa010040f9240440f9"
    "e10316aa80003fd6a04b40b91fac107100010054a09645f9e30317aae20313aa010040f9240440f9e10316aa80003fd6"
    "a19e4cb9e00314aa"
))
HS_GET1_SNIP = (0x02377230, bytes.fromhex("9f12007140528052347c80529402801ae003142af51340f9f35341a9fd7bc4a8c0035fd6"))
HS_GET6_SNIP = (0x02377488, bytes.fromhex("000040b91f000071207c8052641a407a338480527302801ae00314aa3e003794e003132af35341a9fd7bc3a8c0035fd6"))
HS_OP5_SNIP = (0x0257A138, bytes.fromhex("fd7bbea9fd030091f30b00f9f30300aa600000b4257c8052aefdff97e00313aaf30b40f9fd7bc2a8c0035fd6"))


def _build_appfw_pages(design: dict, patched: bool = False) -> dict[int, bytearray]:
    pages: dict[int, bytearray] = {}

    def put_bytes(off: int, data: bytes) -> None:
        for i, b in enumerate(data):
            p = (off + i) & ~0xFFF
            if p not in pages:
                pages[p] = bytearray(b"\x00" * 0x1000)
            pages[p][(off + i) & 0xFFF] = b

    for g in design["guards"]:
        put_bytes(int(g["file_off"], 16), bytes.fromhex(g["expected"]))
    for p in design["patches"]:
        put_bytes(int(p["file_off"], 16), bytes.fromhex(p["new" if patched else "old"]))
    return pages


def _read_appfw(pages: dict[int, bytearray], off: int, n: int) -> bytes:
    return bytes(pages[(off + i) & ~0xFFF][(off + i) & 0xFFF] for i in range(n))


def _va_to_foff(va: int) -> int:
    return va if va < 0x04499AA0 else va - SEG1_DELTA


def _emulate_pb_elf(so_path: Path, pages: dict[int, bytearray], fail_on_pwrite_idx: int | None = None) -> tuple[str, int]:
    AP_BASE = 0x10000000
    SEG0_END = AP_BASE + 0x04489000
    SEG1_BEG = AP_BASE + 0x04499000
    SEG1_END = AP_BASE + 0x148E9000
    ELF_BASE = 0x20000000
    STACK_TOP = 0x210F0000
    STOP_ADDR = 0x22000000

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(ELF_BASE, 0x40000)
    mu.mem_map(0x21000000, 0x100000)
    mu.mem_map(STOP_ADDR, 0x1000)
    mu.mem_write(STOP_ADDR, b"\xc0\x03\x5f\xd6")

    raw = so_path.read_bytes()
    with so_path.open("rb") as f:
        ef = ELFFile(f)
        for seg in ef.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                mu.mem_write(ELF_BASE + seg["p_vaddr"], raw[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]])
        rela = ef.get_section_by_name(".rela.dyn")
        if rela:
            for r in rela.iter_relocations():
                if r["r_info_type"] == 1027:
                    mu.mem_write(ELF_BASE + r["r_offset"], struct.pack("<Q", ELF_BASE + r["r_addend"]))
        ia_sec = ef.get_section_by_name(".init_array")
        ia = mu.mem_read(ELF_BASE + ia_sec["sh_addr"], ia_sec["sh_size"])
        inits = [struct.unpack_from("<Q", ia, i)[0] for i in range(0, len(ia), 8) if struct.unpack_from("<Q", ia, i)[0]]

    maps_bytes = (
        f"{AP_BASE:x}-{SEG0_END:x} r-xp 00000000 00:00 1 /usr/lib/appFw.so\n"
        f"{SEG1_BEG:x}-{SEG1_END:x} rw-p 04489000 00:00 1 /usr/lib/appFw.so\n"
    ).encode("ascii")
    fds: dict[int, tuple[str, int]] = {}
    nxt = [10]
    out = bytearray()
    pwrite_calls = [0]

    def cstr(ptr: int) -> str:
        b = bytearray()
        while len(b) < 256:
            ch = mu.mem_read(ptr + len(b), 1)[0]
            if ch == 0:
                break
            b.append(ch)
        return b.decode("utf8", errors="replace")

    def on_intr(uc, intno, _ud):
        if intno != 2:
            uc.emu_stop()
            return
        nr = uc.reg_read(A.UC_ARM64_REG_X8)
        x0, x1, x2, x3 = (uc.reg_read(r) for r in (A.UC_ARM64_REG_X0, A.UC_ARM64_REG_X1, A.UC_ARM64_REG_X2, A.UC_ARM64_REG_X3))
        if nr == 56:
            path = cstr(x1)
            fd = nxt[0]
            nxt[0] += 1
            fds[fd] = (path, 0)
            uc.reg_write(A.UC_ARM64_REG_X0, fd)
        elif nr == 57:
            fds.pop(x0, None)
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
        elif nr == 63:
            path, pos = fds.get(x0, ("", 0))
            if path == "/proc/self/maps":
                chunk = maps_bytes[pos:pos + x2]
                mu.mem_write(x1, chunk)
                fds[x0] = (path, pos + len(chunk))
                uc.reg_write(A.UC_ARM64_REG_X0, len(chunk))
            else:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
        elif nr == 64:
            out.extend(mu.mem_read(x1, x2))
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 67:
            off = _va_to_foff(x3 - AP_BASE)
            mu.mem_write(x1, _read_appfw(pages, off, x2))
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 68:
            pwrite_calls[0] += 1
            if fail_on_pwrite_idx is not None and pwrite_calls[0] == fail_on_pwrite_idx:
                uc.reg_write(A.UC_ARM64_REG_X0, (-5) & 0xFFFFFFFFFFFFFFFF)
                return
            off = _va_to_foff(x3 - AP_BASE)
            buf = bytes(mu.mem_read(x1, x2))
            for i, b in enumerate(buf):
                p = (off + i) & ~0xFFF
                if p not in pages:
                    pages[p] = bytearray(b"\x00" * 0x1000)
                pages[p][(off + i) & 0xFFF] = b
            uc.reg_write(A.UC_ARM64_REG_X0, x2)
        elif nr == 175:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(A.UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_intr)
    for fn in inits:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP_ADDR)
        mu.emu_start(fn, STOP_ADDR, count=500000)
    return out.decode("utf8", errors="replace"), pwrite_calls[0]


def _patch_snippet(base: int, snip: bytes, patches: list[dict]) -> bytes:
    buf = bytearray(snip)
    for p in patches:
        va = int(p["va"], 16)
        if base <= va < base + len(buf):
            buf[va - base:va - base + 4] = bytes.fromhex(p["new"])
    return bytes(buf)


def _emu_ntsc_site(snip_tuple: tuple[int, bytes], patch_list: list[dict], patched: bool, w21: int, sys_val: int) -> tuple[str, int | None]:
    base, snip = snip_tuple
    code = _patch_snippet(base, snip, patch_list) if patched else snip
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for mbase in (0x2883000, 0x2884000, 0x7000000):
        mu.mem_map(mbase, 0x1000)
    mu.mem_write(base, code)
    start = base + 0xC
    stop_caution = 0x28838C4
    stop_skip = 0x2883C28 if base == 0x02883B3C else 0x2884058
    for a in (stop_caution, stop_skip):
        mu.mem_write(a, b"\xc0\x03\x5f\xd6")
    mu.reg_write(A.UC_ARM64_REG_SP, 0x7000800)
    mu.reg_write(A.UC_ARM64_REG_X29, 0x7000000)
    mu.reg_write(A.UC_ARM64_REG_W21, w21)
    mu.reg_write(A.UC_ARM64_REG_W22, 0)
    mu.reg_write(A.UC_ARM64_REG_W25, sys_val)
    mu.reg_write(A.UC_ARM64_REG_X30, stop_skip)

    outcome: list[tuple[str, int | None]] = []

    def on_code(uc, addr, _sz, _ud):
        if addr == stop_caution:
            outcome.append(("caution", uc.reg_read(A.UC_ARM64_REG_W2)))
            uc.emu_stop()
        elif addr == stop_skip:
            outcome.append(("skipped", None))
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.emu_start(start, stop_skip + 4, count=64)
    return outcome[0] if outcome else ("timeout", None)


class SuppressPopupsA6700Tests(unittest.TestCase):
    def _load(self, name: str) -> tuple[dict, dict]:
        d = json.loads((DESIGNS / f"{name}.json").read_text(encoding="utf8"))
        c_d = json.loads((CONTRIB / f"{name}.json").read_text(encoding="utf8"))
        return d, c_d

    def test_designs_headers_elfs_and_leak_scan(self):
        leak_needles = (
            b"/" + b"Users/",
            b"." + b"paradev",
            b"camera_" + b"private",
            b"D08D601F" + b"53D9",
        )
        step_map = {
            "hs10bit_a6700_v1": ("HS36", "HS37", "HS38", 68, 29, "a531e5d732f3a05ad44825c517f8f0af"),
            "ntscpal_a6700_v1": ("NP36", "NP37", "NP38", 2, 5, "fdc7575e2328d0d0e9d992607d2115d7"),
        }
        for name, (k36, k37, k38, n_patches, n_guards, build_id) in step_map.items():
            d, c_d = self._load(name)
            self.assertEqual(d, c_d)
            self.assertEqual(len(d["patches"]), n_patches)
            self.assertEqual(len(d["guards"]), n_guards)
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            self.assertFalse(d["persistent_writes"])

            hdr = (CONTRIB / f"expected_pb_{name}.h").read_text(encoding="utf8")
            self.assertIn(f'#define PB_DESIGN "{name}"', hdr)
            self.assertIn(f'#define PB_BUILD_ID "{build_id}"', hdr)

            for k in (k36, k37, k38):
                so_name, pin_sha, _ = F.WRITE_STEPS[k]
                so_path = S3 / so_name
                self.assertTrue(so_path.is_file(), so_name)
                raw = so_path.read_bytes()
                self.assertLessEqual(len(raw), LIB_MAX, so_name)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), pin_sha, so_name)
                with so_path.open("rb") as f:
                    ef = ELFFile(f)
                    dyn = ef.get_section_by_name(".dynamic")
                    needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"] if dyn else []
                    self.assertEqual(needed, [], so_name)
                for needle in leak_needles:
                    self.assertNotIn(needle, raw, f"leak {needle!r} in {so_name}")

    def test_zero_overlap_with_all_existing_designs(self):
        ours: list[tuple[int, int, str]] = []
        for name in ("hs10bit_a6700_v1", "ntscpal_a6700_v1"):
            d, _ = self._load(name)
            for p in d["patches"]:
                off = int(p["file_off"], 16)
                ours.append((off, off + 4, f"{name}:{p['id']}"))
        for i, (s1, e1, n1) in enumerate(ours):
            for s2, e2, n2 in ours[i + 1:]:
                self.assertFalse(s1 < e2 and s2 < e1, f"{n1} overlaps {n2}")
        for jp in DESIGNS.glob("*.json"):
            if jp.stem in ("hs10bit_a6700_v1", "ntscpal_a6700_v1"):
                continue
            doc = json.loads(jp.read_text(encoding="utf8"))
            for key in ("patches", "s0_patches", "ds_patches"):
                for item in doc.get(key, []):
                    if not isinstance(item, dict) or item.get("binary", "appFw.so") != "appFw.so" or "file_off" not in item:
                        continue
                    off = int(str(item["file_off"]), 16)
                    ln = len(bytes.fromhex(item["old"].replace("0x", ""))) if isinstance(item.get("old"), str) else int(item.get("length", 4))
                    for s1, e1, n1 in ours:
                        self.assertFalse(s1 < off + ln and off < e1, f"{n1} overlaps {jp.name} @ {off:#x}")

    def test_unicorn_elf_check_apply_putback_refusal_rollback(self):
        saved_which = F.WHICH
        try:
            for name, (k36, k37, k38) in (
                ("hs10bit_a6700_v1", ("HS36", "HS37", "HS38")),
                ("ntscpal_a6700_v1", ("NP36", "NP37", "NP38")),
            ):
                d, _ = self._load(name)
                stock_pages = _build_appfw_pages(d, patched=False)
                pages = {k: bytearray(v) for k, v in stock_pages.items()}

                F.WHICH = k36
                so36 = S3 / F.WRITE_STEPS[k36][0]
                txt36, wr36 = _emulate_pb_elf(so36, pages)
                self.assertEqual(wr36, 0)
                r36 = F.write_result(txt36.encode("utf8"))
                self.assertTrue(r36["complete"])
                self.assertEqual(r36["s3"]["outcome"], "READY")
                self.assertTrue(r36["s3"]["ok"])

                F.WHICH = k37
                so37 = S3 / F.WRITE_STEPS[k37][0]
                txt37, _ = _emulate_pb_elf(so37, pages)
                r37 = F.write_result(txt37.encode("utf8"))
                self.assertTrue(r37["complete"])
                self.assertEqual(r37["s3"]["outcome"], "DONE")
                self.assertTrue(r37["s3"]["ok"])
                for p in d["patches"]:
                    self.assertEqual(_read_appfw(pages, int(p["file_off"], 16), 4), bytes.fromhex(p["new"]))
                for g in d["guards"]:
                    self.assertEqual(_read_appfw(pages, int(g["file_off"], 16), g["len"]), bytes.fromhex(g["expected"]))

                F.WHICH = k36
                txt36_app, _ = _emulate_pb_elf(so36, pages)
                self.assertEqual(F.write_result(txt36_app.encode("utf8"))["s3"]["outcome"], "APPLIED")

                F.WHICH = k37
                txt37_idem, wr37_idem = _emulate_pb_elf(so37, pages)
                self.assertEqual(wr37_idem, 0)
                self.assertEqual(F.write_result(txt37_idem.encode("utf8"))["s3"]["outcome"], "NOTHING TO DO")

                F.WHICH = k38
                so38 = S3 / F.WRITE_STEPS[k38][0]
                txt38, _ = _emulate_pb_elf(so38, pages)
                r38 = F.write_result(txt38.encode("utf8"))
                self.assertTrue(r38["complete"])
                self.assertEqual(r38["s3"]["outcome"], "DONE")
                self.assertEqual(pages, stock_pages)

                txt38_idem, wr38_idem = _emulate_pb_elf(so38, pages)
                self.assertEqual(wr38_idem, 0)
                self.assertEqual(F.write_result(txt38_idem.encode("utf8"))["s3"]["outcome"], "NOTHING TO DO")

                bad_pages = {k: bytearray(v) for k, v in stock_pages.items()}
                g_off = int(d["guards"][1]["file_off"], 16)
                bad_pages[g_off & ~0xFFF][g_off & 0xFFF] ^= 0xFF
                F.WHICH = k37
                txt_ref, wr_ref = _emulate_pb_elf(so37, bad_pages)
                self.assertEqual(wr_ref, 0)
                self.assertIn("!! refused:", txt_ref)

                rb_pages = {k: bytearray(v) for k, v in stock_pages.items()}
                txt_rb, _ = _emulate_pb_elf(so37, rb_pages, fail_on_pwrite_idx=2)
                self.assertIn("NOT DONE: a step failed; every site this run touched was put back", txt_rb)
                self.assertEqual(rb_pages, stock_pages)
        finally:
            F.WHICH = saved_which

    def test_unicorn_execution_proof_ntscpal_and_hs10bit(self):
        d_ntsc, _ = self._load("ntscpal_a6700_v1")
        d_hs, _ = self._load("hs10bit_a6700_v1")

        for snip in (NTSC1_SNIP, NTSC2_SNIP):
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], False, w21=1, sys_val=0), ("caution", 0x325))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], False, w21=1, sys_val=1), ("caution", 0x32D))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], True, w21=1, sys_val=0), ("skipped", None))
            self.assertEqual(_emu_ntsc_site(snip, d_ntsc["patches"], True, w21=1, sys_val=1), ("skipped", None))

        # hs10bit Rec Setting caller (0x21ba988)
        for patched, expected in ((False, "caution_0x3e1"), (True, "skipped")):
            base, snip = HS_REC_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x21BA000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x021BA9E4, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
            mu.reg_write(A.UC_ARM64_REG_W23, 0xC0)
            seen = []

            def on_rec(uc, addr, _sz, _ud):
                if addr == 0x021BA990:
                    seen.append(f"caution_{uc.reg_read(A.UC_ARM64_REG_W0):#x}")
                    uc.emu_stop()
                elif addr == 0x021BA9E4:
                    seen.append("skipped")
                    uc.emu_stop()

            mu.hook_add(UC_HOOK_CODE, on_rec)
            mu.emu_start(base, 0x021BA9E8, count=32)
            self.assertEqual(seen, [expected])

        # hs10bit File Format 0xc0 caller (0x21c9798)
        for patched, expected in ((False, "caution_0x3e1"), (True, "skipped")):
            base, snip = HS_FMT_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x21C9000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x021C9824, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X29, 0x7001000)
            mu.reg_write(A.UC_ARM64_REG_W22, 0xC0)
            seen = []

            def on_fmt(uc, addr, _sz, _ud):
                if addr == 0x021C97A0:
                    seen.append(f"caution_{uc.reg_read(A.UC_ARM64_REG_W0):#x}")
                    uc.emu_stop()
                elif addr == 0x021C9824:
                    seen.append("skipped")
                    uc.emu_stop()

            mu.hook_add(UC_HOOK_CODE, on_fmt)
            mu.emu_start(base, 0x021C9828, count=32)
            self.assertEqual(seen, [expected])

        # Getter 1 (csel on w20 == 4)
        for patched, w20, want in ((False, 4, 0x3E1), (True, 4, 0x42B), (False, 0, 0x292), (True, 0, 0x292)):
            base, snip = HS_GET1_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x2377000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_W20, w20)
            mu.emu_start(base, stop, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

        # Getter 6 (0x2377490: w0!=0 && w19!=0 -> 0x3e1 -> 0x42b; w0==0 -> 0x421)
        for patched, w0_val, want in ((False, 1, 0x3E1), (True, 1, 0x42B), (False, 0, 0x421), (True, 0, 0x421)):
            base, snip = HS_GET6_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x2377000, 0x1000)
            mu.mem_map(0x3137000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            mu.mem_write(0x0313759C, b"\xc0\x03\x5f\xd6")
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001000)
            mu.mem_write(0x7001008, struct.pack("<Q", stop))
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_X0, 0x7001400)
            mu.mem_write(0x7001400, struct.pack("<I", w0_val))
            mu.reg_write(A.UC_ARM64_REG_W19, 1)
            mu.reg_write(A.UC_ARM64_REG_X20, 0x7001500)
            mu.emu_start(base, stop, count=32)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

        # Option-row init wrapper (0x0257a14c: w5 = 0x3e1 -> 0x42b)
        for patched, want in ((False, 0x3E1), (True, 0x42B)):
            base, snip = HS_OP5_SNIP
            code = _patch_snippet(base, snip, d_hs["patches"]) if patched else snip
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(0x257A000, 0x1000)
            mu.mem_map(0x2579000, 0x1000)
            mu.mem_map(0x7000000, 0x2000)
            mu.mem_write(base, code)
            stop = 0x7001900
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.mem_write(0x02579808, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_SP, 0x7001800)
            mu.reg_write(A.UC_ARM64_REG_X30, stop)
            mu.reg_write(A.UC_ARM64_REG_X0, 0x7001500)
            mu.emu_start(base, 0x0257A150, count=16)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W5), want)

    def test_cli_selftest_dry_run_desktop_launchers_and_docs(self):
        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        act_args = [tuple(a["args"]) for a in ui["actions"]]
        for flag in ("--suppress-popups-check", "--suppress-hs10bit-only", "--suppress-hs10bit-putback",
                     "--suppress-ntsc-pal-only", "--suppress-ntsc-pal-putback", "--suppress-popups-only", "--suppress-popups-putback"):
            self.assertIn((flag,), act_args)
        box_args = [tuple(b["args"]) for b in ui["boxes"]]
        self.assertIn(("--suppress-hs10bit",), box_args)
        self.assertIn(("--suppress-ntsc-pal",), box_args)
        for flag in ("--suppress-hs10bit", "--suppress-ntsc-pal", "--suppress-popups"):
            self.assertIn(flag, ui["extra"])

        for rel in ("macos/suppress_popups_check.command", "macos/suppress_popups_apply.command", "macos/suppress_popups_putback.command",
                    "windows/suppress_popups_check.cmd", "windows/suppress_popups_apply.cmd", "windows/suppress_popups_putback.cmd"):
            self.assertTrue((ROOT / rel).is_file(), rel)

        readme = (ROOT / "README.md").read_text(encoding="utf8")
        c_readme = (CONTRIB / "README.md").read_text(encoding="utf8")
        for doc in (readme, c_readme):
            self.assertIn("OFFLINE-EMULATED ONLY", doc)
            self.assertIn("warm standby/resume", doc)
            self.assertIn("immediately in RAM", doc)

        for cmd in (
            ["--suppress-popups-check", "--selftest"],
            ["--suppress-popups-only", "--selftest"],
            ["--suppress-popups-putback", "--selftest"],
            ["--suppress-hs10bit-check", "--selftest"],
            ["--suppress-hs10bit-only", "--selftest"],
            ["--suppress-hs10bit-putback", "--selftest"],
            ["--suppress-ntsc-pal-check", "--selftest"],
            ["--suppress-ntsc-pal-only", "--selftest"],
            ["--suppress-ntsc-pal-putback", "--selftest"],
            ["--suppress-popups-only", "--popup-mode", "hs10bit", "--dry-run"],
            ["--suppress-popups-only", "--popup-mode", "ntsc-pal", "--dry-run"],
            ["apply", "--suppress-popups", "--selftest"],
            ["apply", "--suppress-hs10bit", "--suppress-ntsc-pal", "--dry-run"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), *cmd],
                               capture_output=True, text=True, encoding="utf8", errors="replace", timeout=60)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr[-400:]}")
