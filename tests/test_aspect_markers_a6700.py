# SPDX-License-Identifier: GPL-3.0-only
"""Offline Unicorn and lifecycle tests for Movie Aspect Markers (14 ratios) on Sony A6700 (firmware 2.00).

Covers 100% volatile RAM-only appFw.so step modules:
  - aspect_bkclamp_a6700_v1 (AB36/AB37/AB38): Backup_write@PLT + 8 clamp for BKID 0x02CF0323 / 0x02CF0324
  - aspect15_a6700_v1 (AS36/AS37/AS38): unlocks 7 gated Aspect Marker options (14/14 ratios, 15 total;
    16:9 val=15 is absent from A6700 2.00 firmware).

Variable Shutter (HIGH_RES_SS) is already 100% enabled in stock A6700 2.00 firmware.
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

CONTRIB = ROOT / "contrib/a6700/aspect_markers"
DESIGNS = ROOT / "windows/tools/modding/designs"
S3 = CT6 / "helper_a6700"
LIB_MAX = 65520
SEG1_VA_START = 0x04499AA0
SEG1_DELTA = 0x10000

STUB = 0x0176B6D0
HOOK_VA = STUB + 8
STUB_PAGE = 0x04F1F000
STUB_GOT = 0x04F1FC60
THREAD_RET = 0x0356EE94
WRAPPER_RETS = (0x031EC3D4, 0x031EC790, 0x031ECFAC)
SLOT_WRK = 0x148E8F80
SLOT_THR = 0x148E8F88
BKID_CENTER = 0x02CF0323
BKID_MR_CENTER = 0x02CF0324

INH1_VA = 0x0232C8F4
INH1_BYTES = bytes.fromhex(
    "fd7bbda9fd030091f35301a9b3a30091e00313aa222c3894c329319414284039"
    "e00313aa212b3894e003142af35341a9fd7bc3a8c0035fd6"
)
STOCK_PLT_BYTES = bytes.fromhex("b0bd0190113246f91082319120021fd6")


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


def _patch_snippet(base: int, raw: bytes, patches: list[dict]) -> bytes:
    buf = bytearray(raw)
    for p in patches:
        va = int(p["va"], 16)
        new_b = bytes.fromhex(p["new"])
        if base <= va < base + len(buf):
            buf[va - base:va - base + len(new_b)] = new_b
    return bytes(buf)


def _emulate_pb_elf(so_path: Path, pages: dict[int, bytearray], fail_on_pwrite_idx: int | None = None) -> tuple[str, int]:
    AP_BASE = 0x10000000
    SEG0_END = AP_BASE + 0x04488EED
    SEG1_BEG = AP_BASE + SEG1_VA_START
    SEG1_END = AP_BASE + 0x148E8BC0
    ELF_BASE = 0x28000000
    STACK_TOP = 0x290F0000
    STOP_ADDR = 0x2A000000

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(ELF_BASE, 0x40000)
    mu.mem_map(0x29000000, 0x100000)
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
        f"{SEG1_BEG:x}-{SEG1_END:x} rw-p 04489aa0 00:00 1 /usr/lib/appFw.so\n"
    ).encode("ascii")
    fds: dict[int, tuple[str, int]] = {}
    nxt = [10]
    out = bytearray()
    pwrite_calls = [0]

    def cstr(ptr: int) -> str:
        buf = bytearray()
        for i in range(256):
            b = bytes(mu.mem_read(ptr + i, 1))
            if b == b"\x00":
                break
            buf.extend(b)
        return buf.decode("utf-8", "replace")

    def on_intr(uc, intno, _):
        if intno != 2:
            uc.emu_stop()
            return
        nr = uc.reg_read(A.UC_ARM64_REG_X8)
        a0 = uc.reg_read(A.UC_ARM64_REG_X0)
        a1 = uc.reg_read(A.UC_ARM64_REG_X1)
        a2 = uc.reg_read(A.UC_ARM64_REG_X2)
        a3 = uc.reg_read(A.UC_ARM64_REG_X3)
        if nr == 56:
            fd = nxt[0]
            nxt[0] += 1
            fds[fd] = (cstr(a1), 0)
            uc.reg_write(A.UC_ARM64_REG_X0, fd)
        elif nr == 57:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
        elif nr == 63:
            path, pos = fds.get(a0, ("", 0))
            if path.endswith("/proc/self/maps"):
                chunk = maps_bytes[pos:pos + a2]
                fds[a0] = (path, pos + len(chunk))
                uc.mem_write(a1, chunk)
                uc.reg_write(A.UC_ARM64_REG_X0, len(chunk))
            else:
                uc.reg_write(A.UC_ARM64_REG_X0, 0)
        elif nr == 64:
            out.extend(bytes(uc.mem_read(a1, a2)))
            uc.reg_write(A.UC_ARM64_REG_X0, a2)
        elif nr == 67:
            off = a3 - AP_BASE
            foff = off if off < SEG1_VA_START else off - SEG1_DELTA
            uc.mem_write(a1, _read_appfw(pages, foff, a2))
            uc.reg_write(A.UC_ARM64_REG_X0, a2)
        elif nr == 68:
            idx = pwrite_calls[0]
            pwrite_calls[0] += 1
            if fail_on_pwrite_idx is not None and idx == fail_on_pwrite_idx:
                uc.reg_write(A.UC_ARM64_REG_X0, (-5) & 0xFFFFFFFFFFFFFFFF)
                return
            off = a3 - AP_BASE
            foff = off if off < SEG1_VA_START else off - SEG1_DELTA
            data = bytes(uc.mem_read(a1, a2))
            for i, b in enumerate(data):
                pages[(foff + i) & ~0xFFF][(foff + i) & 0xFFF] = b
            uc.reg_write(A.UC_ARM64_REG_X0, a2)
        elif nr == 175:
            uc.reg_write(A.UC_ARM64_REG_X0, 0)
        else:
            uc.reg_write(A.UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_intr)
    for init_va in inits:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK_TOP)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP_ADDR)
        mu.emu_start(init_va, STOP_ADDR, count=2_000_000)
    return out.decode("utf-8", "replace"), pwrite_calls[0]


class TestAspectMarkersA6700(unittest.TestCase):
    def test_pins_elf_size_needed_and_non_collision(self):
        for code in ("AB36", "AB37", "AB38", "AS36", "AS37", "AS38"):
            name, sha, _ = F.WRITE_STEPS[code]
            p = S3 / name
            self.assertTrue(p.is_file(), name)
            raw = p.read_bytes()
            self.assertLessEqual(len(raw), LIB_MAX, name)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), sha, name)
            with p.open("rb") as f:
                ef = ELFFile(f)
                dyn = ef.get_section_by_name(".dynamic")
                needed = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"] if dyn else []
                self.assertEqual(needed, [], name)

        d_ab = json.loads((DESIGNS / "aspect_bkclamp_a6700_v1.json").read_text(encoding="utf8"))
        d_as = json.loads((DESIGNS / "aspect15_a6700_v1.json").read_text(encoding="utf8"))
        self.assertFalse(d_ab["persistent_writes"])
        self.assertFalse(d_as["persistent_writes"])
        self.assertEqual(d_ab["unstock_mask"], "0x590e")
        self.assertEqual([int(s, 16) for s in d_ab["rw_slots"]], [SLOT_WRK, SLOT_THR])
        cave_lo = min(int(p["va"], 16) for p in d_ab["patches"] if "cave" in p["id"])
        cave_hi = max(int(p["va"], 16) + p["len"] for p in d_ab["patches"] if "cave" in p["id"])
        self.assertGreaterEqual(cave_lo, 0x01752010)
        self.assertLessEqual(cave_hi, 0x01752100)

    def test_compiled_so_lifecycle_refusal_and_rollback(self):
        for prefix, design_name in (("AB", "aspect_bkclamp_a6700_v1"), ("AS", "aspect15_a6700_v1")):
            design = json.loads((DESIGNS / f"{design_name}.json").read_text(encoding="utf8"))
            so36 = S3 / F.WRITE_STEPS[f"{prefix}36"][0]
            so37 = S3 / F.WRITE_STEPS[f"{prefix}37"][0]
            so38 = S3 / F.WRITE_STEPS[f"{prefix}38"][0]

            pages = _build_appfw_pages(design, patched=False)
            stock_snap = {k: bytes(v) for k, v in pages.items()}

            txt, pw = _emulate_pb_elf(so36, pages)
            self.assertEqual(pw, 0)
            self.assertIn("== level 36 verdict: READY:", txt)

            bad_pages = _build_appfw_pages(design, patched=False)
            g_foff = int(design["guards"][1]["file_off"], 16)
            bad_pages[g_foff & ~0xFFF][g_foff & 0xFFF] ^= 0xFF
            txt_bad, pw_bad = _emulate_pb_elf(so37, bad_pages)
            self.assertEqual(pw_bad, 0)
            self.assertIn("!! refused:", txt_bad)

            fault_pages = _build_appfw_pages(design, patched=False)
            txt_flt, _ = _emulate_pb_elf(so37, fault_pages, fail_on_pwrite_idx=1)
            self.assertIn("NOT DONE:", txt_flt)
            for k, v in stock_snap.items():
                self.assertEqual(bytes(fault_pages[k]), v)

            txt_app, pw_app = _emulate_pb_elf(so37, pages)
            self.assertGreater(pw_app, 0)
            self.assertIn("DONE: every site holds the target bytes (apply)", txt_app)
            for p in design["patches"]:
                foff = int(p["file_off"], 16)
                self.assertEqual(_read_appfw(pages, foff, p["len"]).hex(), p["new"])

            txt_chk2, pw_chk2 = _emulate_pb_elf(so36, pages)
            self.assertEqual(pw_chk2, 0)
            self.assertIn("== level 36 verdict: APPLIED:", txt_chk2)

            txt_idem, pw_idem = _emulate_pb_elf(so37, pages)
            self.assertEqual(pw_idem, 0)
            self.assertIn("NOTHING TO DO:", txt_idem)

            txt_pb, _ = _emulate_pb_elf(so38, pages)
            self.assertIn("DONE: every site holds the target bytes (put back)", txt_pb)
            for k, v in stock_snap.items():
                self.assertEqual(bytes(pages[k]), v)

    def test_aspect15_inh_callback_emulation(self):
        d_as = json.loads((DESIGNS / "aspect15_a6700_v1.json").read_text(encoding="utf8"))

        # inh1 (0x0232C8F4): stock reads ASP_obj[0xa] (0 in stock), applied reads ASP_obj[0xd] (4:3 avail)
        for patched, obj_9_16, obj_4_3, want in (
            (False, 0, 1, 0),
            (True, 0, 1, 1),   # Movie allows 4:3 -> row[1] 9:16 enabled!
            (True, 1, 0, 0),   # Stills/Playback inhibits 4:3 -> row[1] 9:16 still disabled!
        ):
            code = _patch_snippet(INH1_VA, INH1_BYTES, d_as["patches"]) if patched else INH1_BYTES
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            mu.mem_map(INH1_VA & ~0xFFF, 0x2000)
            mu.mem_write(INH1_VA, code)
            for pg in (0x02F77000, 0x03137000):
                mu.mem_map(pg, 0x1000)
            for fn_va in (0x03137990, 0x0313759C, 0x02F77018):
                mu.mem_write(fn_va, b"\xc0\x03\x5f\xd6")
            mu.mem_map(0x09000000, 0x3000)
            mu.reg_write(A.UC_ARM64_REG_SP, 0x09001000)
            asp_obj = 0x09002000
            mu.mem_write(asp_obj + 0xA, bytes([obj_9_16]))
            mu.mem_write(asp_obj + 0xD, bytes([obj_4_3]))
            stop = 0x09002500
            mu.mem_write(stop, b"\xc0\x03\x5f\xd6")
            mu.reg_write(A.UC_ARM64_REG_X30, stop)

            def on_code(uc, addr, _sz, _):
                if addr == 0x02F77018:
                    uc.reg_write(A.UC_ARM64_REG_X0, asp_obj)

            mu.hook_add(UC_HOOK_CODE, on_code, begin=0x02F77018, end=0x02F7701C)
            mu.emu_start(INH1_VA, stop, count=200)
            self.assertEqual(mu.reg_read(A.UC_ARM64_REG_W0), want)

    def test_backup_write_clamp_and_chaining(self):
        d_ab = json.loads((DESIGNS / "aspect_bkclamp_a6700_v1.json").read_text(encoding="utf8"))

        def setup_bk_uc(chain_stub0: bool = False):
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            for pg in (0x01752000, 0x0176B000, STUB_PAGE, 0x031EC000, 0x0356E000, 0x148E8000, 0x15000000):
                mu.mem_map(pg, 0x2000)
            mu.mem_write(STUB, STOCK_PLT_BYTES)
            pages = _build_appfw_pages(d_ab, patched=False)
            if chain_stub0:
                tramp_va = 0x01752E00
                d_b = ((STUB + 4 - (tramp_va + 8)) // 4) & 0x3FFFFFF
                d_pg = ((STUB_PAGE - ((tramp_va + 4) & ~0xFFF)) >> 12)
                adrp_i = 0x90000000 | ((d_pg & 3) << 29) | (((d_pg >> 2) & 0x7FFFF) << 5) | 16
                mu.mem_write(tramp_va, struct.pack("<3I", 0x9100058C, adrp_i, 0x14000000 | d_b))
                d_s0 = ((tramp_va - STUB) // 4) & 0x3FFFFFF
                mu.mem_write(STUB, struct.pack("<I", 0x14000000 | d_s0))
                pages[STUB & ~0xFFF][STUB & 0xFFF:(STUB & 0xFFF) + 4] = struct.pack("<I", 0x14000000 | d_s0)

            txt, _ = _emulate_pb_elf(S3 / F.WRITE_STEPS["AB37"][0], pages)
            self.assertIn("DONE: every site holds the target bytes (apply)", txt)
            for p in d_ab["patches"]:
                mu.mem_write(int(p["va"], 16), bytes.fromhex(p["new"]))
            fake_target = 0x15001000
            mu.mem_write(fake_target, b"\xc0\x03\x5f\xd6")
            mu.mem_write(STUB_GOT, struct.pack("<Q", fake_target))
            return mu, fake_target

        mu, fake_target = setup_bk_uc(chain_stub0=False)
        caller_buf = 0x15000100

        def call_bw(bkid: int, val_u64: int, lr_va: int, is_null: bool = False):
            if not is_null:
                mu.mem_write(caller_buf, struct.pack("<Q", val_u64))
            mu.reg_write(A.UC_ARM64_REG_X0, bkid >> 16)
            mu.reg_write(A.UC_ARM64_REG_W1, bkid)
            mu.reg_write(A.UC_ARM64_REG_X2, 0 if is_null else caller_buf)
            mu.reg_write(A.UC_ARM64_REG_X30, lr_va)
            mu.emu_start(STUB, fake_target, count=400)
            return mu.reg_read(A.UC_ARM64_REG_X2), mu.reg_read(A.UC_ARM64_REG_X17), mu.reg_read(A.UC_ARM64_REG_X16)

        # 1. All 7 un-stock values + 15 clamp cleanly to 0 for WRAPPER_RETS & THREAD_RET
        for lr in WRAPPER_RETS + (THREAD_RET,):
            exp_slot = SLOT_THR if lr == THREAD_RET else SLOT_WRK
            for bkid in (BKID_CENTER, BKID_MR_CENTER):
                for v in (1, 2, 3, 8, 11, 12, 14, 15):
                    x2_out, x17, x16 = call_bw(bkid, 0xAABBCCDD00112200 | v, lr)
                    self.assertEqual(x2_out, exp_slot)
                    self.assertEqual(x17, fake_target)
                    self.assertEqual(x16, STUB_GOT)
                    self.assertEqual(struct.unpack("<Q", mu.mem_read(exp_slot, 8))[0], 0xAABBCCDD00112200)
                    self.assertEqual(struct.unpack("<Q", mu.mem_read(caller_buf, 8))[0], 0xAABBCCDD00112200 | v)

        # 2. All 8 stock values pass UNCLAMPED
        for v in (0, 4, 5, 6, 7, 9, 10, 13):
            x2_out, _, _ = call_bw(BKID_MR_CENTER, 0x3300 | v, WRAPPER_RETS[0])
            self.assertEqual(x2_out, caller_buf)

        # 3. Non-target BKIDs, unknown caller, NULL x2 pass cleanly
        self.assertEqual(call_bw(0x02CF0322, 1, THREAD_RET)[0], caller_buf)
        self.assertEqual(call_bw(BKID_MR_CENTER, 1, 0x031EC004)[0], caller_buf)
        self.assertEqual(call_bw(BKID_MR_CENTER, 0, THREAD_RET, is_null=True)[0], 0)

        # 4. Chaining after STUB+0 hook
        mu_c, fake_c = setup_bk_uc(chain_stub0=True)
        mu_c.mem_write(caller_buf, struct.pack("<Q", 0x9988776655443308))
        mu_c.reg_write(A.UC_ARM64_REG_X0, BKID_MR_CENTER >> 16)
        mu_c.reg_write(A.UC_ARM64_REG_W1, BKID_MR_CENTER)
        mu_c.reg_write(A.UC_ARM64_REG_X2, caller_buf)
        mu_c.reg_write(A.UC_ARM64_REG_X12, 0)
        mu_c.reg_write(A.UC_ARM64_REG_X30, THREAD_RET)
        mu_c.emu_start(STUB, fake_c, count=400)
        self.assertEqual(mu_c.reg_read(A.UC_ARM64_REG_X12), 1)
        self.assertEqual(mu_c.reg_read(A.UC_ARM64_REG_X2), SLOT_THR)
        self.assertEqual(struct.unpack("<Q", mu_c.mem_read(SLOT_THR, 8))[0], 0x9988776655443300)

    def test_cli_selftest_dry_run_desktop_launchers_and_docs(self):
        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        act_args = [tuple(a["args"]) for a in ui["actions"]]
        for flag in ("--aspect-markers-check", "--aspect-markers-only", "--aspect-markers-putback"):
            self.assertIn((flag,), act_args)

        for rel in (
            "macos/aspect_markers_check.command",
            "macos/aspect_markers_apply.command",
            "macos/aspect_markers_putback.command",
            "windows/aspect_markers_check.cmd",
            "windows/aspect_markers_apply.cmd",
            "windows/aspect_markers_putback.cmd",
        ):
            self.assertTrue((ROOT / rel).is_file(), rel)

        c_readme = (CONTRIB / "README.md").read_text(encoding="utf8")
        self.assertIn("OFFLINE-EMULATED ONLY", c_readme)
        self.assertIn("HIGH_RES_SS", c_readme)

        for cmd in (
            ["--aspect-markers-check", "--selftest"],
            ["--aspect-markers-only", "--selftest"],
            ["--aspect-markers-putback", "--selftest"],
            ["aspect-markers-check", "--dry-run"],
            ["aspect-markers", "--dry-run"],
            ["aspect-markers-putback", "--dry-run"],
            ["apply", "--aspect-markers", "--selftest"],
        ):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), *cmd],
                capture_output=True, text=True, encoding="utf8", errors="replace", timeout=60,
            )
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr[-400:]}")


if __name__ == "__main__":
    unittest.main()
