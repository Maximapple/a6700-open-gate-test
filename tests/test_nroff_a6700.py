"""Offline Unicorn Thumb-2, ELF helper, and CLI tests for nroff_a6700_v1 (ILCE-6700 A6700 2.00)."""
from __future__ import annotations

import json
import os
import stat
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(ROOT / "windows/tools/modding/a6700"))
import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import build_nroff_a6700  # noqa: E402
import ct1_common as c  # noqa: E402

DESIGNS = {
    "V": ("nrvoff_a6700_v1", 4116, 4117),
    "Y": ("nrsoff_a6700_v1", 4216, 4217),
    "H": ("lim28off_a6700_v1", 4316, 4317),
    "Z": ("nrslim28off_a6700_v1", 4416, 4417),
}


def _align_up(val: int, align: int = 0x1000) -> int:
    return (val + align - 1) & ~(align - 1)


def _run_ram_words_elf(elf_path: Path, cp_mem: dict[int, int]) -> tuple[str, dict[int, int]]:
    ef = ELFFile(open(elf_path, "rb"))
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

    lib_base = 0x40000000
    for seg in ef.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        vstart = seg["p_vaddr"] & ~0xFFF
        vend = _align_up(seg["p_vaddr"] + seg["p_memsz"])
        uc.mem_map(lib_base + vstart, vend - vstart)
        uc.mem_write(lib_base + seg["p_vaddr"], seg.data())

    for rel in ef.get_section_by_name(".rela.dyn").iter_relocations():
        if rel["r_info_type"] == 1027:
            uc.mem_write(lib_base + rel["r_offset"], struct.pack("<Q", lib_base + rel["r_addend"]))

    stubs_base = 0x42000000
    uc.mem_map(stubs_base, 0x2000)
    RET = b"\xc0\x03\x5f\xd6"
    stub_alloc = stubs_base + 0x100
    stub_free = stubs_base + 0x200
    stub_xfer = stubs_base + 0x300
    for sa in (stub_alloc, stub_free, stub_xfer):
        uc.mem_write(sa, RET)

    dynsym = ef.get_section_by_name(".dynsym")
    rela_plt = ef.get_section_by_name(".rela.plt")
    sym_stub = {
        "_Z9dmm_allocjPj": stub_alloc,
        "_Z8dmm_freej": stub_free,
        "sen_dma_transfer": stub_xfer,
    }
    for rel in rela_plt.iter_relocations():
        name = dynsym.get_symbol(rel["r_info_sym"]).name
        if name in sym_stub:
            uc.mem_write(lib_base + rel["r_offset"], struct.pack("<Q", sym_stub[name]))

    dmm_phys = 0x410000000
    uc.mem_map(dmm_phys, 0x4000)
    uc.mem_map(0x50000000, 0x1000)
    uc.mem_map(0x51000000, 0x20000)
    uc.reg_write(UC_ARM64_REG_SP, 0x5101F000)

    def _hook_code(uc_, addr, _sz, _ud):
        if addr == stub_alloc:
            hp = uc_.reg_read(UC_ARM64_REG_X1)
            uc_.mem_write(hp, struct.pack("<I", 0xABCD))
            uc_.reg_write(UC_ARM64_REG_X0, dmm_phys)
        elif addr == stub_free:
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif addr == stub_xfer:
            d = uc_.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF
            src = uc_.reg_read(UC_ARM64_REG_X1)
            dst = uc_.reg_read(UC_ARM64_REG_X2)
            ln = uc_.reg_read(UC_ARM64_REG_X3) & 0xFFFFFFFF
            if d == 0:
                base = src & ~0x3F
                buf = bytearray(ln)
                for off in range(0, ln, 4):
                    w = cp_mem.get(base + off, 0)
                    struct.pack_into("<I", buf, off, w)
                uc_.mem_write(dst, bytes(buf))
            elif d == 1:
                base = dst & ~0x3F
                data = bytes(uc_.mem_read(src, ln))
                for off in range(0, ln, 4):
                    cp_mem[base + off] = struct.unpack_from("<I", data, off)[0]
            uc_.reg_write(UC_ARM64_REG_X0, 0)

    uc.hook_add(UC_HOOK_CODE, _hook_code)

    fds: dict[int, str] = {}
    nfd = [10]
    out: list[bytes] = []

    def _hook_intr(uc_, intno, _ud):
        if intno != 2:
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        x0, x1, x2, x5 = (
            uc_.reg_read(UC_ARM64_REG_X0),
            uc_.reg_read(UC_ARM64_REG_X1),
            uc_.reg_read(UC_ARM64_REG_X2),
            uc_.reg_read(UC_ARM64_REG_X5),
        )
        if nr == 56:
            p = bytes(uc_.mem_read(x1, 128)).split(b"\x00", 1)[0].decode("latin1")
            if p == "/dev/mem" or p.endswith("readcheck_result.txt"):
                fd = nfd[0]
                nfd[0] += 1
                fds[fd] = p
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:
            fds.pop(x0, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:
            if x0 in (1, 2) or (x0 in fds and fds[x0].endswith("readcheck_result.txt")):
                out.append(bytes(uc_.mem_read(x1, x2)))
            uc_.reg_write(UC_ARM64_REG_X0, x2)
        elif nr == 222:
            uc_.reg_write(UC_ARM64_REG_X0, x5 if x5 >= 0x400000000 else 0x43000000)
        elif nr == 215:
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr in (48, 83, 175, 178):
            uc_.reg_write(UC_ARM64_REG_X0, 0 if nr == 175 else 1000 if nr == 178 else (-2 & 0xFFFFFFFFFFFFFFFF))
        elif nr in (93, 94):
            uc_.emu_stop()
        else:
            uc_.reg_write(UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, _hook_intr)

    init_arr = ef.get_section_by_name(".init_array")
    (init_fn,) = struct.unpack("<Q", uc.mem_read(lib_base + init_arr["sh_addr"], 8))
    uc.reg_write(UC_ARM64_REG_LR, 0x50000000)
    uc.emu_start(init_fn, 0x50000000, count=5_000_000)
    return b"".join(out).decode("utf8", "replace"), cp_mem


class NrOffA6700Test(unittest.TestCase):
    def test_pins_headers_and_rodata_bounds(self):
        for letter, (name, lvl16, lvl17) in DESIGNS.items():
            design = json.loads((ROOT / "windows/tools/modding/designs" / f"{name}.json").read_text(encoding="utf8"))
            self.assertEqual(design["design"], name)
            self.assertIn("OFFLINE-EMULATED ONLY", design["status"])
            for s in design["sites"]:
                addr = int(s["ram_address"], 16)
                self.assertGreaterEqual(addr, build_nroff_a6700.BASE)
                self.assertLessEqual(addr + 4, build_nroff_a6700.RODATA_SPLIT)
                self.assertEqual(addr % 4, 0)
                self.assertLessEqual(addr & 63, 60)
            for g in design["guards"]:
                addr = int(g["ram_address"], 16)
                ln = len(bytes.fromhex(g["bytes"]))
                self.assertGreaterEqual(addr, build_nroff_a6700.BASE)
                self.assertLessEqual(addr + ln, build_nroff_a6700.RODATA_SPLIT)
            hdr = (CT6 / f"helper/expected_words_{name}.h").read_text(encoding="utf8")
            self.assertIn(f'#define WORDS_DESIGN "{name}"', hdr)
            for step, lvl in ((f"{letter}16", lvl16), (f"{letter}17", lvl17)):
                fname, pin, _ = a6700_run.WRITE_STEPS[step]
                path = a6700_run.S3 / fname
                self.assertTrue(path.is_file(), path)
                self.assertEqual(c.sha256(path.read_bytes()), pin, step)
                self.assertEqual(a6700_run.LEVELS[step], lvl)

    def test_helper_apply_refusal_and_putback(self):
        for letter, (name, _, _) in DESIGNS.items():
            design = json.loads((ROOT / "windows/tools/modding/designs" / f"{name}.json").read_text(encoding="utf8"))
            cp_mem: dict[int, int] = {}
            for s in design["sites"]:
                cp_mem[int(s["ram_address"], 16)] = struct.unpack("<I", bytes.fromhex(s["old"]))[0]
            for g in design["guards"]:
                base = int(g["ram_address"], 16)
                gb = bytes.fromhex(g["bytes"])
                for off in range(0, len(gb), 4):
                    chunk = gb[off : off + 4]
                    if len(chunk) < 4:
                        chunk += b"\x00" * (4 - len(chunk))
                    cp_mem[base + off] = struct.unpack("<I", chunk)[0]

            s16 = a6700_run.S3 / a6700_run.WRITE_STEPS[f"{letter}16"][0]
            s17 = a6700_run.S3 / a6700_run.WRITE_STEPS[f"{letter}17"][0]

            # Mutated guard must refuse cleanly
            bad_mem = dict(cp_mem)
            first_guard = int(design["guards"][0]["ram_address"], 16)
            bad_mem[first_guard] ^= 0xFF
            out_bad, bad_after = _run_ram_words_elf(s16, bad_mem)
            self.assertIn("nothing is written", out_bad.lower(), out_bad)
            for s in design["sites"]:
                addr = int(s["ram_address"], 16)
                self.assertEqual(bad_after[addr], cp_mem[addr])

            # Clean apply -> DONE -> sites hold new bytes
            out_app, mem = _run_ram_words_elf(s16, dict(cp_mem))
            self.assertIn("DONE", out_app, out_app)
            for s in design["sites"]:
                self.assertEqual(
                    mem[int(s["ram_address"], 16)],
                    struct.unpack("<I", bytes.fromhex(s["new"]))[0],
                )

            # Putback -> DONE -> sites restored to stock
            out_put, mem_back = _run_ram_words_elf(s17, mem)
            self.assertIn("DONE", out_put, out_put)
            for s in design["sites"]:
                self.assertEqual(
                    mem_back[int(s["ram_address"], 16)],
                    struct.unpack("<I", bytes.fromhex(s["old"]))[0],
                )

    def test_cpapp_unicorn_execution(self):
        cp = os.environ.get("A6700_CPAPP_B")
        if not cp:
            self.skipTest("A6700_CPAPP_B not set")
        res = build_nroff_a6700.verify_cpapp_unicorn(Path(cp).read_bytes())
        self.assertEqual(res["nrv_patched"]["camnrv_mode"], 1)
        self.assertEqual(res["lim28_patched"], 0)

    def test_cli_launchers_and_ui(self):
        self.assertEqual(a6700_apply.STEPS["nr-off"], ("V16", "Y16"))
        self.assertEqual(a6700_apply.STEPS["nr-putback"], ("Y17", "V17"))
        self.assertEqual(a6700_apply.nr_steps(True, True, False, False, False, standalone=True), ("V16", "Y16"))
        self.assertEqual(a6700_apply.nr_steps(False, True, False, False, True, standalone=True), ("Z17", "V17"))
        self.assertEqual(a6700_apply.nr_steps(True, False, False, False, True, standalone=False), ("H16",))
        self.assertEqual(a6700_apply.nr_steps(False, False, False, False, True, standalone=False), ("H17",))

        ui = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        for flg in ("--nr-off", "--nrv-off", "--nrs-off", "--lim28-off"):
            self.assertIn(flg, ui["extra"])
        for lnch in ("nr_off_apply", "nr_off_putback", "nr_off_all_apply", "nr_off_all_putback"):
            mac = ROOT / "macos" / f"{lnch}.command"
            win = ROOT / "windows" / f"{lnch}.cmd"
            self.assertTrue(mac.is_file(), lnch)
            self.assertTrue(win.is_file(), lnch)
            self.assertTrue(bool(mac.stat().st_mode & stat.S_IXUSR), f"{mac} missing +x")
            self.assertIn(b"\r\n", win.read_bytes(), f"{win} expected CRLF")

        for cli in (
            ["nr-off", "--selftest"],
            ["nr-off", "--dry-run"],
            ["nr-off", "--nr-off", "--lim28-off", "--dry-run"],
            ["nr-putback", "--dry-run"],
            ["apply", "--nr-off", "--dry-run"],
            ["apply57", "--nr-off", "--lim28-off", "--dry-run"],
            ["putback", "--nr-off", "--dry-run"],
            ["putback57", "--nrv-off", "--dry-run"],
        ):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), *cli],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
