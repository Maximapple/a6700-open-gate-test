"""Offline Unicorn and lifecycle tests for battpct_a6700_v1 (ILCE-6700 A6700 2.00)."""
import json
import os
import stat
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import a6700_apply  # noqa: E402
import ct1_common as c  # noqa: E402
import ct6_level1_run  # noqa: E402
import a6700_run  # noqa: E402

DESIGN = ROOT / "windows/tools/modding/designs/battpct_a6700_v1.json"
HEADER = CT6 / "helper/expected_pb_battpct_a6700_v1.h"

CTN_USING = (
    0x2216234,
    0x22162A8,
    bytes.fromhex(
        "fd7bbda9fd030091f35301a9b3830091f40300aae00313aad1853c94f0a9359400004039c0010034"
        "877135940000403960010035e07c8052a3c30091a2a30091a1930091a02700b96085805260cc1fb8"
        "a02b00b9e00314aae36f0194e00313aac2843c9420008052f35341a9fd7bc3a8c0035fd6"
    ),
)
CTN_SUB = (
    0x22162A8,
    0x221631C,
    bytes.fromhex(
        "fd7bbda9fd030091f35301a9b3830091f40300aae00313aab4853c94dda9359400004039c0010034"
        "6a7135940000403960010035e07c8052a3c30091a2a30091a1930091a02700b96085805260cc1fb8"
        "a02b00b9e00314aac66f0194e00313aaa5843c9420008052f35341a9fd7bc3a8c0035fd6"
    ),
)
START_A = (
    0x288387C,
    0x28838D8,
    bytes.fromhex(
        "e00315aa44d0229463f41b941600403956010034e00313aa3fd02294f8bb1b9416004039e00313aa"
        "9603162ad6020052d61e00533bcf2294e00315aa39cf2294d6000034e27c8052e00314aa815f8052"
        "defaff97d0ffff1700738052"
    ),
)
START_B = (
    0x2883CE4,
    0x2883D38,
    bytes.fromhex(
        "e00315aa2acf229449f31b941c0040391c010034e00313aa25cf2294deba1b941c004039e00313aa"
        "9c03005223ce2294e00315aa21ce2294dc000034df060071e1dcff54e27c8052a15f80520bffff17"
        "00738052"
    ),
)
PCT_USING = (
    0x2C6479C,
    0x2C64824,
    bytes.fromhex(
        "fd7bbca9fd030091600040b9f35301a9f30301aaf55b02a9f40303aaf76303a93f3c00b9204800b9"
        "4e9ab2971f0400716100005400008012604a00b9810240b9822e40b9e003212a5f080071007c1f53"
        "00009f1a3f00007160320139803241396036013900008052cd00005481924039810000352f9ab297"
        "1f000071e0179f1a811240b9603a0139"
    ),
)
PCT_USING_ICON = (
    0x2C64ADC,
    0x2C64AF4,
    bytes.fromhex("40008052604200b980924039400000347f4200b9"),
)
PCT_SUB = (
    0x2C64B0C,
    0x2C64B94,
    bytes.fromhex(
        "fd7bbca9fd030091f35301a9f30301aa602c40b9f40303aaf55b02a9f76303a91f0800713f3c00b9"
        "e2179f1a610040b9e003212a614a00b9407c406ac00000546030413980000034601040b91f0c0071"
        "e0079f1a603201393f000071803241396036013900008052cd00005481924039810000355399b297"
        "1f000071e0179f1a811240b9603a0139"
    ),
)
PCT_TOTAL_SINGLE = (
    0x2C650FC,
    0x2C65160,
    bytes.fromhex(
        "800240b93f0c0071604a00b9a8030054a06000f00040089100486138610000102088208b00001fd6"
        "7f3200b980924039400000347f4200b9810240b93f000071e1c79f1a0000012a0100805280000035"
        "e097b2971f000071e1179f1a613a0139acffff17"
    ),
)
PCT_TOTAL_DUAL = (
    0x2C64FC0,
    0x2C65010,
    bytes.fromhex(
        "80008052603200b9809240396000003580424139400000347f4200b9614a40b9000080523f000071"
        "0d010054809240392008003581424139810000353498b2971f000071e0179f1a603a0139806a40b9"
    ),
)


def _apply_patch(code: bytearray, base: int, pid: str) -> None:
    design = json.loads(DESIGN.read_text(encoding="utf8"))
    p = next(x for x in design["patches"] if x["id"] == pid)
    rel = int(p["file_off"], 16) - base
    code[rel:rel + 4] = bytes.fromhex(p["new"])


def _emulate_caution(slice_info: tuple, pid: str, patched: bool) -> list:
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X30

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, sz in ((0x2216000, 0x1000), (0x2272000, 0x1000), (0x2F72000, 0x1000), (0x2F80000, 0x1000), (0x3137000, 0x1000), (0x7000000, 0x10000)):
        mu.mem_map(base, sz)

    code = bytearray(slice_info[2])
    if patched:
        _apply_patch(code, slice_info[0], pid)
    mu.mem_write(slice_info[0], bytes(code))

    ret_insn = b"\xc0\x03\x5f\xd6"
    for addr in (0x2272218, 0x2F72878, 0x2F80A10, 0x2F80A38, 0x3137990, 0x313759C):
        mu.mem_write(addr, ret_insn)
    ng_ptr, acc_ptr = 0x7001000, 0x7001010
    mu.mem_write(ng_ptr, b"\x01")
    mu.mem_write(acc_ptr, b"\x00")

    cautions = []

    def on_code(uc, addr, _sz, _ud):
        if addr in (0x2F80A10, 0x2F80A38):
            uc.reg_write(UC_ARM64_REG_X0, ng_ptr)
        elif addr == 0x2F72878:
            uc.reg_write(UC_ARM64_REG_X0, acc_ptr)
        elif addr == 0x2272218:
            cid = struct.unpack("<I", bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1), 4)))[0]
            cautions.append(cid)

    mu.hook_add(UC_HOOK_CODE, on_code)
    sentinel = 0x7002000
    mu.mem_write(sentinel, ret_insn)
    mu.reg_write(UC_ARM64_REG_SP, 0x700E000)
    mu.reg_write(UC_ARM64_REG_X0, 0x7003000)
    mu.reg_write(UC_ARM64_REG_X30, sentinel)
    mu.emu_start(slice_info[0], sentinel, count=200)
    return cautions


def _emulate_startup_caution(path_kind: str, patched: bool) -> bool:
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm64_const import (
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W22,
        UC_ARM64_REG_W28,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X19,
        UC_ARM64_REG_X20,
        UC_ARM64_REG_X21,
    )

    sl = START_A if path_kind == "A" else START_B
    pid = "CTN-start-A" if path_kind == "A" else "CTN-start-B"
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, sz in ((0x2882000, 0x3000), (0x2F72000, 0x1000), (0x2F80000, 0x1000), (0x3137000, 0x1000), (0x7000000, 0x10000)):
        mu.mem_map(base, sz)

    code = bytearray(sl[2])
    if patched:
        _apply_patch(code, sl[0], pid)
    mu.mem_write(sl[0], bytes(code))

    ret_insn = b"\xc0\x03\x5f\xd6"
    for addr in (0x2882444, 0x2F72878, 0x2F80A10, 0x3137990, 0x313759C):
        mu.mem_write(addr, ret_insn)
    ng_ptr, acc_ptr = 0x7001000, 0x7001010
    mu.mem_write(ng_ptr, b"\x01")
    mu.mem_write(acc_ptr, b"\x00")

    caution_fired = [False]

    def on_code(uc, addr, _sz, _ud):
        if addr == 0x2F80A10:
            uc.reg_write(UC_ARM64_REG_X0, ng_ptr)
        elif addr == 0x2F72878:
            uc.reg_write(UC_ARM64_REG_X0, acc_ptr)
        elif addr in (0x28838C0, 0x2883D28, 0x28838CC):
            caution_fired[0] = True
            uc.emu_stop()
        elif addr in (0x28838D4, 0x2883D34):
            caution_fired[0] = False
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.reg_write(UC_ARM64_REG_SP, 0x700E000)
    mu.reg_write(UC_ARM64_REG_X19, 0x7004000)
    mu.reg_write(UC_ARM64_REG_X20, 0x7004100)
    mu.reg_write(UC_ARM64_REG_X21, 0x7004200)
    mu.reg_write(UC_ARM64_REG_W22, 0)
    mu.reg_write(UC_ARM64_REG_W28, 0)
    mu.emu_start(sl[0], sl[1], count=200)
    return caution_fired[0]


def _emulate_percentage_translator(slice_info: tuple, pid: str, pct: int, patched: bool) -> tuple:
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_X1, UC_ARM64_REG_X3, UC_ARM64_REG_X19, UC_ARM64_REG_X20

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, sz in ((0x190B000, 0x1000), (0x2C64000, 0x2000), (0x7000000, 0x10000)):
        mu.mem_map(base, sz)

    code = bytearray(slice_info[2])
    if patched:
        _apply_patch(code, slice_info[0], pid)
    mu.mem_write(slice_info[0], bytes(code))
    ret_insn = b"\xc0\x03\x5f\xd6"
    for addr in (0x190B0CC, 0x190B0FC):
        mu.mem_write(addr, ret_insn)

    out_obj, in_obj = 0x7002000, 0x7003000
    mu.mem_write(out_obj, b"\x00" * 0x100)
    mu.mem_write(in_obj, b"\x00" * 0x100)
    mu.mem_write(in_obj + 0x00, struct.pack("<I", pct))
    mu.mem_write(in_obj + 0x24, b"\x01")
    mu.mem_write(in_obj + 0x2C, struct.pack("<I", 2))

    def on_code(uc, addr, _sz, _ud):
        if addr in (0x190B0CC, 0x190B0FC):
            uc.reg_write(UC_ARM64_REG_W0, 0)

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.reg_write(UC_ARM64_REG_SP, 0x700E000)
    mu.reg_write(UC_ARM64_REG_X1, out_obj)
    mu.reg_write(UC_ARM64_REG_X3, in_obj)
    mu.reg_write(UC_ARM64_REG_X19, out_obj)
    mu.reg_write(UC_ARM64_REG_X20, in_obj)
    mu.emu_start(slice_info[0], slice_info[1], count=200)
    got_pct = struct.unpack("<i", bytes(mu.mem_read(out_obj + 0x48, 4)))[0]
    show_pct = mu.mem_read(out_obj + 0x4E, 1)[0]
    return got_pct, show_pct


def _emulate_percentage_total(dual: bool, patched: bool) -> tuple:
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W1, UC_ARM64_REG_X19, UC_ARM64_REG_X20

    sl = PCT_TOTAL_DUAL if dual else PCT_TOTAL_SINGLE
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, sz in ((0x190B000, 0x1000), (0x2C64000, 0x2000), (0x387C000, 0x1000), (0x7000000, 0x10000)):
        mu.mem_map(base, sz)

    code = bytearray(sl[2])
    if patched:
        for pid in (("PCT-tot-1", "PCT-tot-2", "PCT-tot-3", "PCT-tot-4") if dual else ("PCT-tot-6",)):
            _apply_patch(code, sl[0], pid)
    mu.mem_write(sl[0], bytes(code))
    if dual:
        # 0x2c64ff0 branches to 0x2c650f4 (`mov w0, #0; b #0x2c65008`) when NG=1 (stock)
        mu.mem_write(0x2C650F4, bytes.fromhex("00008052c4ffff17"))
    mu.mem_write(0x190B0CC, b"\xc0\x03\x5f\xd6")
    mu.mem_write(0x387C210, b"\x00\x0f\x11\x13")  # switch table for single-batt translator_battery_total_amount

    out_obj, in_obj = 0x7002000, 0x7003000
    mu.mem_write(out_obj, b"\x00" * 0x100)
    mu.mem_write(in_obj, b"\x00" * 0x100)
    mu.mem_write(in_obj + 0x00, struct.pack("<I", 80))
    mu.mem_write(in_obj + 0x24, b"\x01")
    mu.mem_write(in_obj + 0x50, b"\x01")
    mu.mem_write(out_obj + 0x40, struct.pack("<I", 2))
    mu.mem_write(out_obj + 0x48, struct.pack("<I", 60))

    stop_at = 0x2C6500C if dual else 0x2C6515C

    def on_code(uc, addr, _sz, _ud):
        if addr == 0x190B0CC:
            uc.reg_write(UC_ARM64_REG_W0, 0)
        elif addr == stop_at:
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.reg_write(UC_ARM64_REG_SP, 0x700E000)
    mu.reg_write(UC_ARM64_REG_X19, out_obj)
    mu.reg_write(UC_ARM64_REG_X20, in_obj)
    mu.reg_write(UC_ARM64_REG_W1, 0)
    mu.emu_start(sl[0], stop_at, count=200)
    val_40 = struct.unpack("<i", bytes(mu.mem_read(out_obj + 0x40, 4)))[0]
    val_4e = mu.mem_read(out_obj + 0x4E, 1)[0]
    return val_40, val_4e


def _emulate_pb_elf(so_path: Path, appfw_mem: bytearray, dirty_guard: bool = False) -> str:
    """Run libJit_a6700_B36/B37/B38 constructor in AArch64 Unicorn with /proc/self/maps and /proc/self/mem."""
    from elftools.elf.elffile import ELFFile
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
    from unicorn.arm64_const import (
        UC_ARM64_REG_SP,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X8,
        UC_ARM64_REG_X30,
    )

    AP_BASE = 0x10000000
    AP_END = 0x15500000
    ELF_BASE = 0x20000000

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(ELF_BASE, 0x40000)
    mu.mem_map(0x21000000, 0x10000)

    init_arr_sec = None
    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                mu.mem_write(ELF_BASE + seg["p_vaddr"], seg.data())
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_RELA":
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] == 1027:
                        mu.mem_write(ELF_BASE + rel["r_offset"], struct.pack("<Q", ELF_BASE + rel["r_addend"]))
        sec = elf.get_section_by_name(".init_array")
        if sec is not None:
            init_arr_sec = (sec["sh_addr"], sec["sh_size"])

    init_arr = []
    if init_arr_sec is not None:
        raw_ia = bytes(mu.mem_read(ELF_BASE + init_arr_sec[0], init_arr_sec[1]))
        for off in range(0, len(raw_ia), 8):
            val = struct.unpack_from("<Q", raw_ia, off)[0]
            if val:
                init_arr.append(val)

    maps_bytes = f"{AP_BASE:x}-{AP_END:x} r-xp 00000000 00:00 1 /usr/lib/appFw.so\n".encode("ascii")
    guard_mem = bytearray(appfw_mem)
    if dirty_guard:
        guard_mem[0x2C647F4] ^= 0xFF

    fds = {}
    next_fd = [10]
    result_buf = bytearray()

    def on_intr(uc, _intno, _ud):
        nr = uc.reg_read(UC_ARM64_REG_X8)
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)

        def read_cstr(addr):
            out = bytearray()
            while True:
                b = bytes(uc.mem_read(addr + len(out), 1))[0]
                if b == 0 or len(out) > 256:
                    break
                out.append(b)
            return out.decode("ascii", "replace")

        if nr == 56:  # openat
            p = read_cstr(x1)
            fd = next_fd[0]
            next_fd[0] += 1
            if p.endswith("/proc/self/maps"):
                fds[fd] = ("maps", 0)
            elif p.endswith("/proc/self/mem"):
                fds[fd] = ("mem", 0)
            elif "readcheck_result.txt" in p:
                fds[fd] = ("out", 0)
            else:
                fd = -2
            uc.reg_write(UC_ARM64_REG_X0, fd & 0xFFFFFFFFFFFFFFFF)
        elif nr == 63:  # read
            kind, pos = fds.get(x0, ("none", 0))
            if kind == "maps":
                chunk = maps_bytes[pos:pos + x2]
                uc.mem_write(x1, chunk)
                fds[x0] = ("maps", pos + len(chunk))
                uc.reg_write(UC_ARM64_REG_X0, len(chunk))
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:  # write
            kind, _ = fds.get(x0, ("none", 0))
            if kind == "out":
                result_buf.extend(bytes(uc.mem_read(x1, x2)))
            uc.reg_write(UC_ARM64_REG_X0, x2)
        elif nr == 67:  # pread64
            off = x3 - AP_BASE
            if 0 <= off and off + x2 <= len(guard_mem):
                uc.mem_write(x1, bytes(guard_mem[off:off + x2]))
                uc.reg_write(UC_ARM64_REG_X0, x2)
            else:
                uc.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 68:  # pwrite64
            off = x3 - AP_BASE
            if 0 <= off and off + x2 <= len(guard_mem):
                guard_mem[off:off + x2] = bytes(uc.mem_read(x1, x2))
                uc.reg_write(UC_ARM64_REG_X0, x2)
            else:
                uc.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:  # close
            fds.pop(x0, None)
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 175:  # geteuid
            uc.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 93:  # exit
            uc.emu_stop()
        else:
            uc.reg_write(UC_ARM64_REG_X0, (-38) & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, on_intr)
    mu.reg_write(UC_ARM64_REG_SP, 0x2100E000)
    sentinel = ELF_BASE + 0x3F000
    mu.mem_write(sentinel, b"\xd5\x03\x20\x1f")
    for fn in init_arr:
        mu.reg_write(UC_ARM64_REG_X0, 0)
        mu.reg_write(UC_ARM64_REG_X30, sentinel)
        mu.emu_start(fn, sentinel, count=500000)
    appfw_mem[:] = guard_mem
    return result_buf.decode("utf8", "replace")


class BattPctA6700Tests(unittest.TestCase):
    def test_libraries_are_present_and_pinned(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        for step in ("B36", "B37", "B38"):
            name, sha, _ = a6700_run.WRITE_STEPS[step]
            p = a6700_run.S3 / name
            self.assertTrue(p.is_file(), name)
            self.assertLess(p.stat().st_size, ct6_level1_run.LIB_MAX)
            self.assertEqual(c.sha256(p.read_bytes()), sha, step)
            self.assertEqual(a6700_run.DESIGN_BUILD[step], design["build_id"])
        self.assertEqual(ct6_level1_run.DESIGN_BUILD["battpct_a6700_v1"], design["build_id"])
        self.assertEqual(a6700_run.LEVELS["B36"], 3936)
        self.assertEqual(a6700_run.LEVELS["B37"], 3937)
        self.assertEqual(a6700_run.LEVELS["B38"], 3938)
        self.assertEqual(len(a6700_run.LEVELS), len(set(a6700_run.LEVELS.values())))
        self.assertIn("B36", a6700_run.READ_ONLY_STEPS)

    def test_design_and_header_consistency(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(design["design"], "battpct_a6700_v1")
        self.assertEqual(len(design["patches"]), 14)
        self.assertEqual(len(design["guards"]), 8)
        self.assertIn("OFFLINE-EMULATED ONLY", design["status"])
        text = HEADER.read_text(encoding="utf8")
        self.assertIn('#define PB_DESIGN "battpct_a6700_v1"', text)
        self.assertIn('#define PB_LIB "appFw.so"', text)
        self.assertIn(f'#define PB_BUILD "{design["build_id"]}"', text)
        self.assertIn("0x2c64808", text)
        self.assertIn("0x2883d04", text)

        appfw = os.environ.get("A6700_APPFW")
        if appfw and Path(appfw).is_file():
            raw = Path(appfw).read_bytes()
            self.assertEqual(c.sha256(raw), design["artifact_sha256"]["appFw.so"])
            for g in design["guards"]:
                off = int(g["file_off"], 16)
                self.assertEqual(raw[off:off + g["length"]], bytes.fromhex(g["bytes"]), g["note"])
            for p in design["patches"]:
                off = int(p["file_off"], 16)
                self.assertEqual(raw[off:off + p["length"]], bytes.fromhex(p["old"]), p["id"])

    def test_plan_launchers_and_kit_options(self):
        self.assertEqual(a6700_apply.STEPS["battpct-check"], ("B36",))
        self.assertEqual(a6700_apply.STEPS["battpct"], ("B37",))
        self.assertEqual(a6700_apply.STEPS["battpct-putback"], ("B38",))
        self.assertEqual(a6700_apply.one_session_plan(("B37",), False), ("B37",))
        for rel in (
            "macos/battpct_apply.command",
            "macos/battpct_putback.command",
            "windows/battpct_apply.cmd",
            "windows/battpct_putback.cmd",
        ):
            p = ROOT / rel
            self.assertTrue(p.is_file(), rel)
            txt = p.read_text(encoding="utf8")
            self.assertIn("OFFLINE-EMULATED ONLY", txt, rel)
            if rel.startswith("macos/"):
                self.assertTrue(bool(p.stat().st_mode & stat.S_IXUSR), rel)
        d = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        args = [tuple(a["args"]) for a in d["actions"]]
        self.assertIn(("battpct",), args)
        self.assertIn(("battpct-putback",), args)
        self.assertIn(("battpct-check",), args)
        self.assertIn(("--batt-pct",), [tuple(b["args"]) for b in d["boxes"]])
        self.assertIn("--batt-pct", d["extra"])

    def test_unicorn_caution_and_percentage_behavior(self):
        self.assertEqual(_emulate_caution(CTN_USING, "CTN-using", patched=False), [0x3E7])
        self.assertEqual(_emulate_caution(CTN_USING, "CTN-using", patched=True), [])
        self.assertEqual(_emulate_caution(CTN_SUB, "CTN-sub", patched=False), [0x3E7])
        self.assertEqual(_emulate_caution(CTN_SUB, "CTN-sub", patched=True), [])
        self.assertTrue(_emulate_startup_caution("A", patched=False))
        self.assertFalse(_emulate_startup_caution("A", patched=True))
        self.assertTrue(_emulate_startup_caution("B", patched=False))
        self.assertFalse(_emulate_startup_caution("B", patched=True))

        self.assertEqual(_emulate_percentage_translator(PCT_USING, "PCT-using-1", 75, patched=False), (75, 0))
        self.assertEqual(_emulate_percentage_translator(PCT_USING, "PCT-using-1", 75, patched=True), (75, 1))
        self.assertEqual(_emulate_percentage_translator(PCT_SUB, "PCT-sub-1", 60, patched=False), (60, 0))
        self.assertEqual(_emulate_percentage_translator(PCT_SUB, "PCT-sub-1", 60, patched=True), (60, 1))

        self.assertEqual(_emulate_percentage_total(dual=False, patched=False), (0, 0))
        self.assertEqual(_emulate_percentage_total(dual=False, patched=True), (2, 1))
        self.assertEqual(_emulate_percentage_total(dual=True, patched=False), (0, 0))
        self.assertEqual(_emulate_percentage_total(dual=True, patched=True), (2, 1))

    def test_unicorn_elf_lifecycle_and_guard_refusal(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        appfw_mem = bytearray(0x2D00000)
        for g in design["guards"]:
            off = int(g["file_off"], 16)
            appfw_mem[off:off + g["length"]] = bytes.fromhex(g["bytes"])
        for p in design["patches"]:
            off = int(p["file_off"], 16)
            appfw_mem[off:off + p["length"]] = bytes.fromhex(p["old"])
        stock_snap = bytes(appfw_mem)

        # B36 check -> READY, zero writes
        out36 = _emulate_pb_elf(a6700_run.S3 / "libJit_a6700_B36.so", appfw_mem)
        self.assertIn("readcheck 1 level 36", out36)
        self.assertIn(f"build {design['build_id']}", out36)
        self.assertIn("== level 36 verdict: READY", out36)
        self.assertEqual(bytes(appfw_mem), stock_snap)

        # Dirty guard refuses B37 apply with 0 writes
        dirty = bytearray(stock_snap)
        out37_bad = _emulate_pb_elf(a6700_run.S3 / "libJit_a6700_B37.so", dirty, dirty_guard=True)
        self.assertIn("!! refused:", out37_bad)
        self.assertNotIn("DONE:", out37_bad)
        self.assertEqual(dirty[0x2C64808:0x2C6480C], bytes.fromhex("81924039"))

        # B37 apply -> writes all 14 sites
        out37 = _emulate_pb_elf(a6700_run.S3 / "libJit_a6700_B37.so", appfw_mem)
        self.assertIn("DONE: every site holds the target bytes (apply)", out37)
        for p in design["patches"]:
            off = int(p["file_off"], 16)
            self.assertEqual(appfw_mem[off:off + p["length"]], bytes.fromhex(p["new"]))

        # B36 check while applied -> APPLIED
        out36_app = _emulate_pb_elf(a6700_run.S3 / "libJit_a6700_B36.so", appfw_mem)
        self.assertIn("== level 36 verdict: APPLIED", out36_app)

        # B38 putback -> exact stock restoration
        out38 = _emulate_pb_elf(a6700_run.S3 / "libJit_a6700_B38.so", appfw_mem)
        self.assertIn("DONE: every site holds the target bytes (put back)", out38)
        self.assertEqual(bytes(appfw_mem), stock_snap)

    def test_a6700_apply_dry_run_and_selftest(self):
        for cmd_args in (
            ["battpct-check", "--dry-run"],
            ["battpct", "--dry-run"],
            ["battpct-putback", "--dry-run"],
            ["battpct-check", "--selftest"],
            ["battpct", "--selftest"],
            ["battpct-putback", "--selftest"],
            ["--battpct-only", "--selftest"],
            ["--battpct-putback", "--selftest"],
            ["apply", "--batt-pct", "--selftest"],
            ["putback", "--batt-pct", "--selftest"],
        ):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), *cmd_args],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 0, f"{cmd_args} failed:\n{r.stdout}\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
