"""Offline AGENTS.md section 1-6 compliance & emulation suite for A6700 2.00 a6700boot_v1."""

import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
SDBOOT = KIT / "helper_a6700/sdboot"
EMU = SDBOOT / "emu"


def _dev_dir():
    for var in ("A6700_FW_DEV", "A6700_DEV"):
        env = os.environ.get(var)
        if env and Path(env).is_dir():
            return Path(env)
    return None


def _elf_dyn_and_pts(data: bytes):
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1
    e_type, e_mach = struct.unpack_from("<HH", data, 16)
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)
    pts = []
    segs = []
    dyn = {}
    needed = []
    for i in range(e_phnum):
        p = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
        pts.append(p[0])
        if p[0] == 1:
            segs.append((p[3], p[2], p[4], p[5]))

    def v2o(va):
        for vaddr, off, _, fsz in segs:
            if vaddr <= va < vaddr + fsz:
                return off + (va - vaddr)
        raise AssertionError(f"va not in segments: {hex(va)}")

    for i in range(e_phnum):
        p = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
        if p[0] == 2:
            for k in range(0, p[5], 16):
                tag, val = struct.unpack_from("<qQ", data, p[2] + k)
                if tag == 0:
                    break
                if tag == 1:
                    needed.append(val)
                else:
                    dyn.setdefault(tag, val)
    needed_names = []
    und = []
    if 5 in dyn:
        st = v2o(dyn[5])

        def s(o):
            end = data.find(b"\0", st + o)
            return data[st + o : end].decode()

        needed_names = [s(o) for o in needed]
        if 6 in dyn:
            nsym = 0
            for i in range(e_shnum):
                sh = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
                if sh[1] == 11:
                    nsym = sh[5] // 24
            if not nsym and 4 in dyn:
                nsym = struct.unpack_from("<I", data, v2o(dyn[4]) + 4)[0]
            so = v2o(dyn[6])
            for i in range(1, nsym):
                name_off, _, _, shndx, _, _ = struct.unpack_from("<IBBHQQ", data, so + i * 24)
                if shndx == 0:
                    und.append(s(name_off))
    return {"e_type": e_type, "e_mach": e_mach, "pts": pts, "needed": needed_names, "und": und}


def test_pins_and_runner_sync():
    r = subprocess.run(
        [sys.executable, "-B", str(SDBOOT / "pins_for_runner.py"), "--check"],
        capture_output=True, text=True, check=True,
    )
    assert "37 loader steps of build a6700boot_v1" in r.stdout

    for step in ("check", "SD42"):
        selftest = subprocess.run(
            [sys.executable, "-B", str(KIT / "a6700_run.py"), step, "--selftest"],
            capture_output=True, text=True, check=True,
        )
        assert selftest.returncode == 0

    for flash_step in ("SD40", "SD41", "SD58", "SD59"):
        refuse_flash = subprocess.run(
            [sys.executable, "-B", str(KIT / "a6700_run.py"), flash_step, "--writes-memory", "--go"],
            capture_output=True, text=True,
        )
        assert refuse_flash.returncode != 0
        assert "--writes-flash" in (refuse_flash.stdout + refuse_flash.stderr)


def test_elf_sizes_and_freestanding():
    so_files = sorted(SDBOOT.glob("*.so"))
    assert len(so_files) == 57
    for p in so_files:
        assert p.stat().st_size <= 65520, f"{p.name} exceeds 65520 B: {p.stat().st_size}"

    helper_b = (SDBOOT / "a6700boot_helper").read_bytes()
    hi = _elf_dyn_and_pts(helper_b)
    assert hi["e_type"] == 2 and hi["e_mach"] == 183
    assert 2 not in hi["pts"] and 3 not in hi["pts"], "a6700boot_helper must be static with no PT_INTERP/PT_DYNAMIC"

    hook_b = (SDBOOT / "a6700boot_hook.so").read_bytes()
    hki = _elf_dyn_and_pts(hook_b)
    assert hki["e_type"] == 3 and hki["e_mach"] == 183
    assert hki["needed"] == [] and hki["und"] == []


def test_step_ids_and_agents_static_compliance():
    pins = json.loads((SDBOOT / "a6700boot_pins.json").read_text(encoding="utf8"))
    for step in pins["steps"]:
        assert not re.fullmatch(r"X\d+", step), f"unexpected X step: {step}"
        assert not re.fullmatch(r"W\d+", step), f"unexpected W step: {step}"

    helper_c = (SDBOOT / "a6700boot_helper.c").read_text(encoding="utf8")
    m = re.search(r"#define\s+SD_FILE_CAP\s+(\d+)", helper_c)
    assert m and 1 <= int(m.group(1)) <= 256

    sec2_c = (
        "mkdosfs", "uc_mkfs", "pformat", "edisx", "ud_fsys", "ud_lerase",
        "ud_wbi_drop", "ud_nor", "loader_writer", "nor_loader_writer",
        "firmup", "ud_send_lsi", "/setting/", "up.sh", "change_mode.sh",
        "Backup.bin", "Backup_write", "NsBkSet", "bk.elf",
        "/dev/nflash", "/dev/pnflash", "/dev/cnflash",
        "insmod", "rmmod", "reboot", "poweroff", "mount(", "umount(",
        "/dev/mem", "/proc/udm", "sshd", "dhcpd",
    )
    for src_name in ("a6700boot_helper.c", "a6700boot_hook.c", "a6700boot_cp.c", "a6700boot_ctl.c", "a6700boot_put.c"):
        txt = (SDBOOT / src_name).read_text(encoding="utf8")
        for forbidden in sec2_c:
            assert forbidden not in txt, f"{forbidden!r} in {src_name}"

    elfs = [
        SDBOOT / "a6700boot_helper",
        SDBOOT / "a6700boot_hook.so",
        SDBOOT / "a6700boot_cp.so",
        *sorted(SDBOOT.glob("libJit_a6700_SD3[01].so")),
        *sorted(SDBOOT.glob("libJit_a6700_SD4[0-9].so")),
        *sorted(SDBOOT.glob("libJit_a6700_SD5[0-9].so")),
    ]
    for elf in elfs:
        blob = elf.read_bytes()
        for forbidden in sec2_c:
            assert forbidden.encode() not in blob, f"{forbidden!r} in ELF {elf.name}"

    bad_needles = ("/Users" + "/", ".para" + "dev", "D08D601F" + "53D9")
    checked_files = [
        KIT / "a6700_run.py",
        *sorted(SDBOOT.glob("*.c")),
        *sorted(SDBOOT.glob("*.h")),
        *sorted(SDBOOT.glob("*.py")),
        *sorted(SDBOOT.glob("*.md")),
        *sorted(EMU.glob("*.c")),
        *sorted(EMU.glob("*.py")),
        Path(__file__).resolve(),
    ]
    for p in checked_files:
        txt = p.read_text(encoding="utf8")
        for needle in bad_needles:
            assert needle not in txt, f"unexpected literal {needle!r} in {p}"

    readme = (SDBOOT / "README.md").read_text(encoding="utf8")
    design = (SDBOOT / "DESIGN.md").read_text(encoding="utf8")
    assert "OFFLINE-EMULATED ONLY" in readme and "OFFLINE-EMULATED ONLY" in design


def test_dash_script_flow_checks():
    if not Path("/bin/dash").is_file():
        pytest.skip("/bin/dash not installed")
    dev = _dev_dir()
    if dev is None:
        pytest.skip("unpacked A6700 2.00 dev tree not present")
    bt = dev / "nflasha15_unpacked/bin/startBTCore.sh"
    if not bt.is_file():
        bt = dev / "nflasha15/bin/startBTCore.sh"
    assert bt.is_file()
    r = subprocess.run(["/bin/dash", "-n", str(bt)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_unicorn_section5_all_gates():
    dev = _dev_dir()
    if dev is None:
        pytest.skip("unpacked A6700 2.00 dev tree not present")
    env = dict(os.environ, A6700_FW_DEV=str(dev))
    subprocess.run([sys.executable, "-B", str(EMU / "prepare_emu.py")], env=env, check=True)
    r_cp = subprocess.run([sys.executable, "-B", str(EMU / "emu_a6700cp_diff.py")], env=env, capture_output=True, text=True, check=True)
    assert "ALL PASS" in r_cp.stdout
    r_ro = subprocess.run([sys.executable, "-B", str(EMU / "emu_a6700read_out.py")], env=env, capture_output=True, text=True, check=True)
    assert "ALL PASS" in r_ro.stdout
    r_boot = subprocess.run([sys.executable, "-B", str(EMU / "emu_a6700boot.py")], env=env, capture_output=True, text=True, check=True)
    assert "ALL PASS (66 checks)" in r_boot.stdout
