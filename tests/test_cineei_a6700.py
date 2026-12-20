"""Offline tests for the A6700 2.00 Cine EI bundle (cineei2_a6700_v1 + ceiiso_a6700_v1 + bkclamp3_a6700_v1).

Verifies pinned shared libraries, design JSON / header integrity, zero address overlap
against all existing A6700 designs (including shutterangle3_a6700_v1's reserved RX/BSS range),
CLI --dry-run / --selftest flows, launchers/kit_options, and (when A6700_APPFW is set) full
AArch64 Unicorn ELF lifecycle + real-binary hook emulation across all three components.

OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
CT6 = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
HELPER_A6700 = CT6 / "helper_a6700"
DESIGNS = REPO / "windows" / "tools" / "modding" / "designs"
CINEEI_DIR = REPO / "contrib" / "a6700" / "cineei"

CINE_DESIGNS = ("cineei2_a6700_v1", "ceiiso_a6700_v1", "bkclamp3_a6700_v1")
STEP_MAP = {
    "cineei2_a6700_v1": ("E36", "E37", "E38"),
    "ceiiso_a6700_v1": ("i36", "i37", "i38"),
    "bkclamp3_a6700_v1": ("k36", "k37", "k38"),
}
RESERVED_SHUTTER3_CAVE = range(0x01720000, 0x01722000)
RESERVED_SHUTTER3_BSS = range(0x148E8C00, 0x148E8E00)


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _extract_addrs(doc: dict) -> set:
    addrs = set()
    for list_key in ("patches", "sites", "entries", "s0_patches", "ds_patches"):
        items = doc.get(list_key, [])
        for item in (items if isinstance(items, list) else []):
            if not isinstance(item, dict):
                continue
            for addr_key in ("va", "addr", "vaddr"):
                val = item.get(addr_key)
                if isinstance(val, str) and val.startswith("0x"):
                    addrs.add(int(val, 16))
                elif isinstance(val, int):
                    addrs.add(val)
    return addrs


def test_pinned_libraries_and_artifacts():
    sys.path.insert(0, str(CT6))
    import a6700_run as ar  # noqa: E402

    for design in CINE_DESIGNS:
        prefix = design.split("_")[0]
        for level, step in zip((36, 37, 38), STEP_MAP[design]):
            so = HELPER_A6700 / f"libJit_a6700_{prefix}_{level}.so"
            assert so.is_file(), f"missing {so}"
            assert step in ar.PINS
            assert _sha256(so) == ar.PINS[step][1]
            assert ar.PINS[step][0] == so.name
            if level == 36:
                assert step in ar.READ_ONLY_STEPS

    assert (DESIGNS / "ceiiso_a6700_v1.json").read_text(encoding="utf8") == (
        CINEEI_DIR / "ceiiso" / "ceiiso_a6700_v1.json"
    ).read_text(encoding="utf8")
    assert (DESIGNS / "bkclamp3_a6700_v1.json").read_text(encoding="utf8") == (
        CINEEI_DIR / "bkclamp3" / "bkclamp3_a6700_v1.json"
    ).read_text(encoding="utf8")
    assert (DESIGNS / "cineei2_a6700_v1.json").read_text(encoding="utf8") == (
        CINEEI_DIR / "cineei2" / "cineei2_a6700_v1.json"
    ).read_text(encoding="utf8")
    assert (CT6 / "helper" / "expected_pb_bkclamp3_a6700_v1.h").read_text(encoding="utf8") == (
        CINEEI_DIR / "bkclamp3" / "expected_pb_bkclamp3_a6700_v1.h"
    ).read_text(encoding="utf8")

    readme = (CINEEI_DIR / "README.md").read_text(encoding="utf8")
    assert "OFFLINE-EMULATED ONLY" in readme


def test_disjoint_from_existing_and_reserved_a6700_designs():
    mine = {}
    for design in CINE_DESIGNS:
        doc = json.loads((DESIGNS / f"{design}.json").read_text(encoding="utf8"))
        mine[design] = _extract_addrs(doc)
        assert mine[design], f"no addresses extracted for {design}"

    # Mutually disjoint across the 3 Cine EI components themselves
    for i, a in enumerate(CINE_DESIGNS):
        for b in CINE_DESIGNS[i + 1:]:
            assert not (mine[a] & mine[b]), f"internal overlap between {a} and {b}"

    all_mine = set().union(*mine.values())

    # Clear of shutterangle3 reserved RX cave and BSS state
    for a in all_mine:
        assert a not in RESERVED_SHUTTER3_CAVE, f"{a:#x} hits shutterangle3 cave"
        assert a not in RESERVED_SHUTTER3_BSS, f"{a:#x} hits shutterangle3 BSS"

    # Disjoint from every other design JSON in designs/
    for p in DESIGNS.glob("*.json"):
        if p.stem in CINE_DESIGNS:
            continue
        other = json.loads(p.read_text(encoding="utf8"))
        if not isinstance(other, dict):
            continue
        other_addrs = _extract_addrs(other)
        assert not (all_mine & other_addrs), f"address overlap with {p.name}"


def test_launchers_and_kit_options():
    for name in ("cineei_check.command", "cineei_apply.command", "cineei_putback.command"):
        p = REPO / "macos" / name
        assert p.is_file()
        assert os.access(p, os.X_OK), f"{p} must be executable"
        assert b"\r\n" not in p.read_bytes(), f"{p} must use LF"
    for name in ("cineei_check.cmd", "cineei_apply.cmd", "cineei_putback.cmd"):
        p = REPO / "windows" / name
        assert p.is_file()
        assert b"\r\n" in p.read_bytes(), f"{p} must use CRLF"

    kit = json.loads((REPO / "desktop" / "kit_options.json").read_text(encoding="utf8"))
    action_args = [tuple(act.get("args", [])) for act in kit["actions"]]
    assert ("cineei-check",) in action_args
    assert ("--cineei-only",) in action_args
    assert ("--cineei-only", "--putback") in action_args


@pytest.mark.parametrize("cli_args", [
    ["cineei-check", "--dry-run"],
    ["cineei-check", "--selftest"],
    ["--cineei-only", "--dry-run"],
    ["--cineei-only", "--selftest"],
    ["--cineei-only", "--putback", "--dry-run"],
    ["--cineei-only", "--putback", "--selftest"],
    ["cineei", "--dry-run"],
    ["cineei-putback", "--selftest"],
])
def test_a6700_apply_cineei_cli(cli_args):
    r = subprocess.run(
        [sys.executable, "-B", str(CT6 / "a6700_apply.py"), *cli_args],
        capture_output=True, text=True, check=True,
    )
    assert "nothing was sent to any device" in r.stdout


@pytest.mark.parametrize("script", [
    CINEEI_DIR / "ceiiso" / "emu_ceiiso_a6700.py",
    CINEEI_DIR / "bkclamp3" / "emu_bkw3_a6700.py",
    CINEEI_DIR / "cineei2" / "emu_cineei2_a6700.py",
])
def test_unicorn_cineei_emulation(script):
    appfw = os.environ.get("A6700_APPFW", "")
    if not appfw or not Path(appfw).is_file():
        pytest.skip("A6700_APPFW must point to A6700 2.00 appFw.so")
    r = subprocess.run([sys.executable, "-B", str(script), appfw], capture_output=True, text=True)
    assert r.returncode == 0, f"{script.name} failed:\n{r.stdout}\n{r.stderr}"
    assert "ALL PASS" in r.stdout
