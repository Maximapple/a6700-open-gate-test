"""Offline tests for True Shutter Angle 3.0 (shutterangle3_a6700_v1) on Sony A6700 2.00.

Verifies pinned shared libraries, design JSON / header consistency, disjoint
address/LEVELS allocation, offline dry-run/selftest flows, launchers, and
(when A6700_APPFW is set) real-binary AArch64 Unicorn checks A1..B3.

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
SHUTTER_DIR = REPO / "contrib" / "a6700" / "shutter3"

EXPECTED_SO = {
    "C36": ("libJit_a6700_shutterangle3_36.so", "20f335c1134a62f573702784f22585e90ac712d948b16c5d4b0225d5e7cdcf06"),
    "C37": ("libJit_a6700_shutterangle3_37.so", "a8dbc0af1ea5e1e1d3d4b413c4229f8583b02723605357f25e57c76a84eff508"),
    "C38": ("libJit_a6700_shutterangle3_38.so", "bc0e5faf3978f41c9bf7ba140cca0ce7b8dd8567a6a83268733c6f9a6ab20816"),
}


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _extract_addrs(doc: dict) -> set:
    addrs = set()
    for list_key in ("patches", "sites", "entries"):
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

    assert set(EXPECTED_SO) <= set(ar.WRITE_STEPS)
    assert "C36" in ar.READ_ONLY_STEPS
    for step, (fname, sha) in EXPECTED_SO.items():
        so = HELPER_A6700 / fname
        assert so.is_file(), f"missing {so}"
        assert _sha256(so) == sha
        assert ar.PINS[step] == (fname, sha)

    assert len(set(ar.LEVELS.values())) == len(ar.LEVELS)
    assert ar.LEVELS["C36"] == 5136
    assert ar.LEVELS["C37"] == 5137
    assert ar.LEVELS["C38"] == 5138

    j_contrib = json.loads((SHUTTER_DIR / "shutterangle3_a6700_v1.json").read_text(encoding="utf8"))
    j_design = json.loads((DESIGNS / "shutterangle3_a6700_v1.json").read_text(encoding="utf8"))
    assert j_contrib == j_design
    assert j_design["design"] == "shutterangle3_a6700_v1"
    assert len(j_design["patches"]) == 177
    assert j_design["hooks"] == 14

    h_contrib = (SHUTTER_DIR / "expected_pb_shutterangle3_a6700_v1.h").read_text(encoding="utf8")
    h_helper = (CT6 / "helper" / "expected_pb_shutterangle3_a6700_v1.h").read_text(encoding="utf8")
    assert h_contrib == h_helper

    readme = (SHUTTER_DIR / "README.md").read_text(encoding="utf8")
    assert "OFFLINE-EMULATED ONLY" in readme


def test_disjoint_from_existing_a6700_designs():
    j_sh = json.loads((DESIGNS / "shutterangle3_a6700_v1.json").read_text(encoding="utf8"))
    sh_addrs = _extract_addrs(j_sh)
    assert len(sh_addrs) == 177

    # RX cave inside 0x01720000..0x01722000, well clear of .rela.dyn tail at 0x01764e80.
    cave_addrs = [a for a in sh_addrs if 0x01700000 <= a < 0x01780000]
    assert cave_addrs and all(0x01720000 <= a < 0x01722000 for a in cave_addrs)

    for p in DESIGNS.glob("*a6700*.json"):
        if p.name == "shutterangle3_a6700_v1.json":
            continue
        other = json.loads(p.read_text(encoding="utf8"))
        if not isinstance(other, dict):
            continue
        other_addrs = _extract_addrs(other)
        assert not (sh_addrs & other_addrs), f"address overlap with {p.name}"


def test_launchers_and_kit_options():
    for name in ("shutterangle3_check.command", "shutterangle3_apply.command", "shutterangle3_putback.command"):
        p = REPO / "macos" / name
        assert p.is_file()
        assert os.access(p, os.X_OK), f"{p} must be executable"
        assert b"\r\n" not in p.read_bytes(), f"{p} must use LF"
    for name in ("shutterangle3_check.cmd", "shutterangle3_apply.cmd", "shutterangle3_putback.cmd"):
        p = REPO / "windows" / name
        assert p.is_file()
        assert b"\r\n" in p.read_bytes(), f"{p} must use CRLF"

    kit = json.loads((REPO / "desktop" / "kit_options.json").read_text(encoding="utf8"))
    action_args = [tuple(act.get("args", [])) for act in kit["actions"]]
    for expected in (("shutterangle3-check",), ("shutterangle3",), ("shutterangle3-putback",)):
        assert expected in action_args


@pytest.mark.parametrize("step", ["C36", "C37", "C38"])
def test_offline_runner_dry_run_and_selftest(step):
    script = CT6 / "a6700_run.py"
    for mode in ("--dry-run", "--selftest"):
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(script), step, mode],
            capture_output=True,
            text=True,
            encoding="utf8",
            check=False,
        )
        assert r.returncode == 0, f"failed {step} {mode}:\n{r.stdout}\n{r.stderr}"


@pytest.mark.parametrize("what", ["shutterangle3-check", "shutterangle3", "shutterangle3-putback"])
def test_offline_apply_dry_run_and_selftest(what):
    script = CT6 / "a6700_apply.py"
    for flags in (["--dry-run"], ["--selftest"], ["--replug", "--selftest"]):
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(script), what, *flags],
            capture_output=True,
            text=True,
            encoding="utf8",
            check=False,
        )
        assert r.returncode == 0, f"failed {what} {flags}:\n{r.stdout}\n{r.stderr}"


def test_real_binary_unicorn_if_firmware_present():
    fw = os.environ.get("A6700_APPFW", "")
    if not fw or not Path(fw).is_file():
        pytest.skip("A6700_APPFW not set to local A6700 2.00 appFw.so")
    r = subprocess.run(
        [sys.executable, str(SHUTTER_DIR / "build_shutter3_a6700.py"), "--verify-only"],
        capture_output=True,
        text=True,
        encoding="utf8",
        check=False,
    )
    assert r.returncode == 0, f"Unicorn verification failed:\n{r.stdout}\n{r.stderr}"
    assert "ALL PASS" in r.stdout
