"""Offline tests for ILCE-6700 2.00 dualbaseiso_a6700_v1 (800 <-> 2500 toggle).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DESIGN_PATH = ROOT / "windows/tools/modding/designs/dualbaseiso_a6700_v1.json"
HELPER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper_a6700"
CONTRIB = ROOT / "contrib/a6700/dualbaseiso"

EXPECTED_SHA = {
    "libJit_a6700_q36.so": (
        17152,
        "5fd7dbd3d5094d44d8ed308d964ee8b3370bf99e2508a1f1c643177c5e86ddfd"
    ),
    "libJit_a6700_q37.so": (
        18704,
        "35415062919948fd2fcc2983e9841a0ba3a377c2d08a99a72bbdbe33957723ca"
    ),
    "libJit_a6700_q38.so": (
        18744,
        "0e4637252b7c8c6e9b5d96e20ad67091231b3fedb21c1e0c84b2640048ddc62a"
    )
}


def test_design_metadata():
    d = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
    assert d["design"] == "dualbaseiso_a6700_v1"
    assert d["build"] == "a6700_200"
    assert d["artifact_sha256"]["appFw.so"] == "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
    assert d["base_iso"]["low"]["iso"] == 800
    assert d["base_iso"]["high"]["iso"] == 2500
    assert len(d["patches"]) > 0


def test_pinned_helper_libs():
    for name, (sz, sha) in EXPECTED_SHA.items():
        p = HELPER / name
        assert p.is_file(), f"missing {p}"
        raw = p.read_bytes()
        assert len(raw) == sz, f"{name} size mismatch"
        assert hashlib.sha256(raw).hexdigest() == sha, f"{name} sha mismatch"


def test_zero_leaks():
    forbidden = (b"/" + b"Users/", b"." + b"paradev", b"D08D" + b"601F53D9")
    for p in (
        DESIGN_PATH,
        CONTRIB / "README.md",
        CONTRIB / "build_dualbaseiso.py",
        CONTRIB / "expected_pb_dualbaseiso_a6700_v1.h",
        CONTRIB / "dualbaseiso_a6700_v1.json",
        *(HELPER / n for n in EXPECTED_SHA),
    ):
        raw = p.read_bytes()
        for tok in forbidden:
            assert tok not in raw, f"leak {tok!r} in {p}"


def test_unicorn_roundtrip():
    appfw = os.environ.get("A6700_APPFW")
    if not appfw or not Path(appfw).is_file():
        pytest.skip("set A6700_APPFW to run live Unicorn emulation against appFw.so")
    sys.path.insert(0, str(CONTRIB))
    import build_dualbaseiso as B  # noqa: E402

    z = Path(appfw).read_bytes()
    cave_new, _, hook_specs, _, _, _ = B.build_artifacts(z)
    built = {
        f"q{lv}": (
            HELPER / f"libJit_a6700_q{lv}.so",
            EXPECTED_SHA[f"libJit_a6700_q{lv}.so"][1],
            EXPECTED_SHA[f"libJit_a6700_q{lv}.so"][0],
        )
        for lv in (36, 37, 38)
    }
    log = []
    B.emu_logic(z, cave_new, hook_specs, log)
    B.emu_elf(z, built, cave_new, hook_specs, log)
    assert len(log) == 2 and all(x.startswith("PASS ") for x in log)
