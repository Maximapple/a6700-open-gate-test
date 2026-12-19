"""Offline verification of ftpbkclamp_a6700_v1 (f36/f37/f38).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DESIGN = ROOT / "windows/tools/modding/designs/ftpbkclamp_a6700_v1.json"
EMU_RES = ROOT / "contrib/a6700/ftp/emulation_result_ftpbkclamp.txt"
HELPER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper_a6700"

PINS = {
    "libJit_a6700_f36.so": (16320, "8a8e9a73c989cde7"),
    "libJit_a6700_f37.so": (17920, "5d7461d1714215fa"),
    "libJit_a6700_f38.so": (17976, "6e129fab648885fa"),
}


def test_design_invariants() -> None:
    d = json.loads(DESIGN.read_text(encoding="utf8"))
    assert d["design"] == "ftpbkclamp_a6700_v1"
    assert d["build"] == "a6700_200"
    assert d["ram"] == []
    assert d["bkids"] == ["0x2cf03e0", "0x2cf03e8"]
    lo, hi = (int(x, 16) for x in d["window"])
    # Disjoint from cineei2 (0x1750000..0x17500c0) and bkclamp3 (0x1751020..0x17510b0)
    assert hi <= 0x1750000 or lo >= 0x17510B0
    assert len(d["patches"]) == 10
    assert sum(1 for p in d["patches"] if p["kind"] == "S-hook") == 4


def test_so_pins_and_sizes() -> None:
    for name, (sz, sha16) in PINS.items():
        p = HELPER / name
        assert p.is_file()
        data = p.read_bytes()
        assert data[:4] == b"\x7fELF" and data[4] == 2 and data[18] == 0xB7
        assert len(data) == sz
        assert hashlib.sha256(data).hexdigest()[:16] == sha16


def test_emulation_result_clean() -> None:
    txt = EMU_RES.read_text(encoding="utf8")
    assert "19 passed, 0 failed" in txt
    assert "FAIL " not in txt
    assert "co-resident w/ bkclamp3" in txt
