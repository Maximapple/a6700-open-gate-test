"""Offline tests for A6700 2.00 volatile Movie-only HsTypeToIndex & volatile og57cp (OFFLINE-EMULATED ONLY — not yet tested on physical hardware)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
CONTRIB = ROOT / "contrib" / "a6700_volatile_og57cp"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CONTRIB))

import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import ct1_common as c  # noqa: E402
import verify_volatile_hstype as vvh  # noqa: E402


class VolatileHsTypeA6700Tests(unittest.TestCase):
    def test_libraries_pinned_elf_size_and_unique_levels(self):
        expected_steps = {
            "VH41": ("libJit_a6700_vol_hstype_apply.so", 6041),
            "VH42": ("libJit_a6700_vol_hstype_putback.so", 6042),
            "KV43": ("libJit_a6700_og57cp_vol_apply.so", 6143),
            "KV44": ("libJit_a6700_og57cp_vol_putback.so", 6144),
        }
        for step, (fname, lvl) in expected_steps.items():
            name, sha, _ = a6700_run.WRITE_STEPS[step]
            self.assertEqual(name, fname)
            self.assertEqual(a6700_run.PINS[step], (name, sha))
            self.assertEqual(a6700_run.LEVELS[step], lvl)

            lib_s3 = a6700_run.S3 / name
            lib_contrib = CONTRIB / name
            self.assertTrue(lib_s3.is_file(), f"missing {lib_s3}")
            self.assertTrue(lib_contrib.is_file(), f"missing {lib_contrib}")
            raw = lib_s3.read_bytes()
            self.assertEqual(raw, lib_contrib.read_bytes(), f"{name} mismatch between S3 and contrib")
            self.assertLessEqual(len(raw), 65520)
            self.assertEqual(c.sha256(raw), sha, step)

            with open(lib_s3, "rb") as f:
                ef = ELFFile(f)
                self.assertEqual(ef["e_machine"], "EM_AARCH64")
                self.assertEqual(ef["e_type"], "ET_DYN")
                dyn = ef.get_section_by_name(".dynamic")
                needed = [t.needed for t in dyn.iter_tags("DT_NEEDED")] if dyn else []
                soname = [t.soname for t in dyn.iter_tags("DT_SONAME")] if dyn else []
                self.assertEqual(needed, ["libsencore.so"], name)
                self.assertEqual(soname, ["libJit.so"], name)

        self.assertEqual(len(a6700_run.LEVELS), len(set(a6700_run.LEVELS.values())))
        names = [v[0].lower() for v in a6700_run.PINS.values()]
        self.assertEqual(len(names), len(set(names)))

    def test_write_result_contract_for_new_steps(self):
        prev = a6700_run.WHICH
        try:
            for step, lvl in (("VH41", "41"), ("VH42", "42"), ("KV43", "43"), ("KV44", "44")):
                a6700_run.WHICH = step
                payload, mode = a6700_run.run_helper(b"")
                self.assertEqual(mode, "canned")
                facts = a6700_run.write_result(payload)
                self.assertTrue(facts["header_ok"], step)
                self.assertTrue(facts["complete"], step)
                self.assertTrue(facts["s3"]["ok"], step)
                self.assertEqual(facts["s3"]["outcome"], "DONE", step)
                self.assertIn(f"readcheck 1 level {lvl}", payload.decode())
        finally:
            a6700_run.WHICH = prev

    def test_forms_launchers_and_kit_options(self):
        self.assertEqual(a6700_apply.STEPS["vol-hstype"], ("VH41",))
        self.assertEqual(a6700_apply.STEPS["vol-hstype-putback"], ("VH42",))
        self.assertEqual(a6700_apply.STEPS["apply57-vol"], ("L13", "L5", "KV43", "K19"))
        self.assertEqual(a6700_apply.STEPS["putback57-vol"], ("K20", "KV44", "L6", "L14"))

        for stem in (
            "vol_hstype_apply",
            "vol_hstype_putback",
            "open_gate_57k_vol_apply",
            "open_gate_57k_vol_putback",
        ):
            mac = ROOT / "macos" / f"{stem}.command"
            win = ROOT / "windows" / f"{stem}.cmd"
            self.assertTrue(mac.is_file() and os.access(mac, os.X_OK), mac)
            self.assertTrue(win.is_file() and b"\r\n" in win.read_bytes(), win)

        opts = json.loads((ROOT / "desktop" / "kit_options.json").read_text(encoding="utf8"))
        by_name = {entry["name"]: entry for entry in opts["actions"]}
        for label, arg in (
            ("Open gate 57k volatile apply", "apply57-vol"),
            ("Volatile HsTypeToIndex apply", "vol-hstype"),
        ):
            self.assertEqual(by_name[label]["args"], [arg])
            self.assertIn("OFFLINE-EMULATED ONLY", by_name[label]["text"])
        self.assertEqual(by_name["Open gate 57k volatile putback"]["args"], ["putback57-vol"])
        self.assertEqual(by_name["Volatile HsTypeToIndex putback"]["args"], ["vol-hstype-putback"])

    def test_designs_disjoint_from_other_cpapp_patches(self):
        standalone = json.loads((CONTRIB / "volatile_hstype_a6700_200.json").read_text(encoding="utf8"))
        combined = json.loads((CONTRIB / "og57cp_volatile_a6700_v1.json").read_text(encoding="utf8"))
        vvh.verify_design_metadata(standalone, combined)
        text_spans = [(int(p["ram_address"], 16), 4) for p in standalone["patches"]]
        for jf in sorted((ROOT / "contrib").rglob("*.json")):
            if jf.parent == CONTRIB:
                continue
            data = json.loads(jf.read_text(encoding="utf8"))
            for p in data.get("patches", []):
                if isinstance(p, dict) and "ram_address" in p:
                    a = int(p["ram_address"], 16)
                    n = p.get("length", len(p.get("old", "")) // 2 or 4)
                    self.assertFalse(any(a < s + m and s < a + n for s, m in text_spans), f"{jf.name} overlaps {a:#x}")

    def test_apply_selftest_and_dry_run(self):
        for form in ("vol-hstype", "vol-hstype-putback", "apply57-vol", "putback57-vol"):
            for flag in ("--selftest", "--dry-run"):
                subprocess.run(
                    [sys.executable, "-B", str(CT6 / "a6700_apply.py"), form, flag],
                    capture_output=True,
                    text=True,
                    check=True,
                )

    def test_unicorn_emulation_and_repro(self):
        standalone = json.loads((CONTRIB / "volatile_hstype_a6700_200.json").read_text(encoding="utf8"))
        combined = json.loads((CONTRIB / "og57cp_volatile_a6700_v1.json").read_text(encoding="utf8"))
        cp_path = vvh.find_cpapp(None)
        cp_bytes = cp_path.read_bytes() if cp_path is not None else None
        if cp_bytes is not None:
            vvh.verify_firmware_and_designs(cp_bytes, standalone, combined)
            vvh.verify_arm32_unicorn(cp_bytes, standalone)
        vvh.verify_arm64_helpers(standalone, combined, cp_bytes)
        vvh.verify_reproducibility()


if __name__ == "__main__":
    unittest.main()
