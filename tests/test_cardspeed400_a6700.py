"""Offline verification tests for cardspeed400_a6700_v1 (OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE)."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import ct1_common as c  # noqa: E402

CS_DIR = ROOT / "contrib" / "a6700" / "cardspeed400"
DESIGN = CS_DIR / "cardspeed400_a6700_v1.json"


def _find_libmpr():
    cands = []
    if os.environ.get("A6700_LIBMPR"):
        cands.append(Path(os.environ["A6700_LIBMPR"]))
    if os.environ.get("A6700_FW_DIR"):
        fw = Path(os.environ["A6700_FW_DIR"])
        cands.extend([fw / "libmpr.so", fw / "nflasha15/lib/libmpr.so", fw / "nflasha15_unpacked/lib/libmpr.so"])
    for p in cands:
        if p.is_file():
            return p
    return None


class CardSpeed400A6700Tests(unittest.TestCase):
    def test_libraries_present_pinned_freestanding_and_unique(self):
        for step in ("c36", "c37", "c38"):
            name, sha, _ = a6700_run.WRITE_STEPS[step]
            lib = a6700_run.S3 / name
            self.assertTrue(lib.is_file(), f"missing {lib}")
            self.assertEqual(c.sha256(lib.read_bytes()), sha, step)
            self.assertEqual(a6700_run.PINS[step], (name, sha))
            with open(lib, "rb") as f:
                ef = ELFFile(f)
                self.assertEqual(ef["e_machine"], "EM_AARCH64")
                self.assertEqual(ef["e_type"], "ET_DYN")
                dyn = ef.get_section_by_name(".dynamic")
                needed = [t.needed for t in dyn.iter_tags("DT_NEEDED")] if dyn else []
                self.assertEqual(needed, [], f"{name} must have DT_NEEDED == []")
        self.assertEqual(a6700_run.LEVELS["c36"], 3836)
        self.assertEqual(a6700_run.LEVELS["c37"], 3837)
        self.assertEqual(a6700_run.LEVELS["c38"], 3838)
        self.assertEqual(len(a6700_run.LEVELS), len(set(a6700_run.LEVELS.values())))
        names = [v[0].lower() for v in a6700_run.PINS.values()]
        self.assertEqual(len(names), len(set(names)))

    def test_forms_launchers_kit_options_and_write_result(self):
        self.assertEqual(a6700_apply.STEPS["cardspeed400-check"], ("c36",))
        self.assertEqual(a6700_apply.STEPS["cardspeed400"], ("c36", "c37"))
        self.assertEqual(a6700_apply.STEPS["cardspeed400-putback"], ("c38",))
        self.assertEqual(a6700_apply.one_session_plan(("c36", "c37"), True), ("c36", "c37"))
        self.assertEqual(a6700_apply.one_session_plan(("c38",), False), ("c38",))
        prev = a6700_run.WHICH
        try:
            a6700_run.WHICH = "c36"
            f_ready = a6700_run.write_result(b"readcheck 1 level 36\n== level 36 verdict: READY: ok\n== done\n")
            self.assertTrue(f_ready["header_ok"] and f_ready["s3"]["ok"])
            self.assertEqual(f_ready["s3"]["outcome"], "CHECK READY")
            f_applied = a6700_run.write_result(b"readcheck 1 level 36\n== level 36 verdict: APPLIED: ok\n== done\n")
            self.assertTrue(f_applied["s3"]["ok"])
            self.assertEqual(f_applied["s3"]["outcome"], "CHECK APPLIED")
        finally:
            a6700_run.WHICH = prev

        for name in ("cardspeed400_check", "cardspeed400_apply", "cardspeed400_putback"):
            mac = ROOT / "macos" / f"{name}.command"
            win = ROOT / "windows" / f"{name}.cmd"
            self.assertTrue(mac.is_file() and os.access(mac, os.X_OK), mac)
            self.assertTrue(win.is_file() and b"\r\n" in win.read_bytes(), win)

        opts = json.loads((ROOT / "desktop" / "kit_options.json").read_text(encoding="utf8"))
        by_name = {entry["name"]: entry for entry in opts["actions"]}
        for label, arg in (
            ("Card speed 400M check", "cardspeed400-check"),
            ("Card speed 400M apply", "cardspeed400"),
            ("Card speed 400M putback", "cardspeed400-putback"),
        ):
            self.assertEqual(by_name[label]["args"], [arg])
            self.assertIn("NOT YET RUN ON PHYSICAL HARDWARE", by_name[label]["text"])

    def test_design_disjoint_from_existing_libmpr_patches(self):
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        spans = [(int(s["file_off"], 16), s["len"]) for s in d["sites"] + d["data_sites"]]
        for jf in sorted((ROOT / "windows" / "tools").rglob("*.json")):
            data = json.loads(jf.read_text(encoding="utf8"))
            for p in data.get("patches", []):
                if p.get("binary") == "libmpr.so":
                    a, n = int(p.get("file_off", p["va"]), 16), len(p["old"]) // 2
                    self.assertFalse(any(a < s + m and s < a + n for s, m in spans), f"{jf.name} overlaps {a:#x}")

    def test_apply_selftest_and_dry_run(self):
        for form in ("cardspeed400-check", "cardspeed400", "cardspeed400-putback"):
            for flag in ("--selftest", "--dry-run"):
                subprocess.run(
                    [sys.executable, "-B", str(CT6 / "a6700_apply.py"), form, flag],
                    capture_output=True,
                    text=True,
                    check=True,
                )

    def test_elf_and_unicorn_emulation(self):
        sys.path.insert(0, str(CS_DIR))
        import emu_cs400_a6700  # noqa: E402

        design = json.loads(DESIGN.read_text(encoding="utf8"))
        libs = {36: a6700_run.S3 / a6700_run.PINS["c36"][0],
                37: a6700_run.S3 / a6700_run.PINS["c37"][0],
                38: a6700_run.S3 / a6700_run.PINS["c38"][0]}
        mpr_path = _find_libmpr()
        mpr_bytes = mpr_path.read_bytes() if mpr_path else emu_cs400_a6700.sparse_libmpr_from_design(design)
        n_checks, fails, _ = emu_cs400_a6700.run_elf_suite(design, libs, mpr_bytes)
        self.assertEqual(fails, [], fails)
        self.assertGreaterEqual(n_checks, 15)
        if mpr_path is not None:
            emu_cs400_a6700.verify_applied_process_in_unicorn(mpr_path, libs)


if __name__ == "__main__":
    unittest.main()
