"""Offline verification tests for xml3x2_a6700_v1 (OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import ct1_common as c  # noqa: E402

XML_DIR = ROOT / "contrib" / "a6700" / "xml3x2"
DESIGN = XML_DIR / "xml3x2_a6700_v1.json"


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


class Xml3x2A6700Tests(unittest.TestCase):
    def test_libraries_present_pinned_freestanding_and_unique(self):
        for step in ("X19", "X20"):
            name, sha, _ = a6700_run.WRITE_STEPS[step]
            lib = a6700_run.S3 / name
            self.assertTrue(lib.is_file(), f"missing {lib}")
            self.assertEqual(c.sha256(lib.read_bytes()), sha, step)
            self.assertEqual(a6700_run.PINS[step], (name, sha))
            with open(lib, "rb") as f:
                dyn = ELFFile(f).get_section_by_name(".dynamic")
                needed = [t.needed for t in dyn.iter_tags("DT_NEEDED")] if dyn else []
                self.assertEqual(needed, [], f"{name} must have DT_NEEDED == []")
        self.assertEqual(a6700_run.LEVELS["X19"], 1919)
        self.assertEqual(a6700_run.LEVELS["X20"], 1920)
        self.assertEqual(len(a6700_run.LEVELS), len(set(a6700_run.LEVELS.values())))
        names = [v[0].lower() for v in a6700_run.PINS.values()]
        self.assertEqual(len(names), len(set(names)))

    def test_design_disjoint_from_existing_libmpr_patches(self):
        d = json.loads(DESIGN.read_text(encoding="utf8"))
        spans = [(int(p["file_off"], 16), len(p["old"]) // 2) for p in d["patches"]]
        for jf in sorted((ROOT / "windows" / "tools").rglob("*.json")):
            if jf.resolve() == DESIGN.resolve():
                continue
            data = json.loads(jf.read_text(encoding="utf8"))
            for p in data.get("patches", []):
                if p.get("binary") == "libmpr.so":
                    a, n = int(p.get("file_off", p["va"]), 16), len(p["old"]) // 2
                    self.assertFalse(any(a < s + m and s < a + n for s, m in spans), f"{jf.name} overlaps {a:#x}")

    def test_forms_launchers_and_kit_options(self):
        self.assertEqual(a6700_apply.STEPS["xml3x2"], ("X19",))
        self.assertEqual(a6700_apply.STEPS["xml3x2-putback"], ("X20",))
        self.assertEqual(a6700_apply.one_session_plan(("X19",), True), ("X19",))
        self.assertEqual(a6700_apply.one_session_plan(("L13", "L5", "L16", "L19", "X19"), True)[0], "check")
        for name in ("xml3x2_apply", "xml3x2_putback"):
            mac = ROOT / "macos" / f"{name}.command"
            win = ROOT / "windows" / f"{name}.cmd"
            self.assertTrue(mac.is_file() and os.access(mac, os.X_OK), mac)
            self.assertTrue(win.is_file() and b"\r\n" in win.read_bytes(), win)
        opts = json.loads((ROOT / "desktop" / "kit_options.json").read_text(encoding="utf8"))
        by_name = {entry["name"]: entry for entry in opts["actions"]}
        self.assertEqual(by_name["XML 3:2 apply"]["args"], ["xml3x2"])
        self.assertEqual(by_name["XML 3:2 putback"]["args"], ["xml3x2-putback"])
        self.assertIn("NOT YET RUN ON PHYSICAL HARDWARE", by_name["XML 3:2 apply"]["text"])
        for fname in ("a6700_xml3x2.c", "build_xml3x2.py", "expected_xml3x2_a6700_v1.h", "xml3x2_a6700_v1.json", "emulation_result_xml3x2.txt", "README.md"):
            self.assertTrue((XML_DIR / fname).is_file(), fname)

    def test_apply_selftest_and_dry_run(self):
        for args in (["xml3x2"], ["xml3x2-putback"], ["apply", "--xml3x2"], ["putback", "--xml3x2"]):
            for flag in ("--selftest", "--dry-run"):
                subprocess.run(
                    [sys.executable, "-B", str(CT6 / "a6700_apply.py"), *args, flag],
                    capture_output=True,
                    text=True,
                    check=True,
                )

    def test_unicorn_emulation_with_firmware(self):
        mpr_path = _find_libmpr()
        if mpr_path is None:
            self.skipTest("A6700_LIBMPR not set")
        sys.path.insert(0, str(XML_DIR))
        import build_xml3x2  # noqa: E402

        mpr = mpr_path.read_bytes()
        with tempfile.TemporaryDirectory() as td:
            guards, sites = build_xml3x2.gen_header_and_json(mpr, mpr_path, Path(td))
        built = {k: a6700_run.S3 / a6700_run.PINS[k][0] for k in ("X19", "X20")}
        lines = build_xml3x2.emulate_all(mpr, built, guards, sites)
        self.assertEqual(len(lines), 6)


if __name__ == "__main__":
    unittest.main()
