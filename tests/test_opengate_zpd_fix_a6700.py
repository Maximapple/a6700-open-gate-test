import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import a6700_apply as A
import a6700_run as R


class OpenGateZpdFixA6700Tests(unittest.TestCase):
    def test_zpd_libs_pinned_clean_and_unique_levels(self):
        entries = [
            ("ZP16", "libJit_a6700_zpd_apply.so", "d46193577ccca74a741725466745d1c63317106ae17cde48b95c9e0c812c2a37"),
            ("ZP17", "libJit_a6700_zpd_putback.so", "fbcbe01d78c77a615fa05992595c99bc864d152d54138912d134a5e1953ee13d"),
        ]
        for step, fn, want_sha in entries:
            p = CT6 / "helper_a6700" / fn
            b = p.read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            for tok in (b"/Users/", b".paradev", b"D08D601F53D9"):
                self.assertNotIn(tok, b)
            self.assertEqual(R.PINS[step], (fn, want_sha))
            self.assertIn(step, R.LEVELS)
        vals = list(R.LEVELS.values())
        self.assertEqual(len(vals), len(set(vals)))
        d = json.loads((ROOT / "windows/tools/modding/designs/opengate_zpd_fix_a6700_v1.json").read_text())
        self.assertTrue(d["ram_only"])
        self.assertEqual(len(d["sites"]), 7)
        self.assertIn("OFFLINE-EMULATED ONLY", d["status"])

    def test_cli_steps_and_dry_run(self):
        self.assertEqual(A.STEPS["opengate-zpd-fix"], ("ZP16",))
        self.assertEqual(A.STEPS["opengate-zpd-fix-putback"], ("ZP17",))
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), "apply", "--zpd-fix", "--dry-run"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("ZP16", r.stdout)
        rp = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), "putback", "--zpd-fix", "--dry-run"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("ZP17", rp.stdout)


if __name__ == "__main__":
    unittest.main()
