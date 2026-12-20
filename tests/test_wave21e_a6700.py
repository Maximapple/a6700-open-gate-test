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


class Wave21EA6700Tests(unittest.TestCase):
    def test_libs_pinned_clean_and_unique_levels(self):
        entries = [
            ("HD16", "libJit_a6700_hd1080_apply.so", "7f5599247eb19ad48abc908aa81c450335ea5d96c3a0a94d7c35d4d84540552f"),
            ("HD17", "libJit_a6700_hd1080_putback.so", "27a8665159da963ff70443bbf1dab830b087b483d6401f74e47ff87f2899eb74"),
            ("DP16", "libJit_a6700_dsqprot_apply.so", "a49ce42253c3430a7bd08dd09c7f3be9912952605fcf68020dc6fbed1d966b2d"),
            ("DP17", "libJit_a6700_dsqprot_putback.so", "46fa4c769a53d280d2ec24dedaae2b4448157bf53a4b75f64124a7fe8cf3804f"),
        ]
        for step, fn, want_sha in entries:
            b = (CT6 / "helper_a6700" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            for tok in (b"/Users/", b".paradev", b"D08D601F53D9"):
                self.assertNotIn(tok, b)
            self.assertEqual(R.PINS[step], (fn, want_sha))
            self.assertIn(step, R.LEVELS)
        vals = list(R.LEVELS.values())
        self.assertEqual(len(vals), len(set(vals)))

        hd = json.loads((ROOT / "windows/tools/modding/designs/oversampled_1080p60_a6700_v1.json").read_text())
        self.assertTrue(hd["ram_only"])
        self.assertEqual(len(hd["guards"]), 13)
        self.assertEqual(len(hd["writes"]), 13)
        self.assertIn("OFFLINE-EMULATED ONLY", hd["status"])

        dp = json.loads((ROOT / "windows/tools/modding/designs/desqueeze_photo_protect_a6700_v1.json").read_text())
        self.assertTrue(dp["ram_only"])
        self.assertEqual(len(dp["guards"]), 2)
        self.assertEqual(len(dp["writes"]), 2)
        self.assertIn("OFFLINE-EMULATED ONLY", dp["status"])

    def test_cli_opt_in_dry_run(self):
        for cmd, step in (
            ("oversampled-1080p60", "HD16"),
            ("oversampled-1080p60-putback", "HD17"),
            ("desqueeze-photo-protect", "DP16"),
            ("desqueeze-photo-protect-putback", "DP17"),
        ):
            self.assertEqual(A.STEPS[cmd], (step,))
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), cmd, "--dry-run"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn(step, r.stdout)
            self.assertIn("OFFLINE-EMULATED ONLY", r.stdout)


if __name__ == "__main__":
    unittest.main()
