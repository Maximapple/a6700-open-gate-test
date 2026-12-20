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

LEAK_TOKS = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")


def _dt_needed(so_bytes: bytes) -> int:
    e_phoff = struct.unpack_from("<Q", so_bytes, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 0x36)
    needed = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    needed += 1
    return needed


class Wave24BA6700Tests(unittest.TestCase):
    def test_libs_pinned_clean_and_unique_levels(self):
        entries = [
            ("HL16", "libJit_a6700_histlvl_apply.so", "47bdbf9161492cc520c59b7b7ee7f61452ca9c6012fc04ecc7f30ec25fff5a1c", 0, "histlvl_a6700_v1"),
            ("HL17", "libJit_a6700_histlvl_putback.so", "d2c6c8475e36a4706da8e5bec8edaae616f99b275176cdc4ed895e275cd6b26d", 0, "histlvl_a6700_v1"),
            ("VN16", "libJit_a6700_vnroff_apply.so", "aca256a387b30e5d695eb454f1891690746c5eb3d673e7f50436ffb8b793d8ea", 1, "vnroff_a6700_v1"),
            ("VN17", "libJit_a6700_vnroff_putback.so", "b843ea23d13dfa840e228cf71706c0be5a156d27d2ad7beaa1b5b085604dbd4e", 1, "vnroff_a6700_v1"),
        ]
        for step, fn, want_sha, want_needed, design in entries:
            b = (CT6 / "helper_a6700" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), want_needed)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.PINS[step], (fn, want_sha))
            self.assertIn(step, R.LEVELS)
            d = json.loads((ROOT / "windows/tools/modding/designs" / f"{design}.json").read_text())
            self.assertTrue(d["ram_only"])
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
        vals = list(R.LEVELS.values())
        self.assertEqual(len(vals), len(set(vals)))

    def test_cli_opt_in_dry_run(self):
        for cmd, step in (
            ("histogram-level-overlay", "HL16"),
            ("histogram-level-overlay-putback", "HL17"),
            ("video-nr-off", "VN16"),
            ("video-nr-off-putback", "VN17"),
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
