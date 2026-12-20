import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import a6700_run as R
import a6700_apply as A

LEAK_TOKS = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")


def _dt_needed(so_bytes: bytes) -> int:
    e_phoff = struct.unpack_from("<Q", so_bytes, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 0x36)
    n = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    n += 1
    return n


class Wave28FA6700Tests(unittest.TestCase):
    def test_hfr_and_rt300_pinned_clean_and_wired(self):
        entries = [
            ("HF16", "libJit_a6700_hfr_cp_apply.so", "63d4aa41c70a97218e49a47711c378228a5287183d77fe3b5660df8b767032a6", 1),
            ("HF17", "libJit_a6700_hfr_cp_putback.so", "f00d4d255e7d958b1a4e993dc6731d874d9ab99e795baddf93a30b2a4e2a5949", 1),
            ("HM16", "libJit_a6700_hfr_mpr_apply.so", "44551087c385ed5ab68ad343b333352748c245da3ced4a095ab78f66707c104b", 0),
            ("HM17", "libJit_a6700_hfr_mpr_putback.so", "75661f8d02f2483a3a91e53b94a5d88ffc4aa0f85ede8af245c6659a3552d5f4", 0),
            ("RT16", "libJit_a6700_rt300_apply.so", "4b144564df31bbd1a88886c27ce3a0e0702fd3b989dc0a4789b900aca294f828", 0),
            ("RT17", "libJit_a6700_rt300_putback.so", "774ff06ff41e8eab3df18c3c2ef6724be67eba4901ed2a413dbd0b828f9f8420", 0),
        ]
        for step, fn, want_sha, want_needed in entries:
            b = (CT6 / "helper_a6700" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), want_needed)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.WRITE_STEPS[step][:2], (fn, want_sha))
            self.assertEqual(R.PINS[step], (fn, want_sha))
        self.assertEqual(len(R.LEVELS), len(set(R.LEVELS.values())))
        self.assertEqual(A.STEPS["hfr-fallback"], ("HF16", "HM16"))
        self.assertEqual(A.STEPS["hfr-fallback-putback"], ("HM17", "HF17"))
        self.assertEqual(A.STEPS["og-remaintime-300m"], ("RT16",))
        self.assertEqual(A.STEPS["og-remaintime-300m-putback"], ("RT17",))
        self.assertIn("hbr_a6700_v1", R.WRITE_STEPS["RT16"][2])
        self.assertIn("OFFLINE-EMULATED ONLY", R.WRITE_STEPS["RT16"][2])
        self.assertIn("OFFLINE-EMULATED ONLY", R.WRITE_STEPS["HF16"][2])


if __name__ == "__main__":
    unittest.main()
