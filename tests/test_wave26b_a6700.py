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


class Wave26BA6700Tests(unittest.TestCase):
    def test_dcal_pinned_clean_and_wired(self):
        entries = [
            ("DC16", "libJit_a6700_dcal_apply.so", "180485baf78480d2305ab6b3569aa58ad23f04f66fad7d99a4bf69276c4c462d", 1),
            ("DC17", "libJit_a6700_dcal_putback.so", "86199e7f19db4bf18f2d12e9b9fb415f8e856ccb62934f165202e63a9c0e1050", 1),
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
        self.assertEqual(A.STEPS["lcd-display-cal"], ("DC16",))
        self.assertEqual(A.STEPS["lcd-display-cal-putback"], ("DC17",))


if __name__ == "__main__":
    unittest.main()
