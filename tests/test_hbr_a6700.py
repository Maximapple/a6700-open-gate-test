"""Offline tests for hbr_a6700_v1 / og_highbitrate_a6700_v1 (G19/G20, A6700 2.00).

OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only.
"""
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
import a6700_apply  # noqa: E402
import ct1_common as c  # noqa: E402
import a6700_run  # noqa: E402

DESIGN = ROOT / "windows/tools/modding/designs/og_highbitrate_a6700_v1.json"
HEADER = CT6 / "helper/expected_mp_hbr_a6700_v1.h"
DESIGNS = ROOT / "windows/tools/modding/designs"


def _fw_env_paths():
    lm = os.environ.get("A6700_LIBMPR")
    av = os.environ.get("A6700_AVCAM")
    if lm and av and Path(lm).is_file() and Path(av).is_file():
        return Path(lm), Path(av)
    fw_dir = os.environ.get("A6700_FW_DIR")
    if fw_dir:
        base = Path(fw_dir)
        for lrel in ("nflasha15_unpacked/lib/libmpr.so", "nflasha15/lib/libmpr.so", "libmpr.so"):
            for arel in ("nflasha3_unpacked/av-cam.bin", "nflasha3/av-cam.bin", "av-cam.bin"):
                lp, ap = base / lrel, base / arel
                if lp.is_file() and ap.is_file():
                    return lp, ap
    return None, None


class HbrA6700Tests(unittest.TestCase):
    def test_pins_and_design_consistency(self):
        design = json.loads(DESIGN.read_text(encoding="utf8"))
        self.assertEqual(design["design"], "og_highbitrate_a6700_v1")
        self.assertEqual(design["mp_design"], "hbr_a6700_v1")
        self.assertEqual(len(design["patches"]), 160)
        self.assertEqual(len(design["profiles"]), 40)

        hdr = HEADER.read_text(encoding="utf8")
        self.assertIn('#define MP_DESIGN "hbr_a6700_v1"', hdr)
        av_block = re.search(r"static const struct mp_site mp_av\[\]\s*=\s*\{(.*?)\};", hdr, re.S).group(1)
        rows = re.findall(r"\{\s*0x([0-9a-fA-F]+),\s*(\d+),\s*(\d+),", av_block)
        self.assertEqual(sum(1 for _, _, k in rows if k == "1"), 160)
        self.assertEqual(sum(1 for _, _, k in rows if k == "0"), 43)

        for step in ("G19", "G20"):
            name, sha = a6700_run.PINS[step]
            raw = (a6700_run.S3 / name).read_bytes()
            self.assertEqual(c.sha256(raw), sha)
            self.assertLessEqual(len(raw), 65520)

        # Disjoint from 3840x2560 encoder designs and avdec8k
        spans = [(int(p["file_off"], 16), len(p["old"]) // 2) for p in design["patches"]]
        for fn in (
            "ogfile2560_hs_s_a6700_v1.json",
            "ogfile2560_hs_s_a6700_v2.json",
            "ogfilesi2560_a6700_v1.json",
            "ogfile2560_full_a6700_v1.json",
        ):
            for q in json.loads((DESIGNS / fn).read_text(encoding="utf8"))["patches"]:
                if q.get("binary") == "av-cam.bin":
                    a, n = int(q["file_off"], 16), len(q["old"]) // 2
                    self.assertTrue(all(s + m <= a or a + n <= s for s, m in spans), f"{fn} overlap at {a:#x}")

    def test_launchers_and_cli_selftest(self):
        for sh in (ROOT / "macos/hbr_apply.command", ROOT / "macos/hbr_putback.command"):
            self.assertTrue(sh.is_file())
            self.assertTrue(sh.stat().st_mode & stat.S_IXUSR, f"{sh.name} not executable")
        for cmdf in (ROOT / "windows/hbr_apply.cmd", ROOT / "windows/hbr_putback.cmd"):
            raw = cmdf.read_bytes()
            self.assertIn(b"\r\n", raw, f"{cmdf.name} missing CRLF")
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), f"{cmdf.name} has bare LF")

        for args in (
            ["hbr", "--dry-run"],
            ["hbr-putback", "--dry-run"],
            ["hbr", "--selftest"],
            ["hbr-putback", "--selftest"],
            ["apply", "--hbr", "--selftest"],
            ["putback", "--hbr", "--selftest"],
        ):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), *args],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 0, f"{args} failed:\n{r.stdout}\n{r.stderr}")

        bad = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), "apply57", "--hbr", "--dry-run"],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(bad.returncode, 0)

    def test_unicorn_firmware_emulation(self):
        lp, ap = _fw_env_paths()
        if lp is None:
            self.skipTest("Set A6700_LIBMPR and A6700_AVCAM (or A6700_FW_DIR) for firmware emulation")
        spec = importlib.util.spec_from_file_location("build_hbr_a6700", ROOT / "contrib/a6700/hbr/build_hbr.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        lm, av = lp.read_bytes(), ap.read_bytes()
        design, key_guards = mod.build_design(av)
        log = []
        mod.verify_so_emulation(design, key_guards, lm, av, log)
        self.assertEqual(len(log), 5)


if __name__ == "__main__":
    unittest.main()
