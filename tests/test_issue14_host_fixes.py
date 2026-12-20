# SPDX-License-Identifier: GPL-3.0-only
"""Regression tests for host-side review fixes (ArcaneLantern/a6700-open-gate-test#14)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
CT1 = ROOT / "windows/tools/camera_tests/CT1_usb_first_contact"
sys.path.insert(0, str(CT1))
sys.path.insert(0, str(CT6))

import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import ct1_common as c  # noqa: E402
import ct1_stage2_service as ct1_s2  # noqa: E402


class Issue14HostFixesTest(unittest.TestCase):
    def tearDown(self):
        a6700_run.WHICH = "check"

    def test_write_result_ignores_pass1_banner_and_requires_complete_and_header(self):
        a6700_run.WHICH = "L13"
        # Truncated pass-1 banner with no outcome line must be UNKNOWN, not NOTHING WRITTEN.
        cut_off = b"readcheck 1 level 13\neuid 0\npass 1: checking; nothing is written unless all are as expected\n"
        r = a6700_run.write_result(cut_off)
        self.assertEqual(r["s3"]["outcome"], "UNKNOWN")
        self.assertFalse(r["s3"]["ok"])

        # Refusal with !! prefix reports NOTHING WRITTEN.
        refused = (
            b"readcheck 1 level 13\neuid 0\n"
            b"!! 0x1234 is not as in the file; nothing is written\n"
            b"== done, bytes written before this line: 0\n"
        )
        r_ref = a6700_run.write_result(refused)
        self.assertEqual(r_ref["s3"]["outcome"], "NOTHING WRITTEN")
        self.assertFalse(r_ref["s3"]["ok"])

        # DONE without == done trailer must not be accepted as ok.
        no_trailer = b"readcheck 1 level 13\neuid 0\nDONE: applied\n"
        r_notrail = a6700_run.write_result(no_trailer)
        self.assertEqual(r_notrail["s3"]["outcome"], "DONE")
        self.assertFalse(r_notrail["complete"])
        self.assertFalse(r_notrail["s3"]["ok"])

        # DONE with wrong header level must not be accepted as ok.
        wrong_hdr = b"readcheck 1 level 14\neuid 0\nDONE: applied\n== done, bytes written before this line: 0\n"
        r_hdr = a6700_run.write_result(wrong_hdr)
        self.assertFalse(r_hdr["header_ok"])
        self.assertFalse(r_hdr["s3"]["ok"])

        # Complete matching DONE passes.
        good = b"readcheck 1 level 13\neuid 0\nDONE: applied\n== done, bytes written before this line: 0\n"
        r_good = a6700_run.write_result(good)
        self.assertTrue(r_good["s3"]["ok"])

    def test_check_ready_and_last_check_require_complete_and_no_problems(self):
        base_s3 = {
            "header": "a6700read_v1 check for ILCE-6700 2.00; read-only",
            "verdict": "VERDICT READY",
            "ready": True,
            "identity_differs": 0,
            "problem_lines": [],
        }
        self.assertTrue(a6700_apply.check_ready({"header_ok": True, "complete": True, "s3": base_s3})[0])
        self.assertFalse(a6700_apply.check_ready({"header_ok": True, "complete": False, "s3": base_s3})[0])
        bad_prob = dict(base_s3, problem_lines=["!! transfer failed"])
        self.assertFalse(a6700_apply.check_ready({"header_ok": True, "complete": True, "s3": bad_prob})[0])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            folder = root / "CT6_20261220T000000Z_check"
            folder.mkdir()
            manifest = {
                "results": {
                    "which": "check",
                    "ct6": {"result": {"complete": False, "s3": base_s3}},
                }
            }
            (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf8")
            with mock.patch.object(c, "PRIVATE_ROOT", root):
                self.assertFalse(a6700_apply.last_check()[1])

            manifest["results"]["ct6"]["result"]["complete"] = True
            manifest["results"]["ct6"]["result"]["s3"] = bad_prob
            (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf8")
            with mock.patch.object(c, "PRIVATE_ROOT", root):
                self.assertFalse(a6700_apply.last_check()[1])

            manifest["results"]["ct6"]["result"]["s3"] = base_s3
            (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf8")
            with mock.patch.object(c, "PRIVATE_ROOT", root):
                self.assertTrue(a6700_apply.last_check()[1])

    def test_apply50_refuses_no_meta(self):
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), "apply50", "--no-meta", "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("apply50 uses M19", r.stderr + r.stdout)

    def test_phase_a_reraises_guard_refusal(self):
        fake_auth = mock.MagicMock()
        fake_auth.authenticate.side_effect = c.GuardRefusal("blocked")
        fake_session = mock.MagicMock()
        with mock.patch.dict(sys.modules, {"pmca.usb.sony": mock.MagicMock(SonySenserAuthDevice=lambda _d: fake_auth)}):
            with self.assertRaises(c.GuardRefusal):
                ct1_s2.phase_a(fake_session, mock.MagicMock())


if __name__ == "__main__":
    unittest.main()
