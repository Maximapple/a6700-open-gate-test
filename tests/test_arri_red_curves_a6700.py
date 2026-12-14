"""Offline verification, AArch64 ELF Unicorn emulation, and runner wiring tests for A6700 2.00
ARRI LogC4 / AWG4 (LC16/LC17, AW16/AW17) and RED Log3G10 / RWG (LG16/LG17, RW16/RW17).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DESIGNS = ROOT / "windows/tools/modding/designs"
HELPER = CT6 / "helper"
CONTRIB = ROOT / "contrib/a6700/arri_red_curves"

sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CONTRIB))

import a6700_apply  # noqa: E402
import a6700_run  # noqa: E402
import build_arri_red_curves_a6700 as builder  # noqa: E402

STEPS = ("LC16", "LC17", "AW16", "AW17", "LG16", "LG17", "RW16", "RW17")


def _parse_header(hdr_path: Path):
    text = hdr_path.read_text(encoding="utf8")
    words_block = text.split("ram_words[] = {")[1].split("};")[0]
    words = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", words_block):
        addr = int(m.group(1), 16)
        stock = bytes(int(x, 16) for x in m.group(2).split(","))
        changed = bytes(int(x, 16) for x in m.group(3).split(","))
        words.append((addr, stock, changed))
    guards_block = text.split("ram_guards[] = {")[1].split("};")[0]
    guards = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*\{([^}]+)\}\s*\}", guards_block):
        addr = int(m.group(1), 16)
        length = int(m.group(2))
        raw = bytes(int(x, 16) for x in m.group(3).split(","))[:length]
        guards.append((addr, length, raw))
    return words, guards


class ArriRedCurvesA6700Test(unittest.TestCase):
    def test_pins_elf_sizes_and_levels(self):
        for step in STEPS:
            name, sha, desc = a6700_run.WRITE_STEPS[step]
            self.assertEqual(a6700_run.PINS[step], (name, sha))
            so_path = a6700_run.S3 / name
            self.assertTrue(so_path.is_file(), so_path)
            self.assertLessEqual(so_path.stat().st_size, 65520)
            self.assertEqual(hashlib.sha256(so_path.read_bytes()).hexdigest(), sha)
            info = builder.audit_elf(so_path)
            self.assertEqual(info["needed"], ["libsencore.so"])
            if step.endswith("16"):
                self.assertIn("OFFLINE-EMULATED ONLY", desc)

        vals = [a6700_run.LEVELS[k] for k in a6700_run.WRITE_STEPS]
        self.assertEqual(len(vals), len(set(vals)))
        lower_keys = [k.lower() for k in a6700_run.WRITE_STEPS]
        self.assertEqual(len(lower_keys), len(set(lower_keys)))

    def test_designs_headers_disjointness_and_math(self):
        curve_specs = [
            ("logc4_a6700_v1", 903, 36, builder.LOGC4_RECS),
            ("log3g10_a6700_v1", 903, 36, builder.LOG3G10_RECS),
        ]
        gamut_specs = [
            ("awg4_a6700_v1", 39, 7, builder.T_SG3C_TO_AWG4),
            ("rwg_a6700_v1", 39, 7, builder.T_SG3C_TO_RWG),
        ]
        our_names = {n for n, *_ in curve_specs + gamut_specs}
        our_spans = []

        for name, n_sites, n_guards, target_recs in curve_specs:
            d = json.loads((DESIGNS / f"{name}.json").read_text(encoding="utf8"))
            self.assertEqual(d["build"], "a6700_200")
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            self.assertEqual(len(d["sites"]), n_sites)
            self.assertEqual(len(d["guards"]), n_guards)
            words, guards = _parse_header(HELPER / f"expected_words_{name}.h")
            self.assertEqual(len(words), n_sites)
            self.assertEqual(len(guards), n_guards)
            flat_targets = [w for rec in target_recs for w in rec]
            for (addr, st, ch), s, tgt in zip(words, d["sites"], flat_targets):
                self.assertEqual(addr % 4, 0)
                self.assertEqual(addr, int(s["ram_address"], 16))
                self.assertEqual(st, bytes.fromhex(s["old"]))
                self.assertEqual(ch, bytes.fromhex(s["new"]))
                self.assertEqual(struct.unpack("<I", ch)[0], tgt)
                self.assertNotEqual(st, ch)
                our_spans.append((name, addr, addr + 4))
            for (ga, gl, gb), g in zip(guards, d["guards"]):
                self.assertEqual(ga, int(g["ram_address"], 16))
                self.assertEqual(gb, bytes.fromhex(g["bytes"]))
                for sa, _, _ in words:
                    self.assertFalse(ga < sa + 4 and sa < ga + gl)

        for name, n_sites, n_guards, t_mat in gamut_specs:
            d = json.loads((DESIGNS / f"{name}.json").read_text(encoding="utf8"))
            self.assertEqual(d["build"], "a6700_200")
            self.assertEqual(d["backup_block"], "0x02a4000d")
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            self.assertEqual(len(d["sites"]), n_sites)
            self.assertEqual(len(d["guards"]), n_guards)
            words, guards = _parse_header(HELPER / f"expected_words_{name}.h")
            self.assertEqual(len(words), n_sites)
            self.assertEqual(len(guards), n_guards)
            stock_raw = b"".join(st for _, st, _ in words)
            new_raw = b"".join(ch for _, _, ch in words)
            stock_rows = [list(struct.unpack("<6h", stock_raw[i * 12:(i + 1) * 12])) for i in range(13)]
            expected_raw = b"".join(struct.pack("<6h", *builder.transform_wb_row_q10(r, t_mat)) for r in stock_rows)
            self.assertEqual(new_raw, expected_raw)
            for (addr, st, ch), s in zip(words, d["sites"]):
                self.assertEqual(addr % 4, 0)
                self.assertEqual(addr, int(s["ram_address"], 16))
                self.assertNotEqual(st, ch)
                our_spans.append((name, addr, addr + 4))
            for ga, gl, _ in guards:
                for sa, _, _ in words:
                    self.assertFalse(ga < sa + 4 and sa < ga + gl)

        for p in sorted(DESIGNS.glob("*.json")):
            if p.stem in our_names:
                continue
            other = json.loads(p.read_text(encoding="utf8"))
            other_spans = []
            for s in other.get("sites", []):
                k = "ram_address" if "ram_address" in s else ("address" if "address" in s else "addr")
                if k in s:
                    a = int(s[k], 16)
                    other_spans.append((a, a + len(bytes.fromhex(s.get("old", s.get("stock", ""))))))
            for pt in other.get("patches", []):
                if "addr" in pt:
                    a = int(pt["addr"], 16)
                    other_spans.append((a, a + len(bytes.fromhex(pt["old"]))))
            for oname, oa, ob in our_spans:
                for ua, ub in other_spans:
                    self.assertFalse(oa < ub and ua < ob, f"Overlap {oname} vs {p.name}")

    def test_unicorn_emulation_full_lifecycle(self):
        summary = builder.verify_all_in_unicorn()
        self.assertEqual(summary["passed_checks"], 32)
        for step in ("LC16", "AW16", "LG16", "RW16"):
            self.assertIn(step, summary["steps"])
            self.assertLessEqual(summary["steps"][step]["apply_size"], 65520)
            self.assertLessEqual(summary["steps"][step]["undo_size"], 65520)

    def test_runner_selftest_apply_and_launchers(self):
        for step in STEPS:
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "a6700_run.py"), step, "--selftest"],
                capture_output=True, text=True, encoding="utf8", errors="replace",
            )
            self.assertEqual(r.returncode, 0, (step, r.stdout[-400:], r.stderr[-400:]))
            self.assertIn("all checks passed", r.stdout)

            verb = "apply" if step.endswith("16") else "put back"
            blob = (
                f"readcheck 1 level {step[-2:]}\n"
                f"euid 0\n"
                f"== level {step[-2:]}: {verb} the words\n"
                f"DONE: every site holds the target bytes ({verb})\n"
                f"== done, bytes written before this line: 90\n"
            ).encode()
            with patch.object(a6700_run, "WHICH", step):
                res = a6700_run.write_result(blob)
                self.assertTrue(res["header_ok"], step)
                self.assertTrue(res["s3"]["ok"], step)

        actions = (
            "logc4", "logc4-putback", "awg4", "awg4-putback",
            "arri-curves", "arri-curves-putback",
            "log3g10", "log3g10-putback", "rwg", "rwg-putback",
            "red-curves", "red-curves-putback",
        )
        for what in actions:
            for mode in ("--dry-run", "--selftest"):
                r = subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "a6700_apply.py"), what, mode],
                    capture_output=True, text=True, encoding="utf8", errors="replace",
                )
                self.assertEqual(r.returncode, 0, (what, mode, r.stdout[-400:], r.stderr[-400:]))
                if mode == "--selftest":
                    self.assertIn("every check passed", r.stdout)

        ko = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        by_args = {tuple(a["args"]): a for a in ko["actions"]}
        for what in actions:
            self.assertIn((what,), by_args)
            if not what.endswith("-putback"):
                self.assertIn("OFFLINE-EMULATED ONLY", by_args[(what,)]["text"])

        launcher_names = (
            "logc4_apply", "logc4_putback", "awg4_apply", "awg4_putback",
            "arri_curves_apply", "arri_curves_putback",
            "log3g10_apply", "log3g10_putback", "rwg_apply", "rwg_putback",
            "red_curves_apply", "red_curves_putback",
        )
        for base in launcher_names:
            mac = ROOT / "macos" / f"{base}.command"
            win = ROOT / "windows" / f"{base}.cmd"
            self.assertTrue(mac.is_file(), mac)
            self.assertTrue(os.access(mac, os.X_OK), mac)
            self.assertTrue(win.is_file(), win)


if __name__ == "__main__":
    unittest.main()
