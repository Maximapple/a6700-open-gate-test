"""Offline tests for A6700 FX2-style AWB priority & lens-compat bypass.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper_a6700"
DESIGNS = ROOT / "windows/tools/modding/designs"
sys.path.insert(0, str(CT6))
import a6700_run as run_mod
import a6700_apply as app_mod

EXPECTED = {'AW16': ('libJit_a6700_awb97a.so', 16576, '94cb31286e9c45d31807207f485d63765f2a7f6860d834ed13258b5f7525834d'), 'AW17': ('libJit_a6700_awb97p.so', 16592, 'f3654c928d3c19c2fd37aa95cc4aea8abf909071a3df7756bc01da8bc5a00b34'), 'AE16': ('libJit_a6700_awb88a.so', 16576, '9128407d7798a3dec5319374670880fd877222efb131a1fad7e5cd50c8205404'), 'AE17': ('libJit_a6700_awb88p.so', 16592, 'f5aca40a3fbcb3aec628ed136508f1435a61b2363675ab9fc20f6122b23a21ae'), 'LC16': ('libJit_a6700_lensca.so', 16400, '9bd703833bc8f773675fea9a5f2ed7aca8d2c577be329d15f53e8aae227e6390'), 'LC17': ('libJit_a6700_lenscp.so', 16400, 'e5599d1a1d706e69a35590d7e1cfd0ee83f866e4b8ac8ee6421d8d617c5de3e0')}
LEVEL_MAP = {'AW16': 7116, 'AW17': 7117, 'AE16': 7216, 'AE17': 7217, 'LC16': 7316, 'LC17': 7317}
STEPS_MAP = {'awbprio': ('AW16',), 'awbprio-putback': ('AW17',), 'awbprio-88': ('AE16',), 'awbprio-88-putback': ('AE17',), 'lenscompat': ('LC16',), 'lenscompat-putback': ('LC17',)}

def _dt_needed(raw: bytes) -> list:
    e_phoff = struct.unpack_from("<Q", raw, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 0x36)
    phs = [struct.unpack_from("<IIQQQQQQ", raw, e_phoff + k * e_phentsize) for k in range(e_phnum)]
    dyn = next(p for p in phs if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", raw, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    va2off = lambda va: next(p[2] + va - p[3] for p in phs if p[0] == 1 and p[3] <= va < p[3] + p[5])
    strtab = va2off(tags[5])
    return [raw[strtab + n:raw.index(b"\0", strtab + n)].decode() for n in needed]


def test_pins_elf_and_unique_levels():
    assert len(set(k.lower() for k in run_mod.WRITE_STEPS)) == len(run_mod.WRITE_STEPS)
    assert len(set(run_mod.LEVELS.values())) == len(run_mod.LEVELS)
    for k, (fname, sz, sha) in EXPECTED.items():
        assert run_mod.WRITE_STEPS[k][:2] == (fname, sha)
        assert run_mod.LEVELS[k] == LEVEL_MAP[k]
        raw = (HELPER / fname).read_bytes()
        assert len(raw) == sz <= 65520
        assert hashlib.sha256(raw).hexdigest() == sha
        assert _dt_needed(raw) == ["libsencore.so"]
    for cmd, seq in STEPS_MAP.items():
        assert app_mod.STEPS[cmd] == seq


def test_awbprio_designs_volatile_only():
    for design in ['awbprio97_a6700_v1', 'awbprio88_a6700_v1']:
        d = json.loads((DESIGNS / f"{design}.json").read_text(encoding="utf8"))
        assert d["volatile_ram_only"] is True and d["in_backup_block"] is False
        assert len(d["sites"]) == 3 and len(d["guards"]) >= 2
        for s in d["sites"]:
            assert int(s["ram_address"], 16) % 4 == 0
