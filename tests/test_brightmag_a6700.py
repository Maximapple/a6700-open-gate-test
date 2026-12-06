"""Offline Unicorn verification for Focus Magnifier during Bright Monitoring on ILCE-6700 (A6700 2.00).

Result: stock A6700 2.00 appFw.so ALREADY enables Focus Magnifier during Bright Monitoring
for PRODUCT_MODEL_DZ (raw enum 6 -> model_idx=4, 0x363b920[4] == 0x00000000).
No binary patch, .so helper, or CLI step is needed for brightmag on A6700 2.00.

OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
"""
from __future__ import annotations

import hashlib
import os
import struct
import unittest
from pathlib import Path

APPFW_SHA256 = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
MODEL_IDX_VA = 0x04F21310
RAW_MODEL_VA = 0x08D22F98

SLICES = {
    "UPD_MODEL": (0x0190AE04, bytes.fromhex("fd7bbca9fd030091f35301a9b4e30091e00314aaf55b02a9ddb26094f1865994130040b9e00314aadcb160947f2a00714804005481e90090a0b001f021e03f9121487338620000104188218b20001fd61f1003b9f35341a9f55b42a9fd7bc4a8c0035fd621008052011003b9faffff1741008052fdffff1761008052fbffff1781008052f9ffff17a1008052f7ffff17c1008052f5ffff17e1008052f3ffff1701018052f1ffff1721018052efffff1741018052edffff17")),
    "BM_GETTER": (0x0190B4A4, bytes.fromhex("a0b001d0011083b980e9009000802491007861b8c0035fd6")),
    "F4C_GETTER": (0x0190AF4C, bytes.fromhex("a0b001f0011083b980e900b000000291007861b8c0035fd6")),
    "MENU_COL": (0x022D4BEC, bytes.fromhex("fd7bbfa9fd030091d6d8d897020400515f200071200180528800005481a300b02120139120486238fd7bc1a8c0035fd6")),
    "FM_EXEC_BM": (0x02373680, bytes.fromhex("3f000071841b407a810200547f0b007140020054800a00511f100071e8010054a1a1009021b0299120486038610000102088208b00001fd67b5fd6971f040071c10000545f0f0071a10100543f030071000b407a61010054b4e30191e00314aa779e2694e00314aae103132ab2662894e00314aa769e269402000014f7feff34")),
    "FM_CHK_2A5": (0x02378704, bytes.fromhex("000040b9000800511f1000716801005461a100f021a02e9120486038610000102088208b00001fd65e4bd6971f0400711384805240000054b3548052e00314aa96fb3694f51340f9e003132af35341a9fd7bc4a8c0035fd613848052f8ffff17")),
    "FM_CHK_292": (0x023787AC, bytes.fromhex("000040b9000800511f1000716801005461a100f021c02e9120486038610000102088208b00001fd6344bd6971f040071138480524000005453528052e00314aa6cfb3694f51340f9e003132af35341a9fd7bc4a8c0035fd613848052f8ffff17")),
    "TBL_UPD": (0x0363AFF8, bytes.fromhex("18101216140e0c0a080500")),
    "TBL_F4C": (0x0363B080, bytes.fromhex("0a00000009000000080000000700000006000000050000000400000003000000020000000100000000000000")),
    "TBL_BM": (0x0363B920, bytes.fromhex("0000000000000000000000000100000000000000010000000100000001000000010000000100000001000000")),
    "TBL_COL": (0x037454C8, bytes.fromhex("080706050403020100")),
    "JT_EXEC": (0x037A7A6C, bytes.fromhex("0000030803")),
    "JT_2A5": (0x037A7BA8, bytes.fromhex("00000c040c")),
    "JT_292": (0x037A7BB0, bytes.fromhex("00000c040c")),
}

FM_EXEC_BM_STOP = 0x02373700
FM_OPEN_MAG_FN = 0x02D8D1B4


def _make_uc():
    from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, size in (
        (0x01904000, 0x1000),
        (0x0190A000, 0x2000),
        (0x022D4000, 0x1000),
        (0x02373000, 0x1000),
        (0x02378000, 0x1000),
        (0x02D1B000, 0x1000),
        (0x02D8D000, 0x1000),
        (0x02F6C000, 0x1000),
        (0x03137000, 0x1000),
        (0x0363A000, 0x2000),
        (0x03745000, 0x1000),
        (0x037A7000, 0x1000),
        (0x04F21000, 0x1000),
        (0x08D22000, 0x1000),
        (0x09000000, 0x10000),
    ):
        mu.mem_map(base, size)
    for addr, data in SLICES.values():
        mu.mem_write(addr, data)
    ret = b"\xc0\x03\x5f\xd6"
    for stub in (0x02D1B0BC, 0x02D1B0CC, 0x02D8D1B4, 0x0313759C, 0x03137990, 0x02F6C9E4):
        mu.mem_write(stub, ret)
    return mu


def _emulate_model_and_getter(raw_enum: int) -> tuple[int, int, int]:
    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import (
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W0,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X30,
    )

    mu = _make_uc()
    stop = 0x09000100
    mu.mem_write(RAW_MODEL_VA, struct.pack("<I", raw_enum))
    raw_buf = 0x09004000
    mu.mem_write(raw_buf, struct.pack("<I", raw_enum))

    def on_code(uc, addr, _sz, _ud):
        if addr == 0x02F6C9E4:
            uc.reg_write(UC_ARM64_REG_X0, raw_buf)

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.reg_write(UC_ARM64_REG_SP, 0x0900E000)
    mu.reg_write(UC_ARM64_REG_X30, stop)
    mu.emu_start(0x0190AE04, stop, count=80)
    model_idx = struct.unpack("<i", bytes(mu.mem_read(MODEL_IDX_VA, 4)))[0]

    mu.reg_write(UC_ARM64_REG_SP, 0x0900E000)
    mu.reg_write(UC_ARM64_REG_X30, stop)
    mu.emu_start(0x022D4BEC, stop, count=40)
    menu_col = mu.reg_read(UC_ARM64_REG_W0)

    mu.reg_write(UC_ARM64_REG_SP, 0x0900E000)
    mu.reg_write(UC_ARM64_REG_X30, stop)
    mu.emu_start(0x0190B4A4, stop, count=20)
    bm_excl = mu.reg_read(UC_ARM64_REG_W0)
    return model_idx, menu_col, bm_excl


def _emulate_fm_exec(model_idx: int, bright_state: int) -> list[str]:
    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import (
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W1,
        UC_ARM64_REG_W19,
        UC_ARM64_REG_W20,
        UC_ARM64_REG_W23,
        UC_ARM64_REG_W24,
        UC_ARM64_REG_W25,
        UC_ARM64_REG_W26,
        UC_ARM64_REG_W27,
        UC_ARM64_REG_W28,
        UC_ARM64_REG_X21,
        UC_ARM64_REG_X22,
        UC_ARM64_REG_X29,
        UC_ARM64_REG_X30,
    )

    mu = _make_uc()
    mu.mem_write(MODEL_IDX_VA, struct.pack("<I", model_idx))
    mu.mem_write(0x01904E68, b"\xc0\x03\x5f\xd6")
    # Clear lock/cleanup branch at 0x2373700..0x2373710 to act as clean stop sentinel
    mu.mem_write(FM_EXEC_BM_STOP, b"\xc0\x03\x5f\xd6")
    seen: list[str] = []

    def on_code(uc, addr, _sz, _ud):
        if addr == FM_OPEN_MAG_FN:
            seen.append("open_magnifier")
        elif addr == 0x01904E68:
            seen.append("caution_or_blocked")
        elif addr == FM_EXEC_BM_STOP:
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.reg_write(UC_ARM64_REG_SP, 0x0900E000)
    mu.reg_write(UC_ARM64_REG_X29, 0x0900D000)
    mu.reg_write(UC_ARM64_REG_X21, 0x09002000)
    mu.reg_write(UC_ARM64_REG_X22, 0x09002100)
    mu.reg_write(UC_ARM64_REG_W1, 0)
    mu.reg_write(UC_ARM64_REG_W28, 0)
    mu.reg_write(UC_ARM64_REG_W27, 0)
    mu.reg_write(UC_ARM64_REG_W26, 3)
    mu.reg_write(UC_ARM64_REG_W25, 1)
    mu.reg_write(UC_ARM64_REG_W24, 0)
    mu.reg_write(UC_ARM64_REG_W23, 1)
    mu.reg_write(UC_ARM64_REG_W20, bright_state)
    mu.reg_write(UC_ARM64_REG_W19, 1)
    mu.reg_write(UC_ARM64_REG_X30, FM_EXEC_BM_STOP)
    mu.emu_start(0x02373680, FM_EXEC_BM_STOP, count=60)
    return seen


def _emulate_fm_status(entry_va: int, model_idx: int, bright_state: int) -> int:
    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import (
        UC_ARM64_REG_SP,
        UC_ARM64_REG_W0,
        UC_ARM64_REG_W19,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X20,
        UC_ARM64_REG_X29,
        UC_ARM64_REG_X30,
    )

    mu = _make_uc()
    mu.mem_write(MODEL_IDX_VA, struct.pack("<I", model_idx))
    stop = 0x09000100
    state_buf = 0x09004000
    mu.mem_write(state_buf, struct.pack("<I", bright_state))

    def on_code(uc, addr, _sz, _ud):
        if addr in (0x02378740, 0x023787E8):
            uc.reg_write(UC_ARM64_REG_W0, uc.reg_read(UC_ARM64_REG_W19))
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.reg_write(UC_ARM64_REG_SP, 0x0900E000)
    mu.reg_write(UC_ARM64_REG_X29, 0x0900D000)
    mu.reg_write(UC_ARM64_REG_X20, 0x09002000)
    mu.reg_write(UC_ARM64_REG_X0, state_buf)
    mu.reg_write(UC_ARM64_REG_X30, stop)
    mu.emu_start(entry_va, stop, count=60)
    return mu.reg_read(UC_ARM64_REG_W0)


class BrightMagA6700StockTests(unittest.TestCase):
    def test_optional_appfw_binary_matches_pinned_slices(self):
        env_path = os.environ.get("A6700_APPFW")
        if not env_path:
            self.skipTest("A6700_APPFW not set")
        raw = Path(env_path).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), APPFW_SHA256)
        for name, (addr, expected) in SLICES.items():
            self.assertEqual(raw[addr : addr + len(expected)], expected, f"{name} mismatch at {addr:#x}")

    def test_dz_model_mapping_and_zero_exclusion(self):
        # PRODUCT_MODEL_DZ (raw enum 6) -> model_idx=4, menu_col=3, bm_excl=0 (already enabled in stock)
        self.assertEqual(_emulate_model_and_getter(6), (4, 3, 0))
        # PRODUCT_MODEL_SA (raw enum 5) -> model_idx=5, menu_col=4, bm_excl=1 (contrast proof)
        self.assertEqual(_emulate_model_and_getter(5), (5, 4, 1))
        # PRODUCT_MODEL_GL (raw enum 2) -> model_idx=7, menu_col=6, bm_excl=1 (contrast proof)
        self.assertEqual(_emulate_model_and_getter(2), (7, 6, 1))

    def test_stock_a6700_allows_focus_magnifier_during_bright_monitoring(self):
        # States 2, 3, 5 open Focus Magnifier cleanly for DZ (model_idx=4)
        for st in (2, 3, 5):
            self.assertEqual(_emulate_fm_exec(4, st), ["open_magnifier"], f"DZ state {st}")
            self.assertEqual(_emulate_fm_status(0x02378704, 4, st), 0x2A5, f"DZ chk 0x2a5 state {st}")
            self.assertEqual(_emulate_fm_status(0x023787AC, 4, st), 0x292, f"DZ chk 0x292 state {st}")

        # Contrast: SA (model_idx=5) blocks states 2 and 3 (skips open_magnifier and returns caution 0x420)
        for st in (2, 3):
            self.assertEqual(_emulate_fm_exec(5, st), [], f"SA state {st}")
            self.assertEqual(_emulate_fm_status(0x02378704, 5, st), 0x420, f"SA chk 0x2a5 state {st}")
            self.assertEqual(_emulate_fm_status(0x023787AC, 5, st), 0x420, f"SA chk 0x292 state {st}")


if __name__ == "__main__":
    unittest.main()
