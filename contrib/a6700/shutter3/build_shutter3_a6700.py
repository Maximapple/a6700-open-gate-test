"""Build and emulate shutterangle3_a6700_v1 for Sony A6700 (ILCE-6700) firmware 2.00.

Ports ZV-E1 PR #39 / A7C II shutterangle3 to A6700 2.00 appFw.so
(sha256 e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3):

1. Zero-ADRP free .rela.dyn RX cave (0x01720000..0x01722000, 24-byte aligned,
   all stock R_AARCH64_ABS64 0x101 records) and free zero-ADRP .bss page
   (0x148E8C00, RW_STATE_BASE past PT_LOAD[1] memsz 0x148E8BC0). Disjoint from
   existing A6700 open-gate, lcdcycle, and dsqmenu hooks/caves.
2. Lock-free OSD & key-gate checks: pure leaf globals ADDR_GET_SYSMODE
   (0x02F82748) and ADDR_GET_FLEX_TV_MANUAL (0x02F7748C) read without acquiring
   ADDR_LOCK_ACQUIRE.
3. Dual-plane centered OSD ("180°", "300°", etc.):
   - hook_osd_format (0x02C9B4F8): writes angle string into token list x19+0x4c
     via variadic ADDR_OSD_TOKEN_SET_STR (0x019B746C), sets token count=1 at
     [x20, #0x2d0], clears [x19, #0x3c], sets sentinel 0x41 at [x19, #0x4b],
     and branches to epilogue 0x02C9B564.
   - hook_osd_view_mp (0x0199D320): checks sentinel [x20, #0x2c3], sets
     HorizontalAlign::CENTER (0x02066026) at [x19, #0x4c] on x19 = x20 + 0x770,
     sets 94 px width at [x19, #0x20] when rect.y ([x20, #0x294]) < 480, loads
     full 32-bit raw "${v1}" string ID 0x0204E5F0, and joins 0x0199D2C8.
   - hook_osd_lv1/lv2/lv3: checks stack sentinel [x29, #0x83], loads 0x0204E5F0
     and branches to join; otherwise executes stock ldrb w0, [x29, #0x81].
   - hook_view_mp_update / hook_mp_desc_mode_bl / hook_mp_sync_mode_bl: keeps
     child widget x19 + 0x5a0 hidden (mode 3) when shutter ([x0, #0x200] == 5)
     has angle sentinel ([x0, #0x2c3] == 0x41).
   - hook_footer_touch_shutter (0x02CA2090): standalone leaf formatter; saves
     callee regs when enabled in movie manual Tv, clears x19 + 0x58 via
     0x01957C5C, formats angle string via 0x019B746C, sets token count=1 and
     raw pattern 0x0204E5F0 at [x19, #0x30].
4. Shutter stepping & sync hooks:
   - Unified set_shut_seq (0x02E3742C) with 3 caller-LR bypasses (no w2 bypass,
     because execute_shutter_speed_step 0x02217534 passes w2=1 wrap flag) and
     pre-remap C1 key toggle at 0x026D2200 (before bl 0x01907A28 custom-key
     remap overwrites [x21, #8]; suppresses [x21, #8] and [x29, #0x68] to 0x1C5).
   - fn_get_fps_x100: setting_file_format (0x02F74CE0, fallback 0xB ->
     0x02F74CF4), MOVIE_FPS_X100 (0..6, 7 == INVALID reading [x0, #4], stride
     0x18 from 0x02F74D30 for ff=5..10), and SQ_FPS_LIST (0..15, 16 == INVALID
     reading [x0, #4] at 0x02F7680C).
   - Calls real ADDR_BUILD_VALID_LIST (0x030DFC74) with 32-bit packed
     (numer << 16) | denom output entries starting at out_buf + 8.

OFFLINE-EMULATED ONLY — updated for @antodellarte re-test on physical hardware.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
HELPER = CT6 / "helper"
HELPER_A6700 = CT6 / "helper_a6700"
DESIGNS = REPO / "windows" / "tools" / "modding" / "designs"

NAME = "shutterangle3_a6700_v1"
A6700_SHA256 = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
APPFW_SEG0_END = 0x04488EED
APPFW_MAPPED = (APPFW_SEG0_END + 0xFFF) & ~0xFFF

RX_CAVE_BASE = 0x01720000
RX_CAVE_LIMIT = 0x01722000
RELA_DYN_OFF = 0x0000E440
RW_STATE_BASE = 0x148E8C00
RW_STATE_SIZE = 0x1000
STATE_MAGIC = 0x53413637  # "SA67"

OFF_MAGIC = 0x00
OFF_ENABLED = 0x04
OFF_ANGLE_IDX = 0x08
OFF_TGT_NUMER = 0x0C
OFF_TGT_DENOM = 0x10
OFF_ACT_NUMER = 0x14
OFF_ACT_DENOM = 0x18
OFF_LAST_FPS = 0x1C
OFF_MODE_OK = 0x20
OFF_GUARD = 0x24
OFF_APPLY_CNT = 0x28
OFF_TOGGLE_CNT = 0x2C
OFF_LAST_KEY = 0x30
OFF_OSD_CNT = 0x34

TOGGLE_KEY_C1 = 0x02150000
TOGGLE_KEY_C1_OFF = 0x02150001
TOGGLE_KEY_C1_REPEAT = 0x02150002
KEY_NONE = 0x000001C5
KEY_CUR_SHUTTER = 0x23C2
OSD_SENTINEL = 0x41
OSD_RAW_STR_PAT = 0x0204E5F0  # "${v1}" (0x0204E484 is "${v1}.${v2}")
OSD_HALIGN_CENTER = 0x02066026

# A6700 2.00 verified addresses in appFw.so seg0
ADDR_SET_SHUT_SEQ = 0x02E3742C
RET_BYPASS_MODE_SYNC = 0x02375F58
RET_BYPASS_ABS_A = 0x019DC52C
RET_BYPASS_ABS_B = 0x019DC7FC

ADDR_MOVIE_FPS_SYNC = 0x02D9403C
ADDR_FILE_FORMAT_SYNC = 0x02D93EBC
ADDR_SQ_FPS_SYNC = 0x02D2E204
ADDR_KEY_REMAP_BL = 0x026D2200
ADDR_KEY_REMAP_FN = 0x01907A28

ADDR_OSD_FORMAT = 0x02C9B4F8
ADDR_OSD_FORMAT_EPILOGUE = 0x02C9B564
ADDR_OSD_VIEW_MP = 0x0199D320
ADDR_OSD_VIEW_MP_JOIN = 0x0199D2C8
ADDR_OSD_LV1 = 0x029DE174
ADDR_OSD_LV1_JOIN = 0x029DE1A8
ADDR_OSD_LV2 = 0x029E3138
ADDR_OSD_LV2_JOIN = 0x029E316C
ADDR_OSD_LV3 = 0x029E9170
ADDR_OSD_LV3_JOIN = 0x029E90FC
ADDR_FOOTER_TOUCH_SHUTTER = 0x02CA2090

ADDR_VIEW_MP_UPDATE = 0x0199D374
ADDR_VIEW_MP_UPDATE_DRAW = 0x0199D37C
ADDR_VIEW_MP_UPDATE_RET = 0x0199D3E4
ADDR_MP_DESC_MODE_BL = 0x0199DE7C
ADDR_MP_SYNC_MODE_BL = 0x0199E060

ADDR_GET_FLEX_TV_MANUAL = 0x02F7748C
ADDR_GET_SYSMODE = 0x02F82748
ADDR_SYSMODE_IS_SQ = 0x030DB170
ADDR_GET_CUR_SHUTTER = 0x02F72EE0
ADDR_GET_EXP_MODE = 0x02F77554
ADDR_GET_LIMIT_MODE = 0x02F94510
ADDR_GET_FILE_FORMAT = 0x02F74CE0
ADDR_GET_FILE_FORMAT_ATTR = 0x02F74CF4
ADDR_GET_MOVIE_FPS_BASE = 0x02F74D30
ADDR_GET_SQ_FPS = 0x02F7680C
ADDR_BUILD_VALID_LIST = 0x030DFC74

ADDR_MODEL_NOTIFY = 0x022DEC30
ADDR_LOCK_ACQUIRE = 0x03137990
ADDR_LOCK_RELEASE = 0x0313759C
ADDR_CTRL_LOCK = 0x02D1B0BC
ADDR_CTRL_UNLOCK = 0x02D1B0CC

ADDR_OSD_TOKEN_SET_STR = 0x019B746C
ADDR_TOKEN_LIST_CLEAR = 0x01957C5C
ADDR_MEMSET_PLT = 0x0176A070
ADDR_WIDGET_GET_MODE = 0x0176A570
ADDR_WIDGET_SET_MODE = 0x0176CEF0

ADDR_SHUTTER_TABLE = 0x03F37ED8
SHUTTER_TABLE_COUNT = 0x53

DEFAULT_ANGLE_IDX = 6
ANGLES_MDEG = [
    360000, 300000, 270000, 240000, 216000, 210000, 180000, 172800, 150000,
    144000, 120000, 90000, 86400, 72000, 45000, 30000, 22500, 11250, 5600,
]
ANGLES_OSD = [
    "360\u00b0", "300\u00b0", "270\u00b0", "240\u00b0",
    "216\u00b0", "210\u00b0", "180\u00b0", "172.8\u00b0",
    "150\u00b0", "144\u00b0", "120\u00b0", "90\u00b0",
    "86.4\u00b0", "72\u00b0", "45\u00b0", "30\u00b0",
    "22.5\u00b0", "11.25\u00b0", "5.6\u00b0",
]
# A6700 REC_FRAME_RATE enum: 0=60P, 1=50P, 2=30P, 3=25P, 4=24P(23.98), 5=120P, 6=100P, 7=INVALID
MOVIE_FPS_X100 = [5994, 5000, 2997, 2500, 2398, 11988, 10000]
SQ_FPS_LIST = [240, 200, 120, 100, 60, 50, 30, 25, 15, 12, 8, 6, 4, 3, 2, 1]

COND = {
    "eq": 0x0, "ne": 0x1, "hs": 0x2, "cs": 0x2, "lo": 0x3, "cc": 0x3,
    "mi": 0x4, "pl": 0x5, "vs": 0x6, "vc": 0x7, "hi": 0x8, "ls": 0x9,
    "ge": 0xA, "lt": 0xB, "gt": 0xC, "le": 0xD, "al": 0xE,
}

X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")
W = lambda n: getattr(A, f"UC_ARM64_REG_W{n}")


def resolve_appfw() -> Path:
    env = os.environ.get("A6700_APPFW")
    if env:
        return Path(env)
    return REPO / "work" / "extracted" / "a6700_200" / "0700_part_image" / "dev" / "nflasha15_unpacked" / "lib" / "appFw.so"


def _reg(name: str) -> Tuple[int, int]:
    if name in ("sp", "xzr"):
        return 31, 1
    if name in ("wsp", "wzr"):
        return 31, 0
    if name[0] in ("x", "X"):
        return int(name[1:]), 1
    if name[0] in ("w", "W"):
        return int(name[1:]), 0
    raise ValueError(f"bad reg {name}")


class Asm:
    def __init__(self, base: int):
        self.base = base
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str, str, dict]] = []

    def pc(self) -> int:
        return self.base + len(self.buf)

    def align(self, n: int) -> None:
        while len(self.buf) % n:
            self.buf.append(0)

    def label(self, name: str) -> int:
        assert name not in self.labels, f"duplicate label {name}"
        self.labels[name] = self.pc()
        return self.labels[name]

    def emit32(self, word: int) -> None:
        self.buf += struct.pack("<I", word & 0xFFFFFFFF)

    def bytes_data(self, b: bytes) -> None:
        self.buf += b

    def ret(self) -> None:
        self.emit32(0xD65F03C0)

    def b(self, target) -> None:
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "b", target, {}))
            self.emit32(0)
        else:
            self.emit32(0x14000000 | (((target - self.pc()) >> 2) & 0x3FFFFFF))

    def bl(self, target) -> None:
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "bl", target, {}))
            self.emit32(0)
        else:
            self.emit32(0x94000000 | (((target - self.pc()) >> 2) & 0x3FFFFFF))

    def b_cond(self, cond: str, target) -> None:
        c = COND[cond]
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "b_cond", target, {"c": c}))
            self.emit32(0)
        else:
            self.emit32(0x54000000 | ((((target - self.pc()) >> 2) & 0x7FFFF) << 5) | c)

    def cbz(self, rt: str, target) -> None:
        r, sf = _reg(rt)
        self.fixups.append((len(self.buf), "cbz", target, {"r": r, "sf": sf}))
        self.emit32(0)

    def cbnz(self, rt: str, target) -> None:
        r, sf = _reg(rt)
        self.fixups.append((len(self.buf), "cbnz", target, {"r": r, "sf": sf}))
        self.emit32(0)

    def adr(self, rd: str, target) -> None:
        r, _ = _reg(rd)
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "adr", target, {"r": r}))
            self.emit32(0)
        else:
            delta = target - self.pc()
            self.emit32(0x10000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | r)

    def adrp_add(self, rd: str, target: int) -> None:
        r, _ = _reg(rd)
        pc_page = self.pc() & ~0xFFF
        t_page = target & ~0xFFF
        delta = (t_page - pc_page) >> 12
        self.emit32(0x90000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | r)
        lo = target & 0xFFF
        if lo:
            self.add_imm(rd, rd, lo)

    def mov_reg(self, rd: str, rm: str) -> None:
        d, sf = _reg(rd)
        m, _ = _reg(rm)
        if rd == "sp" or rm == "sp":
            self.add_imm(rd, rm, 0)
        else:
            self.emit32((sf << 31) | 0x2A0003E0 | (m << 16) | d)

    def movz(self, rd: str, imm16: int, shift: int = 0) -> None:
        d, sf = _reg(rd)
        self.emit32((sf << 31) | 0x52800000 | ((shift // 16) << 21) | ((imm16 & 0xFFFF) << 5) | d)

    def movk(self, rd: str, imm16: int, shift: int = 0) -> None:
        d, sf = _reg(rd)
        self.emit32((sf << 31) | 0x72800000 | ((shift // 16) << 21) | ((imm16 & 0xFFFF) << 5) | d)

    def mov_imm(self, rd: str, val: int) -> None:
        _, sf = _reg(rd)
        bits = 64 if sf else 32
        val &= (1 << bits) - 1
        self.movz(rd, val & 0xFFFF, 0)
        for sh in range(16, bits, 16):
            part = (val >> sh) & 0xFFFF
            if part:
                self.movk(rd, part, sh)

    def add_imm(self, rd: str, rn: str, imm12: int, lsl12: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        self.emit32((sf << 31) | 0x11000000 | (lsl12 << 22) | ((imm12 & 0xFFF) << 10) | (n << 5) | d)

    def sub_imm(self, rd: str, rn: str, imm12: int, lsl12: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        self.emit32((sf << 31) | 0x51000000 | (lsl12 << 22) | ((imm12 & 0xFFF) << 10) | (n << 5) | d)

    def add_reg(self, rd: str, rn: str, rm: str, lsl: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x0B000000 | (m << 16) | ((lsl & 0x3F) << 10) | (n << 5) | d)

    def add_uxtw(self, rd: str, rn: str, rm: str, lsl: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        assert sf == 1
        self.emit32(0x8B204000 | (m << 16) | (lsl << 10) | (n << 5) | d)

    def sub_reg(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x4B000000 | (m << 16) | (n << 5) | d)

    def cmp_reg(self, rn: str, rm: str) -> None:
        n, sf = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x6B00001F | (m << 16) | (n << 5))

    def cmp_imm(self, rn: str, imm12: int) -> None:
        n, sf = _reg(rn)
        self.emit32((sf << 31) | 0x7100001F | ((imm12 & 0xFFF) << 10) | (n << 5))

    def mul(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1B007C00 | (m << 16) | (n << 5) | d)

    def umull(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        assert sf == 1
        self.emit32(0x9BA07C00 | (m << 16) | (n << 5) | d)

    def udiv(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1AC00800 | (m << 16) | (n << 5) | d)

    def lsl_imm(self, rd: str, rn: str, shift: int) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        if sf:
            immr = (64 - shift) & 63
            imms = 63 - shift
            self.emit32(0xD3400000 | (immr << 16) | (imms << 10) | (n << 5) | d)
        else:
            immr = (32 - shift) & 31
            imms = 31 - shift
            self.emit32(0x53000000 | (immr << 16) | (imms << 10) | (n << 5) | d)

    def lsr_imm(self, rd: str, rn: str, shift: int) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        if sf:
            self.emit32(0xD340FC00 | (shift << 16) | (n << 5) | d)
        else:
            self.emit32(0x53007C00 | (shift << 16) | (n << 5) | d)

    def uxth(self, rd: str, rn: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        assert sf == 0
        self.emit32(0x53003C00 | (n << 5) | d)

    def tst_low8(self, rn: str) -> None:
        n, _ = _reg(rn)
        self.emit32(0x72001C1F | (n << 5))

    def eor_imm1(self, rd: str, rn: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        assert sf == 0
        self.emit32(0x52000000 | (n << 5) | d)

    def csel(self, rd: str, rn: str, rm: str, cond: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1A800000 | (m << 16) | (COND[cond] << 12) | (n << 5) | d)

    def ldr_uoff(self, rt: str, rn: str, off: int) -> None:
        t, sf = _reg(rt)
        n, _ = _reg(rn)
        sz = 3 if sf else 2
        self.emit32((sz << 30) | 0x39400000 | (((off >> sz) & 0xFFF) << 10) | (n << 5) | t)

    def str_uoff(self, rt: str, rn: str, off: int) -> None:
        t, sf = _reg(rt)
        n, _ = _reg(rn)
        sz = 3 if sf else 2
        self.emit32((sz << 30) | 0x39000000 | (((off >> sz) & 0xFFF) << 10) | (n << 5) | t)

    def ldrb_uoff(self, rt: str, rn: str, off: int) -> None:
        t, _ = _reg(rt)
        n, _ = _reg(rn)
        self.emit32(0x39400000 | ((off & 0xFFF) << 10) | (n << 5) | t)

    def strb_uoff(self, rt: str, rn: str, off: int) -> None:
        t, _ = _reg(rt)
        n, _ = _reg(rn)
        self.emit32(0x39000000 | ((off & 0xFFF) << 10) | (n << 5) | t)

    def ldr_w_idx(self, rt: str, rn: str, rm: str) -> None:
        t, _ = _reg(rt)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32(0xB8605800 | (m << 16) | (n << 5) | t)

    def ldrh_idx(self, rt: str, rn: str, rm: str) -> None:
        t, _ = _reg(rt)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32(0x78605800 | (m << 16) | (n << 5) | t)

    def ldrb_idx(self, rt: str, rn: str, rm: str) -> None:
        t, _ = _reg(rt)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32(0x38604800 | (m << 16) | (n << 5) | t)

    def stp_pre(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sh = 3 if sf else 2
        imm7 = (imm >> sh) & 0x7F
        self.emit32((sf << 31) | 0x29800000 | (imm7 << 15) | (t2 << 10) | (n << 5) | t1)

    def ldp_post(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sh = 3 if sf else 2
        imm7 = (imm >> sh) & 0x7F
        self.emit32((sf << 31) | 0x28C00000 | (imm7 << 15) | (t2 << 10) | (n << 5) | t1)

    def stp_uoff(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sh = 3 if sf else 2
        imm7 = (imm >> sh) & 0x7F
        self.emit32((sf << 31) | 0x29000000 | (imm7 << 15) | (t2 << 10) | (n << 5) | t1)

    def ldp_uoff(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sh = 3 if sf else 2
        imm7 = (imm >> sh) & 0x7F
        self.emit32((sf << 31) | 0x29400000 | (imm7 << 15) | (t2 << 10) | (n << 5) | t1)

    def finalize(self) -> bytes:
        for off, kind, tgt, extra in self.fixups:
            pc = self.base + off
            target = self.labels[tgt]
            delta = target - pc
            if kind == "b":
                w = 0x14000000 | ((delta >> 2) & 0x3FFFFFF)
            elif kind == "bl":
                w = 0x94000000 | ((delta >> 2) & 0x3FFFFFF)
            elif kind == "b_cond":
                w = 0x54000000 | (((delta >> 2) & 0x7FFFF) << 5) | extra["c"]
            elif kind == "cbz":
                w = (extra["sf"] << 31) | 0x34000000 | (((delta >> 2) & 0x7FFFF) << 5) | extra["r"]
            elif kind == "cbnz":
                w = (extra["sf"] << 31) | 0x35000000 | (((delta >> 2) & 0x7FFFF) << 5) | extra["r"]
            elif kind == "adr":
                w = 0x10000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | extra["r"]
            else:
                raise ValueError(kind)
            struct.pack_into("<I", self.buf, off, w)
        return bytes(self.buf)


def encode_b(from_va: int, to_va: int) -> bytes:
    return struct.pack("<I", 0x14000000 | (((to_va - from_va) >> 2) & 0x3FFFFFF))


def encode_bl(from_va: int, to_va: int) -> bytes:
    return struct.pack("<I", 0x94000000 | (((to_va - from_va) >> 2) & 0x3FFFFFF))


def build_cave() -> Tuple[bytes, Dict[str, int]]:
    a = Asm(RX_CAVE_BASE)

    a.label("tbl_angles_mdeg")
    for mdeg in ANGLES_MDEG:
        a.bytes_data(struct.pack("<I", mdeg))

    a.label("tbl_movie_fps_x100")
    for fps in MOVIE_FPS_X100:
        a.bytes_data(struct.pack("<H", fps))

    a.label("tbl_sq_fps")
    a.bytes_data(bytes(SQ_FPS_LIST))

    a.align(4)
    a.label("tbl_angles_osd")
    for s in ANGLES_OSD:
        raw = s.encode("utf-8")
        assert len(raw) < 12
        a.bytes_data(raw.ljust(12, b"\x00"))
    a.align(4)

    # fn_get_state() -> x0 = RW_STATE_BASE (lazy init via STATE_MAGIC)
    a.label("fn_get_state")
    a.adrp_add("x0", RW_STATE_BASE)
    a.ldr_uoff("w1", "x0", OFF_MAGIC)
    a.mov_imm("w2", STATE_MAGIC)
    a.cmp_reg("w1", "w2")
    a.b_cond("eq", "get_state_ok")
    a.str_uoff("w2", "x0", OFF_MAGIC)
    a.movz("w1", 1)
    a.str_uoff("w1", "x0", OFF_ENABLED)
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.str_uoff("w1", "x0", OFF_ANGLE_IDX)
    a.str_uoff("wzr", "x0", OFF_GUARD)
    a.str_uoff("wzr", "x0", OFF_OSD_CNT)
    a.label("get_state_ok")
    a.ret()

    # fn_is_movie_manual_tv_lockfree() -> w0 = 0/1
    a.label("fn_is_movie_manual_tv_lockfree")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.bl(ADDR_GET_SYSMODE)
    a.ldr_uoff("w19", "x0", 0)
    a.bl(ADDR_GET_FLEX_TV_MANUAL)
    a.ldr_uoff("w20", "x0", 0)

    a.cmp_imm("w19", 15)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 16)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 20)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 21)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 27)
    a.b_cond("eq", "mtv_flex")
    a.cmp_imm("w19", 28)
    a.b_cond("ne", "mtv_false")
    a.label("mtv_flex")
    a.cmp_imm("w20", 1)
    a.b_cond("eq", "mtv_true")

    a.label("mtv_false")
    a.movz("w0", 0)
    a.b("mtv_done")
    a.label("mtv_true")
    a.movz("w0", 1)
    a.label("mtv_done")
    a.adrp_add("x1", RW_STATE_BASE)
    a.str_uoff("w0", "x1", OFF_MODE_OK)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    # fn_get_fps_x100() -> w0 = fps_x100
    a.label("fn_get_fps_x100")
    a.stp_pre("x29", "x30", "sp", -0x40)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.add_imm("x19", "x29", 0x30)
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_SYSMODE)
    a.ldr_uoff("w20", "x0", 0)
    a.bl(ADDR_GET_FILE_FORMAT)
    a.ldr_uoff("w21", "x0", 0)
    a.cmp_imm("w21", 0xB)
    a.b_cond("ne", "fps_ff_ok")
    a.bl(ADDR_GET_FILE_FORMAT_ATTR)
    a.ldr_uoff("w21", "x0", 0)
    a.label("fps_ff_ok")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)

    a.mov_reg("w0", "w20")
    a.bl(ADDR_SYSMODE_IS_SQ)
    a.tst_low8("w0")
    a.b_cond("eq", "fps_is_movie")

    # S&Q path (0..15, 16=INVALID reading [x0, #4])
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_SQ_FPS)
    a.ldr_uoff("w20", "x0", 0)
    a.cmp_imm("w20", 16)
    a.b_cond("ne", "sq_fps_val_ok")
    a.ldr_uoff("w20", "x0", 4)
    a.label("sq_fps_val_ok")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)
    a.cmp_imm("w20", 15)
    a.b_cond("hi", "fps_fallback_2398")
    a.adr("x1", "tbl_sq_fps")
    a.ldrb_idx("w0", "x1", "w20")
    a.movz("w1", 100)
    a.mul("w0", "w0", "w1")
    a.b("fps_done")

    # Movie path (file_format 5..10 -> 0..5, stride 0x18 bytes; FPS 0..6, 7=INVALID reading [x0, #4])
    a.label("fps_is_movie")
    a.sub_imm("w21", "w21", 5)
    a.cmp_imm("w21", 5)
    a.b_cond("hi", "fps_fallback_2398")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_MOVIE_FPS_BASE)
    a.movz("w1", 0x18)
    a.mul("w1", "w21", "w1")
    a.add_uxtw("x0", "x0", "w1")
    a.ldr_uoff("w20", "x0", 0)
    a.cmp_imm("w20", 7)
    a.b_cond("ne", "movie_fps_val_ok")
    a.ldr_uoff("w20", "x0", 4)
    a.label("movie_fps_val_ok")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)
    a.cmp_imm("w20", 6)
    a.b_cond("hi", "fps_fallback_2398")
    a.adr("x1", "tbl_movie_fps_x100")
    a.ldrh_idx("w0", "x1", "w20")
    a.b("fps_done")

    a.label("fps_fallback_2398")
    a.movz("w0", 2398)
    a.label("fps_done")
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.ret()

    # fn_apply_shutter()
    # Stack frame: [0x000..0x130] out_buf (count at 0, u32 entries at +8)
    #              [0x130..0x150] cur_shutter 28B copy
    #              [0x150..0x160] ctrl_lock buf
    #              [0x160..0x170] lock_acquire buf
    a.label("fn_apply_shutter")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.stp_uoff("x23", "x24", "sp", 0x30)
    a.stp_uoff("x25", "x26", "sp", 0x40)
    a.stp_uoff("x27", "x28", "sp", 0x50)
    a.sub_imm("sp", "sp", 0x180)

    a.bl("fn_get_state")
    a.mov_reg("x19", "x0")
    a.ldr_uoff("w0", "x19", OFF_GUARD)
    a.cbnz("w0", "apply_ret")
    a.ldr_uoff("w0", "x19", OFF_ENABLED)
    a.cbz("w0", "apply_ret")

    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "apply_ret")

    a.movz("w0", 1)
    a.str_uoff("w0", "x19", OFF_GUARD)

    a.bl("fn_get_fps_x100")
    a.mov_reg("w20", "w0")
    a.str_uoff("w20", "x19", OFF_LAST_FPS)
    a.ldr_uoff("w21", "x19", OFF_ANGLE_IDX)
    a.cmp_imm("w21", 18)
    a.b_cond("ls", "apply_idx_ok")
    a.movz("w21", DEFAULT_ANGLE_IDX)
    a.str_uoff("w21", "x19", OFF_ANGLE_IDX)
    a.label("apply_idx_ok")
    a.adr("x0", "tbl_angles_mdeg")
    a.ldr_w_idx("w21", "x0", "w21")
    a.movz("w0", 3600)
    a.umull("x22", "w20", "w0")

    a.lsr_imm("x0", "x21", 1)
    a.add_reg("x0", "x22", "x0")
    a.udiv("x0", "x0", "x21")
    a.movz("w1", 1)
    a.str_uoff("w1", "x19", OFF_TGT_NUMER)
    a.str_uoff("w0", "x19", OFF_TGT_DENOM)

    a.add_imm("x20", "sp", 0x160)
    a.mov_reg("x0", "x20")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_CUR_SHUTTER)
    a.ldp_uoff("x2", "x3", "x0", 0)
    a.str_uoff("x2", "sp", 0x130)
    a.str_uoff("x3", "sp", 0x138)
    a.ldp_uoff("x4", "x5", "x0", 0x10)
    a.str_uoff("x4", "sp", 0x140)
    a.str_uoff("x5", "sp", 0x148)
    a.ldr_uoff("w23", "x0", 0)
    a.ldr_uoff("w24", "x0", 4)
    a.bl(ADDR_GET_EXP_MODE)
    a.ldr_uoff("w25", "x0", 0)
    a.bl(ADDR_GET_LIMIT_MODE)
    a.ldr_uoff("w26", "x0", 0)
    a.mov_reg("x0", "x20")
    a.bl(ADDR_LOCK_RELEASE)

    # Normalize current shutter into packed 32-bit w27 = (numer << 16) | denom
    a.movz("w27", 0)
    a.mov_imm("w0", 0xFFFF)
    a.cmp_reg("w23", "w0")
    a.b_cond("eq", "cur_norm_done")
    a.add_reg("w0", "w23", "w23", lsl=1)
    a.cmp_reg("w0", "w24")
    a.b_cond("hi", "cur_gt_third")
    a.lsl_imm("w0", "w23", 16)
    a.add_reg("w27", "w24", "w0")
    a.b("cur_norm_done")
    a.label("cur_gt_third")
    a.movz("w0", 10)
    a.mul("w0", "w23", "w0")
    a.udiv("w0", "w0", "w24")
    a.lsl_imm("w0", "w0", 16)
    a.add_imm("w27", "w0", 10)
    a.label("cur_norm_done")

    a.mov_reg("w1", "w25")
    a.mov_reg("w2", "w26")
    a.mov_reg("x8", "sp")
    a.add_imm("x0", "sp", 0x130)
    a.bl(ADDR_BUILD_VALID_LIST)

    a.ldr_uoff("x20", "sp", 0)
    a.cbz("x20", "apply_notify_and_clear")
    a.add_imm("x23", "sp", 8)
    a.movz("x24", 0)
    a.mov_imm("w25", 0xFFFFFFFF)
    a.movz("w26", 0)
    a.mov_imm("x10", 0x7FFFFFFFFFFFFFFF)
    a.movz("x11", 10000)
    a.mov_imm("x12", 0x7FFFFFFFFFFFFFFF)
    a.mov_imm("w13", 0xFFFFFFFF)
    a.lsr_imm("w14", "w27", 16)
    a.uxth("w15", "w27")

    a.label("scan_loop")
    a.ldr_w_idx("w0", "x23", "x24")
    a.cmp_reg("w0", "w27")
    a.b_cond("ne", "scan_not_cur")
    a.mov_reg("w25", "w24")
    a.label("scan_not_cur")
    a.lsr_imm("w1", "w0", 16)
    a.uxth("w2", "w0")
    a.mul("x3", "x1", "x22")
    a.mul("x4", "x2", "x21")
    a.cbz("x3", "scan_next")
    a.cbz("x4", "scan_next")
    a.cmp_reg("x3", "x4")
    a.csel("x5", "x3", "x4", "hs")
    a.csel("x6", "x4", "x3", "hs")
    a.mul("x5", "x5", "x11")
    a.udiv("x5", "x5", "x6")
    a.cmp_reg("x5", "x10")
    a.b_cond("hs", "scan_check_cur_near")
    a.mov_reg("x10", "x5")
    a.mov_reg("w26", "w24")
    a.str_uoff("w1", "x19", OFF_ACT_NUMER)
    a.str_uoff("w2", "x19", OFF_ACT_DENOM)

    a.label("scan_check_cur_near")
    a.mul("x3", "x1", "x15")
    a.mul("x4", "x2", "x14")
    a.cbz("x3", "scan_next")
    a.cbz("x4", "scan_next")
    a.cmp_reg("x3", "x4")
    a.csel("x5", "x3", "x4", "hs")
    a.csel("x6", "x4", "x3", "hs")
    a.mul("x5", "x5", "x11")
    a.udiv("x5", "x5", "x6")
    a.cmp_reg("x5", "x12")
    a.b_cond("hs", "scan_next")
    a.mov_reg("x12", "x5")
    a.mov_reg("w13", "w24")

    a.label("scan_next")
    a.add_imm("x24", "x24", 1)
    a.cmp_reg("x24", "x20")
    a.b_cond("lo", "scan_loop")

    a.cmp_imm("w25", 0)
    a.b_cond("ge", "apply_have_cur")
    a.mov_reg("w25", "w13")
    a.cmp_imm("w25", 0)
    a.b_cond("lt", "apply_notify_and_clear")
    a.label("apply_have_cur")
    a.sub_reg("w1", "w26", "w25")
    a.cbz("w1", "apply_notify_and_clear")
    a.mov_reg("x20", "x1")
    a.add_imm("x28", "sp", 0x150)
    a.str_uoff("xzr", "sp", 0x150)
    a.mov_reg("x0", "x28")
    a.bl(ADDR_CTRL_LOCK)
    a.mov_reg("x0", "x28")
    a.mov_reg("w1", "w20")
    a.movz("w2", 0)
    a.bl("tramp_set_shut_seq")
    a.mov_reg("x0", "x28")
    a.bl(ADDR_CTRL_UNLOCK)

    a.ldr_uoff("w0", "x19", OFF_APPLY_CNT)
    a.add_imm("w0", "w0", 1)
    a.str_uoff("w0", "x19", OFF_APPLY_CNT)

    a.label("apply_notify_and_clear")
    a.movz("w0", KEY_CUR_SHUTTER)
    a.bl(ADDR_MODEL_NOTIFY)
    a.str_uoff("wzr", "x19", OFF_GUARD)
    a.label("apply_ret")
    a.add_imm("sp", "sp", 0x180)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x23", "x24", "sp", 0x30)
    a.ldp_uoff("x25", "x26", "sp", 0x40)
    a.ldp_uoff("x27", "x28", "sp", 0x50)
    a.ldp_post("x29", "x30", "sp", 0x70)
    a.ret()

    # HOOK 1: ADDR_SET_SHUT_SEQ (0x02E3742C)
    a.label("tramp_set_shut_seq")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.b(ADDR_SET_SHUT_SEQ + 4)

    a.label("hook_set_shut_seq")
    # Note: do NOT bypass on w2 != 0; execute_shutter_speed_step (0x02217534) passes w2=1 (wrap flag).
    a.adrp_add("x9", RET_BYPASS_MODE_SYNC)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")
    a.adrp_add("x9", RET_BYPASS_ABS_A)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")
    a.adrp_add("x9", RET_BYPASS_ABS_B)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")

    a.adrp_add("x9", RW_STATE_BASE)
    a.ldr_uoff("w10", "x9", OFF_MAGIC)
    a.mov_imm("w11", STATE_MAGIC)
    a.cmp_reg("w10", "w11")
    a.b_cond("ne", "shut_seq_slow")
    a.ldr_uoff("w10", "x9", OFF_GUARD)
    a.cbnz("w10", "tramp_set_shut_seq")
    a.ldr_uoff("w10", "x9", OFF_ENABLED)
    a.cbz("w10", "tramp_set_shut_seq")

    a.label("shut_seq_slow")
    a.stp_pre("x29", "x30", "sp", -0x30)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.str_uoff("w2", "sp", 0x20)
    a.mov_reg("x19", "x0")
    a.mov_reg("w20", "w1")

    a.bl("fn_get_state")
    a.ldr_uoff("w1", "x0", OFF_GUARD)
    a.cbnz("w1", "shut_seq_restore_tramp")
    a.ldr_uoff("w1", "x0", OFF_ENABLED)
    a.cbz("w1", "shut_seq_restore_tramp")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "shut_seq_restore_tramp")

    a.bl("fn_get_state")
    a.ldr_uoff("w2", "x0", OFF_ANGLE_IDX)
    a.cmp_imm("w2", 18)
    a.b_cond("ls", "shut_seq_idx_ok")
    a.movz("w2", DEFAULT_ANGLE_IDX)
    a.label("shut_seq_idx_ok")
    a.cmp_imm("w20", 0)
    a.b_cond("lt", "shut_seq_slower")
    a.cmp_imm("w20", 18)
    a.b_cond("ls", "shut_seq_add_ok")
    a.movz("w20", 18)
    a.label("shut_seq_add_ok")
    a.add_reg("w2", "w2", "w20")
    a.cmp_imm("w2", 18)
    a.b_cond("ls", "shut_seq_store")
    a.movz("w2", 18)
    a.b("shut_seq_store")

    a.label("shut_seq_slower")
    a.sub_reg("w20", "wzr", "w20")
    a.cmp_imm("w20", 18)
    a.b_cond("ls", "shut_seq_sub_ok")
    a.movz("w20", 18)
    a.label("shut_seq_sub_ok")
    a.cmp_reg("w2", "w20")
    a.b_cond("lo", "shut_seq_zero")
    a.sub_reg("w2", "w2", "w20")
    a.b("shut_seq_store")
    a.label("shut_seq_zero")
    a.movz("w2", 0)

    a.label("shut_seq_store")
    a.str_uoff("w2", "x0", OFF_ANGLE_IDX)
    a.bl("fn_apply_shutter")
    a.movz("w0", 1)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.ret()

    a.label("shut_seq_restore_tramp")
    a.mov_reg("x0", "x19")
    a.mov_reg("w1", "w20")
    a.ldr_uoff("w2", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.b("tramp_set_shut_seq")

    # HOOKS 2-4: FPS / File-format / S&Q FPS sync (A6700 stack frames: -0x90, -0x60, -0x60)
    a.label("tramp_movie_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x90)
    a.b(ADDR_MOVIE_FPS_SYNC + 4)

    a.label("hook_movie_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_movie_fps_sync")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "movie_fps_sync_ret")
    a.bl("fn_apply_shutter")
    a.label("movie_fps_sync_ret")
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    a.label("tramp_file_format_sync")
    a.stp_pre("x29", "x30", "sp", -0x60)
    a.b(ADDR_FILE_FORMAT_SYNC + 4)

    a.label("hook_file_format_sync")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_file_format_sync")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "file_format_sync_ret")
    a.bl("fn_apply_shutter")
    a.label("file_format_sync_ret")
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    a.label("tramp_sq_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x60)
    a.b(ADDR_SQ_FPS_SYNC + 4)

    a.label("hook_sq_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_sq_fps_sync")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "sq_fps_ret")
    a.bl("fn_apply_shutter")
    a.label("sq_fps_ret")
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    # HOOK 5: ADDR_KEY_REMAP_BL (0x026D2200, before bl 0x01907A28 custom-key remap):
    # x0 = mgr+0x58, x1 = x21+8 (&buf_key), x2 = &[x29,#0x68] (&out_key), x3 = x23+8 (&raw_key), w4 = [x19,#0x2f4]
    a.label("hook_key_remap")
    a.ldr_uoff("w9", "x1", 0)
    a.mov_imm("w10", TOGGLE_KEY_C1)
    a.sub_reg("w11", "w9", "w10")
    a.cmp_imm("w11", 2)
    a.b_cond("hi", "key_pass_fast")

    a.stp_pre("x29", "x30", "sp", -0x40)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.stp_uoff("w11", "w4", "sp", 0x30)
    a.mov_reg("x19", "x0")
    a.mov_reg("x20", "x1")
    a.mov_reg("x21", "x2")
    a.mov_reg("x22", "x3")

    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "key_pass_restore")

    a.ldr_uoff("w11", "sp", 0x30)
    a.cbnz("w11", "key_consumed")

    a.bl("fn_get_state")
    a.mov_imm("w3", TOGGLE_KEY_C1)
    a.str_uoff("w3", "x0", OFF_LAST_KEY)
    a.ldr_uoff("w1", "x0", OFF_ENABLED)
    a.eor_imm1("w1", "w1")
    a.str_uoff("w1", "x0", OFF_ENABLED)
    a.ldr_uoff("w2", "x0", OFF_TOGGLE_CNT)
    a.add_imm("w2", "w2", 1)
    a.str_uoff("w2", "x0", OFF_TOGGLE_CNT)
    a.cbz("w1", "key_toggled_off")
    a.bl("fn_apply_shutter")
    a.b("key_consumed")

    a.label("key_toggled_off")
    a.movz("w0", KEY_CUR_SHUTTER)
    a.bl(ADDR_MODEL_NOTIFY)

    a.label("key_consumed")
    a.mov_imm("w1", KEY_NONE)
    a.str_uoff("w1", "x20", 0)
    a.str_uoff("w1", "x21", 0)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.ret()

    a.label("key_pass_restore")
    a.mov_reg("x0", "x19")
    a.mov_reg("x1", "x20")
    a.mov_reg("x2", "x21")
    a.mov_reg("x3", "x22")
    a.ldr_uoff("w4", "sp", 0x34)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.label("key_pass_fast")
    a.b(ADDR_KEY_REMAP_FN)

    # HOOK 6: ADDR_OSD_FORMAT (0x02C9B4F8) -- token list x19+0x4c, count [x20, #0x2d0], clear [x19, #0x3c], sentinel [x19, #0x4b]
    a.label("hook_osd_format")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.str_uoff("x20", "sp", 0x10)

    a.strb_uoff("wzr", "x19", 0x4B)
    a.bl("fn_get_state")
    a.mov_reg("x20", "x0")
    a.ldr_uoff("w0", "x20", OFF_ENABLED)
    a.cbz("w0", "osd_fmt_stock")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "osd_fmt_stock")

    a.ldr_uoff("w1", "x20", OFF_ANGLE_IDX)
    a.cmp_imm("w1", 18)
    a.b_cond("ls", "osd_idx_ok")
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.label("osd_idx_ok")
    a.adr("x2", "tbl_angles_osd")
    a.movz("w3", 12)
    a.mul("w1", "w1", "w3")
    a.add_uxtw("x1", "x2", "w1")

    a.add_imm("x0", "x19", 0x4C)
    a.mov_reg("x20", "x0")
    a.bl(ADDR_OSD_TOKEN_SET_STR)
    a.movz("w0", 1)
    a.str_uoff("w0", "x20", 0x2D0)

    a.adrp_add("x20", RW_STATE_BASE)
    a.ldr_uoff("w0", "x20", OFF_OSD_CNT)
    a.add_imm("w0", "w0", 1)
    a.str_uoff("w0", "x20", OFF_OSD_CNT)

    a.strb_uoff("wzr", "x19", 0x3C)
    a.movz("w0", OSD_SENTINEL)
    a.strb_uoff("w0", "x19", 0x4B)

    a.ldr_uoff("x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.b(ADDR_OSD_FORMAT_EPILOGUE)

    a.label("osd_fmt_stock")
    a.ldr_uoff("x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ldrb_uoff("w0", "x19", 0x49)
    a.b(ADDR_OSD_FORMAT + 4)

    # HOOK 7: ADDR_OSD_VIEW_MP (0x0199D320) -- raw "${v1}" (0x0204E484) + CENTER align + 94px box width
    a.label("hook_osd_view_mp")
    a.ldrb_uoff("w0", "x20", 0x2C3)
    a.cmp_imm("w0", OSD_SENTINEL)
    a.b_cond("ne", "view_mp_stock")
    a.mov_imm("w1", OSD_HALIGN_CENTER)
    a.str_uoff("w1", "x19", 0x4C)
    a.ldr_uoff("w1", "x20", 0x294)
    a.cmp_imm("w1", 480)
    a.b_cond("hs", "view_mp_keep_w")
    a.movz("w1", 94)
    a.str_uoff("w1", "x19", 0x20)
    a.label("view_mp_keep_w")
    a.mov_imm("w0", OSD_RAW_STR_PAT)
    a.b(ADDR_OSD_VIEW_MP_JOIN)
    a.label("view_mp_stock")
    a.ldrb_uoff("w0", "x20", 0x2C1)
    a.b(ADDR_OSD_VIEW_MP + 4)

    # HOOKS 8-10: LiveView widgets 1/2/3 (A6700 stack sentinel [x29, #0x83], stock [x29, #0x81])
    for lbl, va, join_va in (
        ("lv1", ADDR_OSD_LV1, ADDR_OSD_LV1_JOIN),
        ("lv2", ADDR_OSD_LV2, ADDR_OSD_LV2_JOIN),
        ("lv3", ADDR_OSD_LV3, ADDR_OSD_LV3_JOIN),
    ):
        a.label(f"hook_osd_{lbl}")
        a.ldrb_uoff("w0", "x29", 0x83)
        a.cmp_imm("w0", OSD_SENTINEL)
        a.b_cond("ne", f"{lbl}_stock")
        a.mov_imm("w0", OSD_RAW_STR_PAT)
        a.b(join_va)
        a.label(f"{lbl}_stock")
        a.ldrb_uoff("w0", "x29", 0x81)
        a.b(va + 4)

    # HOOK 11: ADDR_VIEW_MP_UPDATE (0x0199D374) -- child widget x19 + 0x5a0 on A6700
    a.label("hook_view_mp_update")
    a.ldrb_uoff("w0", "x19", 0x2A4)
    a.cbz("w0", "view_mp_update_hide")
    a.ldrb_uoff("w0", "x19", 0x2B4)
    a.cbz("w0", "view_mp_update_draw")
    a.label("view_mp_update_hide")
    a.add_imm("x0", "x19", 0x5A0)
    a.movz("w1", 3)
    a.bl(ADDR_WIDGET_SET_MODE)
    a.b(ADDR_VIEW_MP_UPDATE_RET)
    a.label("view_mp_update_draw")
    a.b(ADDR_VIEW_MP_UPDATE_DRAW)

    # HOOKS 12-13: ADDR_MP_DESC_MODE_BL (0x0199DE7C) & ADDR_MP_SYNC_MODE_BL (0x0199E060)
    a.label("hook_mp_get_mode")
    a.ldr_uoff("w9", "x0", 0x200)
    a.cmp_imm("w9", 5)
    a.b_cond("ne", "mp_get_mode_stock")
    a.ldrb_uoff("w9", "x0", 0x2C3)
    a.cmp_imm("w9", OSD_SENTINEL)
    a.b_cond("ne", "mp_get_mode_stock")
    a.movz("w0", 3)
    a.ret()
    a.label("mp_get_mode_stock")
    a.b(ADDR_WIDGET_GET_MODE)

    # HOOK 14: ADDR_FOOTER_TOUCH_SHUTTER (0x02CA2090) -- standalone leaf formatter
    a.label("hook_footer_touch_shutter")
    a.ldr_uoff("w4", "x3", 0)
    a.cbz("w4", "footer_fast_ret")
    a.stp_pre("x29", "x30", "sp", -0x30)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.str_uoff("x21", "sp", 0x20)
    a.mov_reg("x19", "x1")
    a.mov_reg("x20", "x3")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "footer_touch_stock")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "footer_touch_stock")
    a.bl("fn_get_state")
    a.ldr_uoff("w1", "x0", OFF_ANGLE_IDX)
    a.cmp_imm("w1", 18)
    a.b_cond("ls", "footer_idx_ok")
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.label("footer_idx_ok")
    a.adr("x2", "tbl_angles_osd")
    a.movz("w3", 12)
    a.mul("w1", "w1", "w3")
    a.add_uxtw("x21", "x2", "w1")
    a.mov_imm("w2", OSD_RAW_STR_PAT)
    a.str_uoff("w2", "x19", 0x30)
    a.add_imm("x0", "x19", 0x58)
    a.bl(ADDR_TOKEN_LIST_CLEAR)
    a.add_imm("x0", "x19", 0x58)
    a.mov_reg("x1", "x21")
    a.bl(ADDR_OSD_TOKEN_SET_STR)
    a.add_imm("x0", "x19", 0x58)
    a.movz("w1", 1)
    a.str_uoff("w1", "x0", 0x2D0)
    a.ldr_uoff("x21", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.label("footer_fast_ret")
    a.ret()
    a.label("footer_touch_stock")
    a.mov_reg("x1", "x19")
    a.mov_reg("x3", "x20")
    a.ldr_uoff("x21", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.ldr_uoff("w4", "x3", 0)
    a.b(ADDR_FOOTER_TOUCH_SHUTTER + 4)

    cave_bytes = a.finalize()
    assert len(cave_bytes) <= (RX_CAVE_LIMIT - RX_CAVE_BASE), (
        f"RX cave overflow: {len(cave_bytes)} > {RX_CAVE_LIMIT - RX_CAVE_BASE}"
    )
    return cave_bytes, a.labels


def build_artifacts(z: bytes):
    cave_bytes, labels = build_cave()
    cave_sz = (len(cave_bytes) + 15) & ~15
    assert RX_CAVE_BASE + cave_sz <= RX_CAVE_LIMIT
    assert (RX_CAVE_BASE - RELA_DYN_OFF) % 24 == 0
    for k in range((cave_sz + 23) // 24):
        assert struct.unpack_from("<I", z, RX_CAVE_BASE + 8 + 24 * k)[0] == 0x101

    cave_new = cave_bytes.ljust(cave_sz, b"\x00")
    cave_old = z[RX_CAVE_BASE:RX_CAVE_BASE + cave_sz]

    hook_specs = [
        ("hook_set_shut_seq",         ADDR_SET_SHUT_SEQ,         encode_b(ADDR_SET_SHUT_SEQ,         labels["hook_set_shut_seq"])),
        ("hook_movie_fps_sync",       ADDR_MOVIE_FPS_SYNC,       encode_b(ADDR_MOVIE_FPS_SYNC,       labels["hook_movie_fps_sync"])),
        ("hook_file_format_sync",     ADDR_FILE_FORMAT_SYNC,     encode_b(ADDR_FILE_FORMAT_SYNC,     labels["hook_file_format_sync"])),
        ("hook_sq_fps_sync",          ADDR_SQ_FPS_SYNC,          encode_b(ADDR_SQ_FPS_SYNC,          labels["hook_sq_fps_sync"])),
        ("hook_key_remap_bl",         ADDR_KEY_REMAP_BL,         encode_bl(ADDR_KEY_REMAP_BL,        labels["hook_key_remap"])),
        ("hook_osd_format",           ADDR_OSD_FORMAT,           encode_b(ADDR_OSD_FORMAT,           labels["hook_osd_format"])),
        ("hook_osd_view_mp",          ADDR_OSD_VIEW_MP,          encode_b(ADDR_OSD_VIEW_MP,          labels["hook_osd_view_mp"])),
        ("hook_osd_lv1",              ADDR_OSD_LV1,              encode_b(ADDR_OSD_LV1,              labels["hook_osd_lv1"])),
        ("hook_osd_lv2",              ADDR_OSD_LV2,              encode_b(ADDR_OSD_LV2,              labels["hook_osd_lv2"])),
        ("hook_osd_lv3",              ADDR_OSD_LV3,              encode_b(ADDR_OSD_LV3,              labels["hook_osd_lv3"])),
        ("hook_view_mp_update",       ADDR_VIEW_MP_UPDATE,       encode_b(ADDR_VIEW_MP_UPDATE,       labels["hook_view_mp_update"])),
        ("hook_mp_desc_mode_bl",      ADDR_MP_DESC_MODE_BL,      encode_bl(ADDR_MP_DESC_MODE_BL,     labels["hook_mp_get_mode"])),
        ("hook_mp_sync_mode_bl",      ADDR_MP_SYNC_MODE_BL,      encode_bl(ADDR_MP_SYNC_MODE_BL,     labels["hook_mp_get_mode"])),
        ("hook_footer_touch_shutter", ADDR_FOOTER_TOUCH_SHUTTER, encode_b(ADDR_FOOTER_TOUCH_SHUTTER, labels["hook_footer_touch_shutter"])),
    ]

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    expected_mnem = {
        "hook_set_shut_seq": ("stp", "x29, x30, [sp, #-0x70]!"),
        "hook_movie_fps_sync": ("stp", "x29, x30, [sp, #-0x90]!"),
        "hook_file_format_sync": ("stp", "x29, x30, [sp, #-0x60]!"),
        "hook_sq_fps_sync": ("stp", "x29, x30, [sp, #-0x60]!"),
        "hook_key_remap_bl": ("bl", "#0x1907a28"),
        "hook_osd_format": ("ldrb", "w0, [x19, #0x49]"),
        "hook_osd_view_mp": ("ldrb", "w0, [x20, #0x2c1]"),
        "hook_osd_lv1": ("ldrb", "w0, [x29, #0x81]"),
        "hook_osd_lv2": ("ldrb", "w0, [x29, #0x81]"),
        "hook_osd_lv3": ("ldrb", "w0, [x29, #0x81]"),
        "hook_view_mp_update": ("ldrb", "w0, [x19, #0x2b4]"),
        "hook_mp_desc_mode_bl": ("bl", "#0x176a570"),
        "hook_mp_sync_mode_bl": ("bl", "#0x176a570"),
        "hook_footer_touch_shutter": ("ldr", "w4, [x3]"),
    }
    sites = []
    patches = []
    sites.append((0, 16, 0, z[0:16], b""))
    for _, hva, _ in hook_specs:
        g_off = hva + 4
        sites.append((g_off, 12, 0, z[g_off:g_off + 12], b""))
    for o in range(0, cave_sz, 16):
        n = min(16, cave_sz - o)
        s, c = cave_old[o:o + n], cave_new[o:o + n]
        sites.append((RX_CAVE_BASE + o, n, 1 if s != c else 0, s, c if s != c else b""))
        if s != c:
            patches.append({
                "binary": "appFw.so", "kind": "S-cave",
                "file_off": hex(RX_CAVE_BASE + o), "va": hex(RX_CAVE_BASE + o),
                "old": s.hex(), "new": c.hex(), "code": True,
                "note": "code area chunk (dead .rela.dyn ABS64 records)",
            })
    for name, va, new_b in hook_specs:
        old_b = z[va:va + 4]
        ins = list(md.disasm(old_b, va))
        assert len(ins) == 1 and (ins[0].mnemonic, ins[0].op_str) == expected_mnem[name], (name, ins)
        assert old_b != new_b and len(new_b) == 4
        sites.append((va, 4, 1, old_b, new_b))
        patches.append({
            "binary": "appFw.so", "kind": "S-hook",
            "file_off": hex(va), "va": hex(va),
            "old": old_b.hex(), "new": new_b.hex(), "code": True,
            "note": name,
        })
    assert len(sites) <= 256, f"pb_s0 too large: {len(sites)} > 256"

    hx16 = lambda b: ", ".join("0x%02x" % x for x in b.ljust(16, b"\0"))
    h = [
        f"/* Generated by contrib/a6700/shutter3/build_shutter3_a6700.py ({NAME}, GPL-3.0 derived from OpenGate Studio shutter_angle_zv_202). Do not edit. */",
        f"/* appFw.so {A6700_SHA256[:16]}... (A6700 2.00). kind 1: site, kind 0: guard. Cave chunks first, 14 hooks last. OFFLINE-EMULATED ONLY. */",
        f'#define PB_DESIGN "{NAME}"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(sites)}",
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_MAX 256",
        f"static const struct pb_site pb_s0[{len(sites)}] = {{",
    ]
    for v, n, k, s, c in sites:
        h.append(f"    {{ 0x{v:x}, {n}, {k}, {{ {hx16(s)} }}, {{ {hx16(c)} }} }},")
    h += [
        "};",
        "static const struct pb_site pb_ds[1] = { { 0, 0, 0, { 0 }, { 0 } } };",
        "static const volatile u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0, 0, 0, 0 } };",
        "static const volatile struct pb_treev pb_trees[1] = { { 0, 0, 0, 0 } };",
        "#define PB_BLOCK_BYTES 8UL",
        "static const u8 pb_block[8] = { 0 };",
    ]
    hdr_text = "\n".join(h) + "\n"

    design = {
        "design": NAME,
        "build": "a6700_200",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "title": "Shutter angle 3 (field test kit): lock-free dual-plane 180-deg OSD + unified set_shut_seq hook + PAL/NTSC/S&Q/Flex-Exp support",
        "license": "GPL-3.0 (derived from OpenGate Studio shutter_angle_zv_202)",
        "generated_by": "contrib/a6700/shutter3/build_shutter3_a6700.py",
        "artifact_sha256": {"appFw.so": A6700_SHA256},
        "rx_cave": {"base": hex(RX_CAVE_BASE), "used_bytes": len(cave_bytes), "padded_bytes": cave_sz},
        "rw_state": {"base": hex(RW_STATE_BASE), "size": RW_STATE_SIZE},
        "hooks": len(hook_specs),
        "pb_entries": len(sites),
        "labels": {k: hex(v) for k, v in labels.items()},
        "patches": patches,
        "status": "OFFLINE-EMULATED ONLY — updated for @antodellarte re-test on physical hardware (built from A6700 2.00 appFw.so and emulated in Unicorn ARM64)",
    }
    return cave_new, labels, hook_specs, sites, design, hdr_text


def compile_libs(hdr_path: Path):
    cc = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1",
        "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for lv in (36, 37, 38):
        out = HELPER_A6700 / f"libJit_a6700_shutterangle3_{lv}.so"
        subprocess.run(
            cc + [f"-DLEVEL={lv}", "-DPB_MAX=256", f'-DPB_H="{hdr_path}"', "-I", str(HELPER), str(HELPER / "readcheck.c"), "-o", str(out)],
            check=True,
        )
        raw = out.read_bytes()
        assert len(raw) <= 65520, f"{out.name} too large: {len(raw)}"
        built[lv] = (out, hashlib.sha256(raw).hexdigest(), len(raw))
    return built


def emu_logic(z: bytes, cave_new: bytes, labels: Dict[str, int], hook_specs, log: List[str]):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))

    code_regions = [
        (0x0171F000, 0x00004000),  # .rela.dyn RX cave (0x01720000)
        (0x0176A000, 0x00004000),  # ADDR_WIDGET_GET_MODE (0x176a570), ADDR_WIDGET_SET_MODE (0x176cef0), memset/memcpy
        (0x01905000, 0x00004000),  # custom-key remapper 0x01907a28 + 0x0190520c
        (0x0190C000, 0x00003000),  # 0x0190cfc0
        (0x01957000, 0x00002000),  # ADDR_TOKEN_LIST_CLEAR (0x1957c5c)
        (0x0199D000, 0x00002000),  # view_mp_shutter_speed, update, desc, sync
        (0x019B7000, 0x00002000),  # ADDR_OSD_TOKEN_SET_STR (0x19b746c)
        (0x019DC000, 0x00002000),  # bypass ABS A/B
        (0x022DE000, 0x00002000),  # ADDR_MODEL_NOTIFY
        (0x02375000, 0x00002000),  # bypass mode sync
        (0x026D2000, 0x00002000),  # ADDR_KEY_REMAP_BL
        (0x029DE000, 0x00002000),  # LV1
        (0x029E3000, 0x00002000),  # LV2
        (0x029E9000, 0x00002000),  # LV3
        (0x02C9B000, 0x00002000),  # ADDR_OSD_FORMAT
        (0x02CA2000, 0x00002000),  # ADDR_FOOTER_TOUCH_SHUTTER
        (0x02D1B000, 0x00002000),  # ADDR_CTRL_LOCK/UNLOCK
        (0x02D2E000, 0x00002000),  # ADDR_SQ_FPS_SYNC
        (0x02D93000, 0x00002000),  # ADDR_FILE_FORMAT_SYNC / ADDR_MOVIE_FPS_SYNC
        (0x02E37000, 0x00002000),  # ADDR_SET_SHUT_SEQ
        (0x02F72000, 0x00025000),  # pure leaf getters (0x02f72ee0..0x02f94520)
        (0x030DB000, 0x00006000),  # sysmode_is_sq + real ADDR_BUILD_VALID_LIST (0x030dfc74)
        (0x03137000, 0x00002000),  # lock acquire/release
        (0x03F37000, 0x00002000),  # real A6700 2.00 shutter table (0x03f37ed8)
    ]
    for base, sz in code_regions:
        mu.mem_map(base, sz)
        mu.mem_write(base, z[base:base + sz])
    mu.mem_write(RX_CAVE_BASE, cave_new)
    for _, va, new_b in hook_specs:
        mu.mem_write(va, new_b)

    mu.mem_map(RW_STATE_BASE, 0x2000)
    mu.mem_map(0x08D30000, 0x70000)
    mu.mem_map(0x10000000, 0x40000)
    STOP = 0x1003F000
    STACK = 0x1002F000
    mu.mem_write(0x10000000, bytes(0x20000))

    G_CUR_SHUT = 0x08D345A4
    G_FILE_FORMAT = 0x08D36024
    G_FILE_FORMAT_ATTR = 0x08D36028
    G_MOVIE_FPS_BASE = 0x08D36050
    G_SQ_FPS = 0x08D37388
    G_SQ_FPS_ATTR = 0x08D3738C
    G_EXP_MODE = 0x08D37ADC
    G_FLEX_TV = 0x08D37A64
    G_SYSMODE = 0x08D3DE48
    G_LIMIT_MODE = 0x08D986AC

    def extract_hw_shutters(exp_mode: int) -> List[Tuple[int, int]]:
        out = []
        in_range = False
        for i in range(SHUTTER_TABLE_COUNT):
            off = ADDR_SHUTTER_TABLE + i * 20
            numer, denom, _, packed = struct.unpack_from("<IIII", z, off)
            f10, f11 = z[off + 0x10], z[off + 0x11]
            if (numer, denom) == (1, 4):
                in_range = True
            if not in_range:
                continue
            step_ok = (f10 != 0) if exp_mode != 0 else (f11 != 0)
            if (numer, denom) in ((1, 4), (1, 8000)) or step_ok:
                out.append((packed >> 16, packed & 0xFFFF))
            if (numer, denom) == (1, 8000):
                break
        return out

    HW_SHUTTERS = {1: extract_hw_shutters(1), 0: extract_hw_shutters(0)}
    for em in (0, 1):
        for phantom in ((1, 24), (1, 48), (1, 96)):
            assert phantom not in HW_SHUTTERS[em]

    events = {
        "locks": 0, "unlocks": 0, "model_lock_errs": 0,
        "set_shut_seq_orig": [], "fps_sync_orig": 0, "ff_sync_orig": 0, "sq_sync_orig": 0,
        "key_remap_orig": 0, "osd_fmt_orig": 0, "view_mp_orig": 0,
        "lv1_orig": 0, "lv2_orig": 0, "lv3_orig": 0,
        "view_mp_update_draw": 0, "view_mp_update_hide": 0,
        "widget_set": [], "widget_get": 0,
        "footer_orig": 0, "notifies": [],
        "osd_set_str": [],
    }

    def set_cur_shutter(num: int, den: int):
        struct.pack_into("<IIIIIII", buf := bytearray(28), 0, num, den, 0, 1, 8000, 1, 4)
        mu.mem_write(G_CUR_SHUT, bytes(buf))

    def get_cur_shutter() -> Tuple[int, int]:
        return struct.unpack("<II", mu.mem_read(G_CUR_SHUT, 8))

    def step_cur_shutter(delta: int):
        em = struct.unpack("<I", mu.mem_read(G_EXP_MODE, 4))[0]
        cur = get_cur_shutter()
        if cur[0] * 3 > cur[1]:
            cur = (10 * cur[0] // cur[1], 10)
        tbl = HW_SHUTTERS[em]
        idx = tbl.index(cur)
        nxt = max(0, min(len(tbl) - 1, idx + delta))
        n, d = tbl[nxt]
        set_cur_shutter(n, d)

    def set_movie_fps(ff: int, fps_val: int, invalid: bool = False):
        mu.mem_write(G_FILE_FORMAT, struct.pack("<II", 0xB if invalid else ff, ff))
        if 5 <= ff <= 10:
            slot = G_MOVIE_FPS_BASE + (ff - 5) * 0x18
            mu.mem_write(slot, struct.pack("<II", 7 if invalid else fps_val, fps_val))

    def set_sq_fps(sq_idx: int, invalid: bool = False):
        mu.mem_write(G_SQ_FPS, struct.pack("<II", 16 if invalid else sq_idx, sq_idx))

    def stop_ret(val=None):
        if val is not None:
            mu.reg_write(X(0), val & 0xFFFFFFFFFFFFFFFF)
        mu.reg_write(A.UC_ARM64_REG_PC, mu.reg_read(A.UC_ARM64_REG_LR))

    def stub_hook(uc, addr, _sz, _user):
        if addr == ADDR_LOCK_ACQUIRE:
            events["locks"] += 1
            stop_ret()
        elif addr == ADDR_LOCK_RELEASE:
            events["unlocks"] += 1
            stop_ret()
        elif addr == ADDR_CTRL_LOCK:
            events["locks"] += 1
            stop_ret()
        elif addr == ADDR_CTRL_UNLOCK:
            events["unlocks"] += 1
            stop_ret()
        elif addr == ADDR_MODEL_NOTIFY:
            events["notifies"].append(uc.reg_read(W(0)))
            stop_ret()
        elif addr == ADDR_MEMSET_PLT:
            dst = uc.reg_read(X(0))
            val = uc.reg_read(W(1)) & 0xFF
            n = uc.reg_read(X(2))
            uc.mem_write(dst, bytes([val]) * n)
            stop_ret(dst)
        elif addr == ADDR_OSD_TOKEN_SET_STR:
            tok_ptr = uc.reg_read(X(0))
            s_ptr = uc.reg_read(X(1))
            raw = bytes(uc.mem_read(s_ptr, 64)).split(b"\x00", 1)[0]
            uc.mem_write(tok_ptr, struct.pack("<I", 1))
            uc.mem_write(tok_ptr + 4, raw + b"\x00")
            uc.mem_write(tok_ptr + 0x88, struct.pack("<I", len(raw)))
            events["osd_set_str"].append((tok_ptr, raw.decode("utf-8", errors="replace")))
            stop_ret(len(raw))
        elif addr == ADDR_WIDGET_SET_MODE:
            events["widget_set"].append((uc.reg_read(X(0)), uc.reg_read(W(1))))
            stop_ret()
        elif addr == ADDR_WIDGET_GET_MODE:
            events["widget_get"] += 1
            stop_ret(1)
        elif addr == ADDR_SET_SHUT_SEQ + 4:
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            lr = struct.unpack("<Q", uc.mem_read(sp + 8, 8))[0]
            uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x70)
            uc.reg_write(A.UC_ARM64_REG_PC, lr)
            delta = uc.reg_read(W(1))
            if delta >= 0x80000000:
                delta -= 0x100000000
            step_cur_shutter(delta)
            events["set_shut_seq_orig"].append((delta, uc.reg_read(W(2))))
            uc.reg_write(X(0), 1)
        elif addr == ADDR_MOVIE_FPS_SYNC + 4:
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            lr = struct.unpack("<Q", uc.mem_read(sp + 8, 8))[0]
            uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x90)
            uc.reg_write(A.UC_ARM64_REG_PC, lr)
            events["fps_sync_orig"] += 1
        elif addr == ADDR_FILE_FORMAT_SYNC + 4:
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            lr = struct.unpack("<Q", uc.mem_read(sp + 8, 8))[0]
            uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x60)
            uc.reg_write(A.UC_ARM64_REG_PC, lr)
            events["ff_sync_orig"] += 1
        elif addr == ADDR_SQ_FPS_SYNC + 4:
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            lr = struct.unpack("<Q", uc.mem_read(sp + 8, 8))[0]
            uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x60)
            uc.reg_write(A.UC_ARM64_REG_PC, lr)
            events["sq_sync_orig"] += 1
            uc.reg_write(X(0), 1)
        elif addr in (RET_BYPASS_MODE_SYNC, RET_BYPASS_ABS_A, RET_BYPASS_ABS_B):
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == ADDR_KEY_REMAP_BL + 4:
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == 0x0190520C:
            # Custom-key lookup stub inside 0x01907A28: simulate C1 mapped to custom func 0x02070001
            out_ptr = uc.reg_read(X(1))
            in_ptr = uc.reg_read(X(2))
            kc = struct.unpack("<I", uc.mem_read(in_ptr, 4))[0]
            uc.mem_write(out_ptr, struct.pack("<I", 0x02070001 if kc == TOGGLE_KEY_C1 else KEY_NONE))
            stop_ret()
        elif addr == 0x01906828 or addr == 0x0190CFC0:
            stop_ret(0)
        elif addr == 0x026D22B0:
            events["key_remap_post_exit"] = events.get("key_remap_post_exit", 0) + 1
        elif addr == 0x026D22C0:
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
        elif addr == ADDR_OSD_FORMAT + 4:
            events["osd_fmt_orig"] += 1
            stop_ret()
        elif addr == ADDR_OSD_VIEW_MP + 4:
            events["view_mp_orig"] += 1
            stop_ret()
        elif addr == ADDR_OSD_LV1 + 4:
            events["lv1_orig"] += 1
            stop_ret()
        elif addr == ADDR_OSD_LV2 + 4:
            events["lv2_orig"] += 1
            stop_ret()
        elif addr == ADDR_OSD_LV3 + 4:
            events["lv3_orig"] += 1
            stop_ret()
        elif addr == ADDR_VIEW_MP_UPDATE_DRAW:
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            x19 = struct.unpack("<Q", uc.mem_read(sp + 0x10, 8))[0]
            x21 = struct.unpack("<Q", uc.mem_read(sp + 0x20, 8))[0]
            lr = struct.unpack("<Q", uc.mem_read(sp + 8, 8))[0]
            uc.reg_write(X(19), x19)
            uc.reg_write(X(21), x21)
            uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x40)
            uc.reg_write(A.UC_ARM64_REG_PC, lr)
            events["view_mp_update_draw"] += 1
        elif addr == ADDR_VIEW_MP_UPDATE_RET:
            sp = uc.reg_read(A.UC_ARM64_REG_SP)
            x19 = struct.unpack("<Q", uc.mem_read(sp + 0x10, 8))[0]
            x21 = struct.unpack("<Q", uc.mem_read(sp + 0x20, 8))[0]
            lr = struct.unpack("<Q", uc.mem_read(sp + 8, 8))[0]
            uc.reg_write(X(19), x19)
            uc.reg_write(X(21), x21)
            uc.reg_write(A.UC_ARM64_REG_SP, sp + 0x40)
            uc.reg_write(A.UC_ARM64_REG_PC, lr)
            events["view_mp_update_hide"] += 1
        elif addr == ADDR_FOOTER_TOUCH_SHUTTER + 4:
            events["footer_orig"] += 1
            stop_ret()
        elif addr == ADDR_OSD_VIEW_MP_JOIN:
            events["view_mp_join_w0"] = uc.reg_read(W(0))
            stop_ret()
        elif addr == ADDR_OSD_LV1_JOIN:
            events["lv1_join_w0"] = uc.reg_read(W(0))
            stop_ret()
        elif addr == ADDR_OSD_LV2_JOIN:
            events["lv2_join_w0"] = uc.reg_read(W(0))
            stop_ret()
        elif addr == ADDR_OSD_LV3_JOIN:
            events["lv3_join_w0"] = uc.reg_read(W(0))
            stop_ret()

    mu.hook_add(UC_HOOK_CODE, stub_hook)

    def call(entry: int, x0=0, x1=0, x2=0, x3=0, x19=0, x20=0, x29=0, lr=STOP, regs=None):
        mu.reg_write(A.UC_ARM64_REG_SP, STACK)
        mu.reg_write(A.UC_ARM64_REG_LR, lr)
        mu.reg_write(X(0), x0)
        mu.reg_write(X(1), x1)
        mu.reg_write(X(2), x2)
        mu.reg_write(X(3), x3)
        mu.reg_write(X(19), x19)
        mu.reg_write(X(20), x20)
        mu.reg_write(X(29), x29)
        if regs:
            for rn, rv in regs.items():
                mu.reg_write(rn, rv)
        mu.emu_start(entry, STOP, count=2_000_000)
        assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP
        return mu.reg_read(X(0))

    # A1: Default state, C1 toggle, MOVIE_FPS sync across FileFormat & S&Q
    mu.mem_write(G_SYSMODE, struct.pack("<I", 15))
    mu.mem_write(G_FLEX_TV, struct.pack("<I", 0))
    mu.mem_write(G_EXP_MODE, struct.pack("<I", 1))
    mu.mem_write(G_LIMIT_MODE, struct.pack("<I", 0))
    set_movie_fps(7, 4)  # ff=7, 23.98p
    set_cur_shutter(1, 100)

    st = call(labels["fn_get_state"])
    assert st == RW_STATE_BASE
    assert struct.unpack("<III", mu.mem_read(st, 12)) == (STATE_MAGIC, 1, DEFAULT_ANGLE_IDX)

    call(labels["hook_movie_fps_sync"])
    assert get_cur_shutter() == (1, 50)
    assert events["fps_sync_orig"] == 1
    assert KEY_CUR_SHUTTER in events["notifies"]

    # File format 6 (XAVC HS 4K) at 59.94p + INVALID flag (ff=0xB->6, fps=7->0)
    set_movie_fps(6, 0, invalid=True)
    call(labels["hook_file_format_sync"])
    assert get_cur_shutter() == (1, 125)
    assert events["ff_sync_orig"] == 1

    # S&Q mode (sysmode=20, S&Q M, sq_fps=0 -> 240fps -> 1/500 at 180 deg)
    mu.mem_write(G_SYSMODE, struct.pack("<I", 20))
    set_sq_fps(0)
    call(labels["hook_sq_fps_sync"])
    assert get_cur_shutter() == (1, 500)
    assert events["sq_sync_orig"] == 1

    # S&Q invalid flag fallback (sq=16 -> [x0, #4] = 5 -> 50fps -> 1/100 at 180 deg)
    set_sq_fps(5, invalid=True)
    call(labels["hook_sq_fps_sync"])
    assert get_cur_shutter() == (1, 100)

    # C1 toggle in movie manual mode through real 0x026D21E8..0x026D2210 (pre-remap hook!):
    # 0x01907A28 maps C1 -> 0x02070001 if reached; pre-remap hook intercepts C1 first and clears both
    # [x21,#8] ([x29,#0x1d8]) and [x29,#0x68] to KEY_NONE=0x1C5 so 0x026D2208 exits via 0x026D22B0!
    KEY_PKT = 0x10010000
    KEY_OUT = 0x10010400
    KEY_RAW = 0x10010800
    mu.mem_write(G_SYSMODE, struct.pack("<I", 15))
    set_movie_fps(7, 4)  # 23.98p

    def run_key_dispatch(kc: int):
        mu.mem_write(KEY_RAW, struct.pack("<IIII", 1, 0, kc, 0))
        x29_base = STACK - 0x2E0
        mu.mem_write(x29_base + 0x1D8, struct.pack("<I", kc))
        mu.mem_write(x29_base + 0x68, struct.pack("<I", KEY_NONE))
        mu.reg_write(A.UC_ARM64_REG_SP, x29_base)
        mu.reg_write(X(29), x29_base)
        mu.reg_write(X(19), 0x10012000)
        mu.reg_write(X(20), KEY_NONE)
        mu.reg_write(X(21), x29_base + 0x1D0)
        mu.reg_write(X(23), KEY_RAW - 8)
        mu.reg_write(X(25), 0)
        mu.reg_write(X(26), KEY_RAW)
        mu.reg_write(X(27), x29_base + 0x68)
        mu.reg_write(A.UC_ARM64_REG_LR, STOP)
        mu.emu_start(0x026D21E8, STOP, count=200_000)
        assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP
        buf_k = struct.unpack("<I", mu.mem_read(x29_base + 0x1D8, 4))[0]
        out_k = struct.unpack("<I", mu.mem_read(x29_base + 0x68, 4))[0]
        return buf_k, out_k

    # Regression check: stock 0x01907A28 would remap C1 -> 0x02070001 if not intercepted before 0x026D2200
    mu.mem_write(KEY_PKT, struct.pack("<I", TOGGLE_KEY_C1))
    mu.mem_write(KEY_OUT, struct.pack("<I", KEY_NONE))
    mu.mem_write(KEY_RAW, struct.pack("<I", TOGGLE_KEY_C1))
    call(ADDR_KEY_REMAP_FN, x0=0x10012058, x1=KEY_PKT, x2=KEY_OUT, x3=KEY_RAW)
    assert struct.unpack("<I", mu.mem_read(KEY_PKT, 4))[0] == 0x02070001

    # Movie manual: C1 press toggles OFF and suppresses both buf_key & out_key to KEY_NONE
    buf_k, out_k = run_key_dispatch(TOGGLE_KEY_C1)
    assert struct.unpack("<II", mu.mem_read(st + OFF_ENABLED, 8))[0] == 0
    assert buf_k == KEY_NONE and out_k == KEY_NONE
    buf_k, out_k = run_key_dispatch(TOGGLE_KEY_C1_OFF)
    assert buf_k == KEY_NONE and out_k == KEY_NONE

    # Stills mode: C1 passes straight through to 0x01907A28 custom remapper (0x02070001)
    mu.mem_write(G_SYSMODE, struct.pack("<I", 1))
    buf_k, _ = run_key_dispatch(TOGGLE_KEY_C1)
    assert buf_k == 0x02070001

    # Back to movie mode, C1 toggles ON -> 180 deg @ 23.98p -> 1/50
    mu.mem_write(G_SYSMODE, struct.pack("<I", 15))
    buf_k, out_k = run_key_dispatch(TOGGLE_KEY_C1)
    assert buf_k == KEY_NONE and out_k == KEY_NONE
    assert struct.unpack("<I", mu.mem_read(st + OFF_ENABLED, 4))[0] == 1
    assert get_cur_shutter() == (1, 50)
    log.append("PASS A1 state/C1/FPS: Movie/FileFormat/S&Q sync, attr fallback, pre-remap C1 toggle + stills remapper passthrough")

    # A2: Angle stepping (including w2=1 from execute_shutter_speed_step) + clamping + 3 LR bypasses
    for _ in range(30):
        call(ADDR_SET_SHUT_SEQ, x0=0x10013000, x1=1, x2=1)  # w2=1 must step angle too!
    assert struct.unpack("<I", mu.mem_read(st + OFF_ANGLE_IDX, 4))[0] == 18
    assert get_cur_shutter() == (1, 1600)
    for _ in range(30):
        call(ADDR_SET_SHUT_SEQ, x0=0x10013000, x1=0xFFFFFFFF, x2=0)
    assert struct.unpack("<I", mu.mem_read(st + OFF_ANGLE_IDX, 4))[0] == 0
    assert get_cur_shutter() == (1, 25)
    for _ in range(6):
        call(ADDR_SET_SHUT_SEQ, x0=0x10013000, x1=1, x2=1)
    assert struct.unpack("<I", mu.mem_read(st + OFF_ANGLE_IDX, 4))[0] == 6
    assert get_cur_shutter() == (1, 50)

    before_orig = len(events["set_shut_seq_orig"])
    for bp in (RET_BYPASS_MODE_SYNC, RET_BYPASS_ABS_A, RET_BYPASS_ABS_B):
        call(ADDR_SET_SHUT_SEQ, x0=0x10013000, x1=1, x2=0, lr=bp)
    assert len(events["set_shut_seq_orig"]) == before_orig + 3
    log.append("PASS A2 stepping/bypasses: w2=0/1 dial step 360..5.6 clamp, real BUILD_VALID_LIST quantization, 3 LR bypasses")

    # A3: Mode gating & lock-free guarantees
    for sm, ftv, exp in (
        (15, 0, 1), (16, 0, 1), (20, 0, 1), (21, 0, 1),
        (27, 1, 1), (28, 1, 1), (27, 0, 0), (28, 0, 0),
        (14, 0, 0), (1, 0, 0),
    ):
        mu.mem_write(G_SYSMODE, struct.pack("<I", sm))
        mu.mem_write(G_FLEX_TV, struct.pack("<I", ftv))
        assert call(labels["fn_is_movie_manual_tv_lockfree"]) == exp

    mu.mem_write(G_SYSMODE, struct.pack("<I", 15))
    mu.mem_write(G_FLEX_TV, struct.pack("<I", 0))
    locks_before = events["locks"]
    OSD_OBJ = 0x10014000
    mu.mem_write(OSD_OBJ, bytes(0x400))
    # hook_osd_format starts AFTER stp x29,x30 + str x21; push a 0x30 dummy frame
    mu.reg_write(A.UC_ARM64_REG_SP, STACK - 0x30)
    mu.mem_write(STACK - 0x30, struct.pack("<QQQQQ", 0, STOP, 0, 0, 0))
    mu.reg_write(X(19), OSD_OBJ)
    mu.reg_write(A.UC_ARM64_REG_PC, ADDR_OSD_FORMAT)
    mu.emu_start(ADDR_OSD_FORMAT, STOP, count=200_000)
    assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP
    assert events["locks"] == locks_before
    assert mu.mem_read(OSD_OBJ + 0x4B, 1)[0] == OSD_SENTINEL
    assert events["osd_set_str"][-1][1] == "180\u00b0"
    assert struct.unpack("<I", mu.mem_read(OSD_OBJ + 0x4C + 0x2D0, 4))[0] == 1

    # View MP OSD + LV1/2/3 + View MP update + MP desc/sync + FooterTouch
    VMP_X20 = 0x10015000
    VMP_X19 = VMP_X20 + 0x770
    mu.mem_write(VMP_X20, bytes(0x1000))
    mu.mem_write(VMP_X20 + 0x2C3, bytes([OSD_SENTINEL]))
    mu.mem_write(VMP_X20 + 0x294, struct.pack("<I", 100))
    call(ADDR_OSD_VIEW_MP, x19=VMP_X19, x20=VMP_X20)
    assert events.get("view_mp_join_w0") == OSD_RAW_STR_PAT
    assert struct.unpack("<I", mu.mem_read(VMP_X19 + 0x4C, 4))[0] == OSD_HALIGN_CENTER
    assert struct.unpack("<I", mu.mem_read(VMP_X19 + 0x20, 4))[0] == 94

    LV_FRM = 0x10017000
    mu.mem_write(LV_FRM + 0x83, bytes([OSD_SENTINEL]))
    call(ADDR_OSD_LV1, x29=LV_FRM)
    call(ADDR_OSD_LV2, x29=LV_FRM)
    call(ADDR_OSD_LV3, x29=LV_FRM)
    assert events.get("lv1_join_w0") == OSD_RAW_STR_PAT
    assert events.get("lv2_join_w0") == OSD_RAW_STR_PAT
    assert events.get("lv3_join_w0") == OSD_RAW_STR_PAT

    # FooterTouch standalone leaf formatter
    FTR_OBJ = 0x10018000
    FTR_VAL = 0x10018800
    mu.mem_write(FTR_OBJ, bytes(0x400))
    mu.mem_write(FTR_VAL, struct.pack("<II", 1, 50))
    call(ADDR_FOOTER_TOUCH_SHUTTER, x1=FTR_OBJ, x3=FTR_VAL)
    assert struct.unpack("<I", mu.mem_read(FTR_OBJ + 0x30, 4))[0] == OSD_RAW_STR_PAT
    assert struct.unpack("<I", mu.mem_read(FTR_OBJ + 0x58 + 0x2D0, 4))[0] == 1
    assert events["osd_set_str"][-1] == (FTR_OBJ + 0x58, "180\u00b0")

    # MP widget desc/sync mode override ([x0, #0x200] == 5 and [x0, #0x2c3] == 0x41)
    MP_W = 0x10019000
    mu.mem_write(MP_W, bytes(0x600))
    mu.mem_write(MP_W + 0x200, struct.pack("<I", 5))
    mu.mem_write(MP_W + 0x2C3, bytes([OSD_SENTINEL]))
    assert call(labels["hook_mp_get_mode"], x0=MP_W) == 3
    mu.mem_write(MP_W + 0x200, struct.pack("<I", 4))
    assert call(labels["hook_mp_get_mode"], x0=MP_W) == 1

    # View MP update hide vs draw
    mu.reg_write(A.UC_ARM64_REG_SP, STACK - 0x40)
    mu.mem_write(STACK - 0x40, struct.pack("<QQQQ", 0, STOP, MP_W, 0))
    mu.mem_write(MP_W + 0x2A4, bytes([1]))
    mu.mem_write(MP_W + 0x2B4, bytes([1]))
    mu.reg_write(X(19), MP_W)
    mu.reg_write(A.UC_ARM64_REG_PC, ADDR_VIEW_MP_UPDATE)
    mu.emu_start(ADDR_VIEW_MP_UPDATE, STOP, count=200_000)
    assert events["widget_set"][-1] == (MP_W + 0x5A0, 3)

    mu.reg_write(A.UC_ARM64_REG_SP, STACK - 0x40)
    mu.mem_write(STACK - 0x40, struct.pack("<QQQQ", 0, STOP, MP_W, 0))
    mu.mem_write(MP_W + 0x2B4, bytes([0]))
    mu.reg_write(X(19), MP_W)
    mu.reg_write(A.UC_ARM64_REG_PC, ADDR_VIEW_MP_UPDATE)
    mu.emu_start(ADDR_VIEW_MP_UPDATE, STOP, count=200_000)
    assert events["view_mp_update_draw"] == 1
    assert events["locks"] == events["unlocks"]
    log.append("PASS A3/A4 OSD & Flex gating: lock-free dual-plane 180° OSD, LV1-3, MP hide/mode=3, FooterTouch, balanced locks")

    # A5: Verify real shutter table quantization + all 19 "${v1}" OSD strings @ 25p, 50p, 23.98p, 59.94p
    assert OSD_RAW_STR_PAT == 0x0204E5F0  # "${v1}" (never 0x0204E484 "${v1}.${v2}")
    for ff_idx, fps_val, min_denom in ((7, 3, 25), (7, 1, 50), (7, 4, 25), (7, 0, 50)):
        set_movie_fps(ff_idx, fps_val)
        call(ADDR_SET_SHUT_SEQ, x0=0x10013000, x1=(-30) & 0xFFFFFFFF, x2=1)
        seen_osd = []
        for angle_idx in range(len(ANGLES_OSD)):
            assert struct.unpack("<I", mu.mem_read(st + OFF_ANGLE_IDX, 4))[0] == angle_idx
            n, d = get_cur_shutter()
            assert (n, d) in HW_SHUTTERS[1] and n == 1 and d >= min_denom
            mu.mem_write(OSD_OBJ, bytes(0x400))
            mu.reg_write(A.UC_ARM64_REG_SP, STACK - 0x30)
            mu.mem_write(STACK - 0x30, struct.pack("<QQQQQ", 0, STOP, 0, 0, 0))
            mu.reg_write(X(19), OSD_OBJ)
            mu.reg_write(A.UC_ARM64_REG_PC, ADDR_OSD_FORMAT)
            mu.emu_start(ADDR_OSD_FORMAT, STOP, count=200_000)
            assert mu.mem_read(OSD_OBJ + 0x4B, 1)[0] == OSD_SENTINEL
            seen_osd.append(events["osd_set_str"][-1][1])
            call(ADDR_FOOTER_TOUCH_SHUTTER, x1=FTR_OBJ, x3=FTR_VAL)
            assert struct.unpack("<I", mu.mem_read(FTR_OBJ + 0x30, 4))[0] == 0x0204E5F0
            assert events["osd_set_str"][-1][1] == ANGLES_OSD[angle_idx]
            call(ADDR_SET_SHUT_SEQ, x0=0x10013000, x1=1, x2=1)
        assert seen_osd == ANGLES_OSD
    log.append("PASS A5 19-angle full sweep @ 25p/50p/23.98p/59.94p + pure ${v1} OSD check")


def run_pb_so(so_path: Path, app_mem: bytearray, fail_write=None):
    raw = so_path.read_bytes()
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phnum = struct.unpack_from("<H", raw, 56)[0]
    dyn = next(struct.unpack_from("<IIQQQQQQ", raw, e_phoff + i * 56) for i in range(e_phnum)
               if struct.unpack_from("<I", raw, e_phoff + i * 56)[0] == 2)
    dt = {}
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", raw, o)
        if t == 0:
            break
        dt.setdefault(t, v)
    assert 1 not in dt

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    APP, LIB, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x40000000
    mu.mem_map(APP, APPFW_MAPPED)
    mu.mem_write(APP, bytes(app_mem))
    mu.mem_map(LIB, 0x200000)
    for i in range(e_phnum):
        pt, _, po, pv, _, pf, pm, _ = struct.unpack_from("<IIQQQQQQ", raw, e_phoff + i * 56)
        if pt == 1:
            mu.mem_write(LIB + pv, raw[po:po + pf] + bytes(pm - pf))
    for off in range(dt[7], dt[7] + dt[8], dt[9]):
        r_off, r_inf, r_add = struct.unpack_from("<QQq", raw, off)
        if (r_inf & 0xFFFFFFFF) == 0x403:
            mu.mem_write(LIB + r_off, struct.pack("<Q", LIB + r_add))
    ctor = struct.unpack_from("<Q", mu.mem_read(LIB + dt[25], 8), 0)[0]
    mu.mem_map(STACK, 0x100000)
    mu.mem_map(STOP, 0x1000)

    maps_txt = f"{APP:08x}-{APP + APPFW_MAPPED:08x} r-xp 00000000 00:00 1 /system/lib/appFw.so\n".encode()
    st = {"n": 3, "files": {}, "out": bytearray(), "writes": []}

    def cstr(p: int) -> str:
        b = bytearray()
        while len(b) < 256:
            c = bytes(mu.mem_read(p + len(b), 1))
            if c == b"\0":
                return b.decode()
            b += c
        raise ValueError

    def svc(uc, _i, _u):
        nr = uc.reg_read(X(8))
        a = [uc.reg_read(X(k)) for k in range(6)]
        if nr == 56:
            p = cstr(a[1])
            fd = st["n"]
            st["n"] += 1
            if p == "/proc/self/maps":
                st["files"][fd] = [p, 0, maps_txt]
                ret = fd
            elif p in ("/proc/self/mem", "/tmp_wbshd/readcheck_result.txt"):
                st["files"][fd] = [p, 0, None]
                ret = fd
            else:
                st["n"] -= 1
                ret = -2
        elif nr == 57:
            assert st["files"].pop(a[0], None) is not None
            ret = 0
        elif nr == 63:
            f = st["files"][a[0]]
            chunk = f[2][f[1]:f[1] + a[2]]
            f[1] += len(chunk)
            uc.mem_write(a[1], chunk)
            ret = len(chunk)
        elif nr == 64:
            assert st["files"][a[0]][0] == "/tmp_wbshd/readcheck_result.txt"
            st["out"] += bytes(uc.mem_read(a[1], a[2]))
            ret = a[2]
        elif nr == 67:
            assert st["files"][a[0]][0] == "/proc/self/mem" and APP <= a[3] and a[3] + a[2] <= APP + APPFW_MAPPED
            uc.mem_write(a[1], bytes(app_mem[a[3] - APP:a[3] - APP + a[2]]))
            ret = a[2]
        elif nr == 68:
            assert st["files"][a[0]][0] == "/proc/self/mem" and APP <= a[3] and a[3] + a[2] <= APP + APPFW_MAPPED
            st["writes"].append(a[3] - APP)
            if fail_write is not None and len(st["writes"]) == fail_write:
                ret = -5
            else:
                data = bytes(uc.mem_read(a[1], a[2]))
                uc.mem_write(a[3], data)
                app_mem[a[3] - APP:a[3] - APP + a[2]] = data
                ret = a[2]
        elif nr in (61, 175):
            ret = 0
        else:
            raise AssertionError(f"unhandled syscall {nr}")
        uc.reg_write(X(0), ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, svc)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.emu_start(ctor, STOP, count=200_000_000)
    assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP and not st["files"]
    return st["out"].decode(), st["writes"]


def emu_libs(z: bytes, sites, built: Dict[int, Tuple[Path, str, int]], log: List[str]):
    u36, u37, u38 = built[36][0], built[37][0], built[38][0]
    write_offs = [v for v, _, k, _, _ in sites if k == 1]

    mem = bytearray(z[:APPFW_MAPPED])
    rep, w = run_pb_so(u36, mem)
    assert "verdict: READY:" in rep and not w and mem == z[:APPFW_MAPPED], rep
    rep, w = run_pb_so(u37, mem)
    assert "DONE" in rep and w == write_offs, (rep, len(w))
    assert all(off >= 0x0199D000 for off in w[-14:]) and all(RX_CAVE_BASE <= off < RX_CAVE_LIMIT for off in w[:-14])
    applied_snap = bytes(mem)
    rep, w = run_pb_so(u37, mem)
    assert "NOTHING TO DO" in rep and not w and mem == applied_snap, rep
    rep, w = run_pb_so(u38, mem)
    assert "DONE" in rep and w == write_offs[::-1] and mem == z[:APPFW_MAPPED], rep
    rep, w = run_pb_so(u38, mem)
    assert "NOTHING TO DO" in rep and not w, rep
    log.append(f"PASS B1 levels 36/37/38 lifecycle: check 0 writes, apply {len(write_offs)} sites (cave first, 14 hooks last), re-apply no-op, putback reverse bit-exact")

    for what, at in (
        ("ELF guard", 0x04),
        ("cave byte", RX_CAVE_BASE + 0x40),
        ("hook byte (osd_format)", ADDR_OSD_FORMAT),
        ("hook byte (mp_desc)", ADDR_MP_DESC_MODE_BL),
    ):
        bad = bytearray(z[:APPFW_MAPPED])
        bad[at] ^= 1
        snap = bytes(bad)
        rep, w = run_pb_so(u37, bad)
        assert "nothing is written" in rep and not w and bad == snap, (what, rep)
    log.append("PASS B2 refusals: 4 corrupted guard/cave/hook cases refused with 0 writes")

    n_tot = len(write_offs)
    for tag, so, start_img in (("apply", u37, z[:APPFW_MAPPED]), ("putback", u38, applied_snap)):
        for pos in (1, 10, n_tot - 14, n_tot - 13, n_tot):
            m = bytearray(start_img)
            rep, _ = run_pb_so(so, m, fail_write=pos)
            assert "NOT DONE" in rep and m == start_img, (tag, pos, rep)
    log.append("PASS B3 rollback: pwrite failures across cave & hooks roll back bit-exact (apply & putback)")


def main():
    verify_only = "--verify-only" in sys.argv
    app_path = resolve_appfw()
    z = app_path.read_bytes()
    assert hashlib.sha256(z).hexdigest() == A6700_SHA256, f"appFw.so SHA-256 mismatch: {app_path}"
    cave_new, labels, hook_specs, sites, design, hdr_text = build_artifacts(z)

    hdr_path = HELPER / f"expected_pb_{NAME}.h"
    if not verify_only:
        hdr_path.write_bytes(hdr_text.encode("ascii"))
        (HERE / f"expected_pb_{NAME}.h").write_bytes(hdr_text.encode("ascii"))
        jtxt = (json.dumps(design, indent=2) + "\n").encode("utf8")
        (HERE / f"{NAME}.json").write_bytes(jtxt)
        (DESIGNS / f"{NAME}.json").write_bytes(jtxt)
        built = compile_libs(hdr_path)
        for lv, (p, sha, sz) in built.items():
            print(f"BUILT {p.name} (level {lv}): {sz} bytes, sha256={sha}")
    else:
        assert hdr_path.exists()
        built = {
            lv: (HELPER_A6700 / f"libJit_a6700_shutterangle3_{lv}.so", "", 0)
            for lv in (36, 37, 38)
        }

    log = [f"=== Emulation of {NAME} (libJit_a6700_shutterangle3_36/37/38.so, OFFLINE-EMULATED ONLY) ==="]
    emu_logic(z, cave_new, labels, hook_specs, log)
    emu_libs(z, sites, built, log)
    log.append("ALL PASS")
    out = "\n".join(log) + "\n"
    print(out, end="")
    if not verify_only:
        (HERE / "emulation_result_shutter3_a6700.txt").write_bytes(out.encode("utf8"))


if __name__ == "__main__":
    main()
