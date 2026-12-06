"""Build and Unicorn-emulate the xml3x2_a6700_v1 libraries for Sony ILCE-6700 2.00:
  libJit_a6700_xml19.so  level 19 (X19): apply (cave @ 0x645b8 FIRST, L2-lvl-avc @ 0x1ebdb0 SECOND, hook @ 0x21b5ac LAST)
  libJit_a6700_xml20.so  level 20 (X20): putback (hook @ 0x21b5ac FIRST, L2-lvl-avc @ 0x1ebdb0 SECOND, cave @ 0x645b8 LAST)

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"

NAME = "xml3x2_a6700_v1"
LIBMPR_SHA256 = "95756ae25a7ca0fbf226918cba37409e0b8c619d28fba8a11e3c73c4800eb99d"
LOAD0 = 0x291484

# 4 consecutive R_AARCH64_ABS64 records in .rela.dyn (0x4b178 + 4312*24 = 0x645b8)
CAVE = 0x645B8
CAVE_RECS = 4
CAVE_WINDOW = CAVE_RECS * 24  # 96 B (0x645b8..0x64618); cave uses 84 B (0x645b8..0x6460c)
HOOK_NRT = 0x21B5AC
HOOK_NRT_RET = 0x21B5C4
SITE_LVL_AVC = 0x1EBDB0
COMB_ROW0 = 0x27E594

X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")
W = lambda n: getattr(A, f"UC_ARM64_REG_W{n}")


def find_libmpr(cli_path=None):
    cands = []
    if cli_path:
        cands.append(Path(cli_path))
    if os.environ.get("A6700_LIBMPR"):
        cands.append(Path(os.environ["A6700_LIBMPR"]))
    if os.environ.get("A6700_FW_DIR"):
        fw = Path(os.environ["A6700_FW_DIR"])
        cands.extend([fw / "libmpr.so", fw / "nflasha15/lib/libmpr.so", fw / "nflasha15_unpacked/lib/libmpr.so"])
    cands.append(Path.home() / ".paradev/a6700fw/out/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so")
    for p in cands:
        if p.is_file():
            return p
    raise FileNotFoundError("Set A6700_LIBMPR or pass path to A6700 2.00 libmpr.so")


def hx(b: bytes) -> str:
    return ", ".join("0x%02x" % x for x in b)


def enc_b(pc: int, target: int) -> bytes:
    delta = target - pc
    assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27)
    return struct.pack("<I", 0x14000000 | ((delta >> 2) & 0x03FFFFFF))


def enc_bcond(pc: int, target: int, cond: int) -> bytes:
    delta = target - pc
    assert delta % 4 == 0 and -(1 << 20) <= delta < (1 << 20)
    return struct.pack("<I", 0x54000000 | (((delta >> 2) & 0x7FFFF) << 5) | (cond & 0xF))


def enc_adrp(pc: int, page: int, rd: int) -> bytes:
    assert (page & 0xFFF) == 0
    diff = (page - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= diff < (1 << 20)
    return struct.pack("<I", 0x90000000 | ((diff & 3) << 29) | (((diff >> 2) & 0x7FFFF) << 5) | (rd & 0x1F))


def build_cave(cave_va: int = CAVE) -> tuple[bytes, bytes]:
    done = cave_va + 16 * 4
    insns = [
        bytes.fromhex("80be4079"),                                # ldrh w0, [x20, #0x5e]
        struct.pack("<I", 0x52800029),                            # mov w9, #1
        struct.pack("<I", 0x7121C01F),                            # cmp w0, #0x870 (2160)
        enc_bcond(cave_va + 0x0C, done, 1),                       # b.ne done
        struct.pack("<I", 0x7940BA88),                            # ldrh w8, [x20, #0x5c]
        struct.pack("<I", 0x713C011F),                            # cmp w8, #0xf00 (3840)
        enc_bcond(cave_va + 0x18, done, 1),                       # b.ne done
        enc_adrp(cave_va + 0x1C, COMB_ROW0 & ~0xFFF, 10),         # adrp x10, #0x27e000
        struct.pack("<I", 0xB9400000 | (((COMB_ROW0 & 0xFFF) // 4) << 10) | (10 << 5) | 8),  # ldr w8, [x10, #0x594]
        struct.pack("<I", 0x53107D0A),                            # lsr w10, w8, #16 (live_h)
        struct.pack("<I", 0x7121C15F),                            # cmp w10, #0x870 (2160)
        enc_bcond(cave_va + 0x2C, done, 9),                       # b.ls done
        struct.pack("<I", 0x53003D08),                            # uxth w8, w8 (live_w)
        struct.pack("<I", 0xB90073A8),                            # str w8, [x29, #0x70]
        struct.pack("<I", 0x2A0A03E0),                            # mov w0, w10
        struct.pack("<I", 0x52800009),                            # mov w9, #0 (b_aspectValid = 0)
        # done:
        bytes.fromhex("bf030239"),                                # strb wzr, [x29, #0x80]
        bytes.fromhex("a07700b9"),                                # str w0, [x29, #0x74]
        bytes.fromhex("bfa30239"),                                # strb wzr, [x29, #0xa8]
        struct.pack("<I", 0x3901E3A9),                            # strb w9, [x29, #0x78]
        enc_b(cave_va + 0x50, HOOK_NRT_RET),                      # b 0x21b5c4
    ]
    cave = b"".join(insns)
    assert len(cave) == 84 and len(cave) <= CAVE_WINDOW
    hook = enc_b(HOOK_NRT, cave_va)
    return cave, hook


def verify_rela_and_disasm(mpr: bytes, mpr_path: Path, cave: bytes):
    with open(mpr_path, "rb") as f:
        ef = ELFFile(f)
        sec = ef.get_section_by_name(".rela.dyn")
        sh_off, sh_sz = sec["sh_offset"], sec["sh_size"]
    assert sh_off <= CAVE and CAVE + CAVE_WINDOW <= sh_off + sh_sz
    assert (CAVE - sh_off) % 24 == 0 and CAVE_WINDOW % 24 == 0
    for k in range(CAVE_RECS):
        off, info, add = struct.unpack_from("<QQq", mpr, CAVE + 24 * k)
        assert (info & 0xFFFFFFFF) == 0x101 and add == 0, f"not ABS64 at rec {k}"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    dis = list(md.disasm(cave, CAVE))
    assert len(dis) == 21
    assert dis[0].mnemonic == "ldrh" and dis[-1].mnemonic == "b" and dis[-1].op_str == f"#{HOOK_NRT_RET:#x}"
    for d in dis:
        assert d.mnemonic not in ("bl", "blr", "br", "ret", "svc", "msr", "mrs", "stp", "ldp")
        if d.mnemonic not in ("str", "strb", "b", "b.ne", "b.ls", "cmp"):
            dst = d.op_str.split(",")[0].strip()
            assert dst in ("w0", "w8", "w9", "w10", "x8", "x9", "x10"), f"unexpected reg write: {d.mnemonic} {d.op_str}"


def gen_header_and_json(mpr: bytes, mpr_path: Path, out_dir: Path):
    cave, hook_nrt = build_cave(CAVE)
    verify_rela_and_disasm(mpr, mpr_path, cave)

    assert mpr[SITE_LVL_AVC:SITE_LVL_AVC + 4] == bytes.fromhex("20040054")
    assert mpr[HOOK_NRT:HOOK_NRT + 4] == bytes.fromhex("80be4079")
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    replayed = [f"{i.mnemonic} {i.op_str}" for i in md.disasm(mpr[HOOK_NRT:HOOK_NRT_RET], HOOK_NRT)]
    assert replayed == [
        "ldrh w0, [x20, #0x5e]",
        "strb wzr, [x29, #0x80]",
        "str w0, [x29, #0x74]",
        "mov w0, #1",
        "strb wzr, [x29, #0xa8]",
        "strb w0, [x29, #0x78]",
    ], f"unexpected NrtMetaWrapper::Init instructions: {replayed}"

    guards = [
        (CAVE - 16, 16, mpr[CAVE - 16:CAVE]),
        (CAVE + CAVE_WINDOW, 16, mpr[CAVE + CAVE_WINDOW:CAVE + CAVE_WINDOW + 16]),
        (SITE_LVL_AVC - 16, 16, mpr[SITE_LVL_AVC - 16:SITE_LVL_AVC]),
        (SITE_LVL_AVC + 4, 16, mpr[SITE_LVL_AVC + 4:SITE_LVL_AVC + 20]),
        (HOOK_NRT - 16, 16, mpr[HOOK_NRT - 16:HOOK_NRT]),
        (HOOK_NRT + 4, 16, mpr[HOOK_NRT + 4:HOOK_NRT + 20]),
    ]

    sites = []
    patches = []
    for o in range(0, len(cave), 16):
        n = min(16, len(cave) - o)
        s = mpr[CAVE + o:CAVE + o + n]
        c = cave[o:o + n]
        sites.append((CAVE + o, n, s, c))
        patches.append(dict(binary="libmpr.so", kind="X-cave", file_off=hex(CAVE + o), va=hex(CAVE + o),
                            old=s.hex(), new=c.hex(), code=True, note="scoped NRT XML cave chunk (.rela.dyn)"))

    lvl_old, lvl_new = bytes.fromhex("20040054"), bytes.fromhex("22040054")
    sites.append((SITE_LVL_AVC, 4, lvl_old, lvl_new))
    patches.append(dict(binary="libmpr.so", kind="L2-lvl-avc", file_off=hex(SITE_LVL_AVC), va=hex(SITE_LVL_AVC),
                        old=lvl_old.hex(), new=lvl_new.hex(), code=True, note="Long-GOP AVC level b.eq -> b.hs (h >= 2160)"))

    nrt_old = mpr[HOOK_NRT:HOOK_NRT + 4]
    sites.append((HOOK_NRT, 4, nrt_old, hook_nrt))
    patches.append(dict(binary="libmpr.so", kind="X-hook", file_off=hex(HOOK_NRT), va=hex(HOOK_NRT),
                        old=nrt_old.hex(), new=hook_nrt.hex(), code=True, note="NrtMetaWrapper::Init hook -> cave 0x645b8 (COMMIT LAST)"))

    for gv, gn, _ in guards:
        for sv, sn, _, _ in sites:
            assert not (gv < sv + sn and sv < gv + gn), f"guard {gv:#x} overlaps site {sv:#x}"

    h = [
        f"/* Generated by build_xml3x2.py {NAME}, verified against libmpr.so {LIBMPR_SHA256[:16]}... (ILCE-6700 2.00). */",
        "/* OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE. */",
        f'#define XML_DESIGN "{NAME}"',
        f"static const u8 xml_elf[64] = {{ {hx(mpr[:64])} }};",
        "struct xml_guard { u64 va; u32 len; u8 bytes[16]; };",
        "static const struct xml_guard xml_guards[] = {",
    ]
    h += [f"    {{ 0x{gv:x}, {gn}, {{ {hx(gb)} }} }}," for gv, gn, gb in guards]
    h += [
        "};",
        "struct xml_site { u64 va; u32 len; u8 stock[16]; u8 changed[16]; };",
        "static const struct xml_site xml_sites[] = {",
    ]
    h += [f"    {{ 0x{sv:x}, {sn}, {{ {hx(ss)} }}, {{ {hx(sc)} }} }}," for sv, sn, ss, sc in sites]
    h += ["};"]
    (out_dir / f"expected_{NAME}.h").write_text("\n".join(h) + "\n", encoding="ascii")

    des = dict(
        design=NAME,
        build="a6700_200",
        camera="ILCE-6700, firmware 2.00",
        status="OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        title="Scoped 3:2 XML sidecar + Long-GOP XAVC S AVC level polish for open gate",
        artifact_sha256={"libmpr.so": LIBMPR_SHA256},
        window=[hex(CAVE), hex(CAVE + CAVE_WINDOW)],
        hooks=[hex(HOOK_NRT)],
        patches=patches,
        not_checked=["on a camera"],
    )
    (out_dir / f"{NAME}.json").write_text(json.dumps(des, indent=1) + "\n", encoding="utf-8")
    return guards, sites


def compile_libs(inc_dir: Path, out_dir: Path):
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for key, fname, lvl in (("X19", "libJit_a6700_xml19.so", 19), ("X20", "libJit_a6700_xml20.so", 20)):
        so = out_dir / fname
        subprocess.run(
            base_flags + [f"-DLEVEL={lvl}", "-I", str(inc_dir), str(HERE / "a6700_xml3x2.c"), "-o", str(so)],
            check=True, cwd=HERE, capture_output=True,
        )
        built[key] = so
    return built


def run_xml_elf(so_path: Path, lib_mem: bytearray, fail_write_no=None):
    """Run compiled X19/X20 ELF in Unicorn ARM64 against an in-memory libmpr.so mapping."""
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, LIB_LO, STACK, STOP = 0x10000000, 0x7000000000, 0x40000000, 0x50000000
    LIB_END = LIB_LO + ((LOAD0 + 0xFFF) & ~0xFFF)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    assert not needed, f"expected DT_NEEDED == [], got {needed}"
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert (info & 0xFFFFFFFF) == 1027
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))

    maps_text = (
        f"{LIB_LO:x}-{LIB_END:x} r-xp 00000000 00:01 100 /usr/lib/libmpr.so\n"
        f"{LIB_LO + 0x2a1000:x}-{LIB_LO + 0x319000:x} rw-p 00291000 00:01 100 /usr/lib/libmpr.so\n"
    ).encode()
    st = {"out": bytearray(), "writes": [], "fds": {}, "n_writes": 0, "pm_flags": None}

    def svc(uc, _i, _):
        nr = uc.reg_read(X(8))
        a = [uc.reg_read(X(i)) for i in range(6)]
        if nr == 56:
            raw = uc.mem_read(a[1], 128)
            path = raw[:raw.index(0)].decode()
            if path.endswith("readcheck_result.txt"):
                r = 3
            elif path == "/proc/self/maps":
                r = 5
                st["fds"][5] = [maps_text, 0]
            elif path == "/proc/self/mem":
                st["pm_flags"] = a[2]
                r = 6
            else:
                r = -2
        elif nr == 63:
            if a[0] in st["fds"]:
                buf, pos = st["fds"][a[0]]
                chunk = buf[pos:pos + a[2]]
                if chunk:
                    uc.mem_write(a[1], chunk)
                st["fds"][a[0]][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a[0] == 3:
                st["out"].extend(uc.mem_read(a[1], a[2]))
            r = a[2]
        elif nr == 67:
            assert a[0] == 6
            at, n = a[3], a[2]
            assert LIB_LO <= at and at + n <= LIB_LO + len(lib_mem), f"OOB pread {at:#x}"
            uc.mem_write(a[1], bytes(lib_mem[at - LIB_LO:at - LIB_LO + n]))
            r = n
        elif nr == 68:
            assert a[0] == 6 and (st["pm_flags"] & 3) != 0
            at, n = a[3], a[2]
            assert LIB_LO <= at and at + n <= LIB_LO + len(lib_mem), f"OOB pwrite {at:#x}"
            data = bytes(uc.mem_read(a[1], n))
            st["n_writes"] += 1
            st["writes"].append((at - LIB_LO, n))
            if fail_write_no is not None and st["n_writes"] == fail_write_no:
                r = n
            else:
                lib_mem[at - LIB_LO:at - LIB_LO + n] = data
                r = n
        elif nr == 57:
            st["fds"].pop(a[0], None)
            r = 0
        elif nr in (61, 78, 160, 172, 173, 174, 175, 176, 177):
            r = 0 if nr != 172 else 100
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, svc)
    ctor = struct.unpack("<Q", mu.mem_read(SOB + tags[25], 8))[0]
    assert tags[27] == 8
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.emu_start(ctor, STOP)
    return st["out"].decode(), st


def emulate_patched_libmpr_behaviour(lib_img: bytes):
    """Run Unicorn ARM64 directly on the patched libmpr.so for NrtMetaWrapper::Init + CalcCodecLevel."""
    def run_nrt(img: bytes, rec_w: int, rec_h: int):
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.mem_map(0, 0x292000)
        mu.mem_write(0, img[:LOAD0])
        mu.mem_map(0x500000, 0x20000)
        x20, x29, x22 = 0x501000, 0x502000, 0x504000
        mu.mem_write(x20 + 0x5C, struct.pack("<HH", rec_w, rec_h))
        mu.mem_write(x20 + 0x48, struct.pack("<I", 9))
        mu.mem_write(x22, struct.pack("<QQ", 0, 0xCAFEBABE))
        mu.mem_write(x29 + 0x70, b"\xaa" * 0x40)
        mu.reg_write(X(20), x20)
        mu.reg_write(X(29), x29)
        mu.reg_write(X(22), x22)
        for r, v in ((2, 0x2222), (3, 0x3333)):
            mu.reg_write(X(r), v)
        mu.emu_start(0x21B59C, 0x21B5D4)
        assert mu.reg_read(X(0)) == 0xCAFEBABE
        assert mu.reg_read(W(1)) == 0xFFFFFFFF
        assert mu.reg_read(X(22)) == x22
        for r, v in ((2, 0x2222), (3, 0x3333)):
            assert mu.reg_read(X(r)) == v
        pix, vline = struct.unpack("<II", mu.mem_read(x29 + 0x70, 8))
        asp_valid = mu.mem_read(x29 + 0x78, 1)[0]
        return pix, vline, asp_valid

    for label, live_w, live_h in (("stock", 3840, 2160), ("ogfile2560", 3840, 2560), ("ogfile4224", 4224, 2816)):
        img = bytearray(lib_img)
        struct.pack_into("<HH", img, COMB_ROW0, live_w, live_h)
        for rw, rh in ((1280, 720), (1920, 1080), (3840, 2160), (4096, 2160), (7680, 4320)):
            pix, vline, asp = run_nrt(bytes(img), rw, rh)
            if (rw, rh) == (3840, 2160) and live_h > 2160:
                assert (pix, vline, asp) == (live_w, live_h, 0), f"{label} ({rw}x{rh}): got {(pix, vline, asp)}"
            else:
                assert (pix, vline, asp) == (rw, rh, 1), f"{label} ({rw}x{rh}): got {(pix, vline, asp)}"

    fps_map = [
        (0x0017F9DC, 0x33),  # 23.976p -> L5.1
        (0x00190000, 0x33),  # 25p     -> L5.1
        (0x001DF853, 0x33),  # 29.97p  -> L5.1
        (0x00320000, 0x34),  # 50p     -> L5.2
        (0x003BF0A6, 0x34),  # 59.94p  -> L5.2
        (0x00640000, 0x3C),  # 100p    -> L6.0
        (0x0077E14F, 0x3C),  # 119.88p -> L6.0
    ]
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0, 0x292000)
    mu.mem_write(0, lib_img[:LOAD0])
    mu.mem_map(0x500000, 0x20000)
    STOP = 0x51FF00
    for h in (2160, 2560, 2816):
        for fps, want_lvl in fps_map:
            x1 = 0x503000
            mu.mem_write(x1, b"\x00" * 0x80)
            mu.mem_write(x1 + 0x0C, struct.pack("<I", int.from_bytes(b"avc1", "big")))
            mu.mem_write(x1 + 0x10, struct.pack("<I", 100000))
            mu.mem_write(x1 + 0x20, struct.pack("<I", fps))
            mu.mem_write(x1 + 0x28, struct.pack("<HH", h, 3840 if h != 2816 else 4224))
            mu.mem_write(x1 + 0x34, struct.pack("<I", 0))
            mu.reg_write(X(0), 0x504000)
            mu.reg_write(X(1), x1)
            mu.reg_write(A.UC_ARM64_REG_SP, 0x51F000)
            mu.reg_write(A.UC_ARM64_REG_LR, STOP)
            mu.emu_start(0x1EBD74, STOP)
            got_lvl = mu.reg_read(W(0))
            assert got_lvl == want_lvl, f"AVC h={h} fps={fps:#x}: got {got_lvl:#x} != {want_lvl:#x}"


def emulate_all(mpr: bytes, built: dict, guards, sites):
    stock = bytearray(mpr[:LOAD0])
    lines = []

    # 1. Apply (X19) -> cave FIRST, L2-lvl-avc SECOND, hook 0x21b5ac LAST
    mem = bytearray(stock)
    out, st = run_xml_elf(built["X19"], mem)
    assert out.startswith("readcheck 1 level 19\n"), out
    assert "DONE: every site holds the target bytes (apply)" in out, out
    assert len(st["writes"]) == len(sites)
    assert st["writes"][-1] == (HOOK_NRT, 4), f"hook must be committed LAST! got {st['writes']}"
    assert st["writes"][-2] == (SITE_LVL_AVC, 4)
    lines.append(f"[1/6] X19 apply: {len(sites)} sites written (cave -> 0x1ebdb0 -> hook 0x21b5ac LAST)")

    # 2. Live ARM64 execution of NrtMetaWrapper::Init (15 modes) + CalcCodecLevel (21 cases)
    emulate_patched_libmpr_behaviour(bytes(mem))
    lines.append("[2/6] Unicorn ARM64 NrtMetaWrapper::Init (15 modes) & CalcCodecLevel (21 cases) PASS")

    # 3. Idempotency: re-running X19 writes 0 bytes
    out, st = run_xml_elf(built["X19"], mem)
    assert "NOTHING TO DO" in out and len(st["writes"]) == 0, out
    lines.append("[3/6] idempotency: re-running X19 writes 0 bytes")

    # 4. Putback (X20) -> restores hook 0x21b5ac FIRST, L2-lvl-avc SECOND, cave LAST -> bit-exact stock!
    applied_snap = bytes(mem)
    out, st = run_xml_elf(built["X20"], mem)
    assert out.startswith("readcheck 1 level 20\n"), out
    assert "DONE: every site holds the target bytes (put back)" in out, out
    assert st["writes"][0] == (HOOK_NRT, 4), f"hook must be restored FIRST! got {st['writes']}"
    assert st["writes"][1] == (SITE_LVL_AVC, 4)
    assert bytes(mem) == mpr[:LOAD0], "putback did not restore bit-exact stock libmpr.so!"
    lines.append("[4/6] X20 putback: hook 0x21b5ac restored FIRST, bit-exact stock restored")

    # 5. Guard-flip & site-flip refusals across X19 and X20 (0 writes)
    refusals = 0
    for key, base_img in (("X19", bytes(stock)), ("X20", applied_snap)):
        for gv, gn, _ in guards:
            for off in (0, gn // 2, gn - 1):
                bad = bytearray(base_img)
                bad[gv + off] ^= 0x01
                snap = bytes(bad)
                o, s = run_xml_elf(built[key], bad)
                assert len(s["writes"]) == 0 and bytes(bad) == snap and "nothing is written" in o
                refusals += 1
        for sv, sn, _, _ in sites:
            bad = bytearray(base_img)
            bad[sv] ^= 0xFF
            snap = bytes(bad)
            o, s = run_xml_elf(built[key], bad)
            assert len(s["writes"]) == 0 and bytes(bad) == snap and "nothing is written" in o
            refusals += 1
    lines.append(f"[5/6] guard/site refusals: {refusals}/{refusals} refused with 0 writes")

    # 6. Readback-failure rollbacks across X19 and X20
    rollbacks = 0
    for key, base_img in (("X19", bytes(stock)), ("X20", applied_snap)):
        for k in range(1, len(sites) + 1):
            bad = bytearray(base_img)
            o, _ = run_xml_elf(built[key], bad, fail_write_no=k)
            assert bytes(bad) == base_img, f"{key} rollback at write {k} failed!"
            assert "NOT DONE:" in o or "put back" in o, o
            rollbacks += 1
    lines.append(f"[6/6] readback-failure rollbacks: {rollbacks}/{rollbacks} restored bit-exact")
    return lines


def main():
    mpr_path = find_libmpr(sys.argv[1] if len(sys.argv) > 1 else None)
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else CT6 / "helper_a6700"
    out_dir.mkdir(parents=True, exist_ok=True)

    mpr = mpr_path.read_bytes()
    assert hashlib.sha256(mpr).hexdigest() == LIBMPR_SHA256
    guards, sites = gen_header_and_json(mpr, mpr_path, HERE)
    built = compile_libs(HERE, out_dir)
    lines = emulate_all(mpr, built, guards, sites)

    rep = [
        f"{NAME} (OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE)",
        f"CAVE: {CAVE:#x}..{CAVE + CAVE_WINDOW:#x} (84 B used / {CAVE_WINDOW} B window), COMB_ROW0: {COMB_ROW0:#x}, AVC: {SITE_LVL_AVC:#x}, HOOK: {HOOK_NRT:#x}",
    ] + ["  " + ln for ln in lines]
    for k, p in sorted(built.items()):
        rep.append(f"  {k}  {p.name}  {p.stat().st_size:6d} B  sha256={hashlib.sha256(p.read_bytes()).hexdigest()}")
    rep.append("6 checks passed, 0 failed")
    text = "\n".join(rep) + "\n"
    (HERE / "emulation_result_xml3x2.txt").write_text(text, encoding="utf8")
    print(text, end="")


if __name__ == "__main__":
    main()
