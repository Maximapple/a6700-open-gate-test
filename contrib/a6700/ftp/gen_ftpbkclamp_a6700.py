"""Generate ftpbkclamp_a6700_v1.json and expected_pb_ftpbkclamp_a6700_v1.h (ILCE-6700 (A6700), firmware 2.00).

  python gen_ftpbkclamp_a6700.py APPFW OUT_DIR

Clamps flash Backup_write of BKID_APP_SETTING_FTP_FUNCTION (0x02cf03e0) and
BKID_APP_SETTING_AUTO_FTP_TRANSFER (0x02cf03e8) from 0x00 (ON) to 0x01 (OFF),
keeping FTP ON strictly RAM-only so even a hard battery pull boots cleanly into
stock firmware with zero stuck orange FTP! icon.

Composes with bkclamp3 (PR #40) with zero overlapping write bytes and zero bytes
of writable BSS RAM used (uses a read-only CONST_OFF constant inside the dead
.rela.dyn cave at 0x1753000..0x1753060).
STRICT LIFO ORDERING REQUIRED with bkclamp3: bkclamp3's read-only kind=0 guard
at 0x31ec788..0x31ec798 expects stock bytes at 0x31ec78c (which ftpbkclamp hooks),
while ftpbkclamp's guards do not cover any bkclamp3 write. Apply bkclamp3 FIRST,
then ftpbkclamp; put back ftpbkclamp FIRST, then bkclamp3.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

ZV_SHA = "e65fd595052be5d0e98ce8000dfcb94f90a2f8309de70ef140375052009b0ef3"
WRAPPER = 0x356EED0
WRAPPER_CALLERS = (0x31EC3D0, 0x31EC78C, 0x31ECFA8)
THREAD_STP = 0x356EE4C   # stp x4, x5, [x29, #0x30] inside Backup thread 0x34791bc
BKID_FTP_FUNC = 0x02CF03E0
BKID_AUTO_FTP = 0x02CF03E8


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def hx(b):
    return ", ".join("0x%02x" % x for x in b)


def b_imm(pc, to):
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x14000000 | (d & 0x3FFFFFF)


def bl_imm(pc, to):
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x94000000 | (d & 0x3FFFFFF)


def bcond(pc, to, cond):
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x54000000 | ((d & 0x7FFFF) << 5) | cond


def cbz_x(rt, pc, to):
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0xB4000000 | ((d & 0x7FFFF) << 5) | rt


def cbnz_w(rt, pc, to):
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x35000000 | ((d & 0x7FFFF) << 5) | rt


def adr(rd, pc, to):
    d = to - pc
    assert -(1 << 20) <= d < (1 << 20)
    return 0x10000000 | ((d & 3) << 29) | (((d >> 2) & 0x7FFFF) << 5) | rd


def movz_w(rd, imm):
    return 0x52800000 | (imm << 5) | rd


def movk_w16(rd, imm):
    return 0x72A00000 | (imm << 5) | rd


def main(appfw_path, out_dir):
    z = Path(appfw_path).read_bytes()
    assert hashlib.sha256(z).hexdigest() == ZV_SHA, "not the ILCE-6700 (A6700), firmware 2.00 appFw.so"

    shoff = struct.unpack_from("<Q", z, 0x28)[0]
    es, nsec, si = struct.unpack_from("<HHH", z, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(nsec)]
    nm = lambda s: z[secs[si][4] + s:z.index(b"\0", secs[si][4] + s)].decode()
    by = {nm(s[0]): s for s in secs}
    rela = by[".rela.dyn"]

    # Aligned whole 24-byte dead ABS64 records in .rela.dyn (disjoint from cineei2 0x1750000, bkclamp3 0x1751020, aspect_bkclamp 0x1752010)
    cave = next(a for a in range(0x1753000, 0x1753100, 4) if (a - rela[3]) % 24 == 0)
    cave_size = 96
    assert rela[3] <= cave and cave + cave_size <= rela[3] + rela[5]
    assert all((u32(z, cave + 8 + 24 * k) & 0xFF) == 0x01 and struct.unpack_from("<q", z, cave + 16 + 24 * k)[0] == 0 for k in range(cave_size // 24))

    for c in WRAPPER_CALLERS:
        assert u32(z, c) == bl_imm(c, WRAPPER), "%#x is not bl WRAPPER" % c
    assert u32(z, THREAD_STP) == 0xA90317A4, "%#x is not stp x4, x5, [x29, #0x30]" % THREAD_STP

    island_wrapper = cave
    island_thread = cave + 10 * 4
    const_off = cave + 20 * 4
    assert const_off % 8 == 0

    and_w14_w0_not8 = 0x12000000 | (28 << 16) | (30 << 10) | (0 << 5) | 14
    and_w14_w4_not8 = 0x12000000 | (28 << 16) | (30 << 10) | (4 << 5) | 14
    cmp_w14_w15 = 0x6B0F01DF
    ldrb_w14_x1 = 0x3940002E
    tst_w5_ff = 0x72001CBF
    orr_x5_x5_1 = 0xB24000A5
    stp_x4_x5_x29_30 = 0xA90317A4

    w = []
    pc = lambda: cave + 4 * len(w)

    # island_wrapper (+0x00, 10 words)
    w.append(movz_w(15, BKID_FTP_FUNC & 0xFFFF))
    w.append(movk_w16(15, BKID_FTP_FUNC >> 16))
    w.append(and_w14_w0_not8)
    w.append(cmp_w14_w15)
    w.append(bcond(pc(), cave + 9 * 4, 1))
    w.append(cbz_x(1, pc(), cave + 9 * 4))
    w.append(ldrb_w14_x1)
    w.append(cbnz_w(14, pc(), cave + 9 * 4))
    w.append(adr(1, pc(), const_off))
    w.append(b_imm(pc(), WRAPPER))

    assert pc() == island_thread
    # island_thread (+0x28, 10 words)
    w.append(movz_w(15, BKID_FTP_FUNC & 0xFFFF))
    w.append(movk_w16(15, BKID_FTP_FUNC >> 16))
    w.append(and_w14_w4_not8)
    w.append(cmp_w14_w15)
    w.append(bcond(pc(), cave + 18 * 4, 1))
    w.append(tst_w5_ff)
    w.append(bcond(pc(), cave + 18 * 4, 1))
    w.append(orr_x5_x5_1)
    w.append(stp_x4_x5_x29_30)
    w.append(b_imm(pc(), THREAD_STP + 4))

    assert pc() == const_off
    w.append(1)
    w.append(0)

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    dis = list(md.disasm(b"".join(struct.pack("<I", x) for x in w[:20]), cave))
    assert len(dis) == 20
    assert [i.mnemonic for i in dis[:10]] == ["mov", "movk", "and", "cmp", "b.ne", "cbz", "ldrb", "cbnz", "adr", "b"]
    assert [i.mnemonic for i in dis[10:20]] == ["mov", "movk", "and", "cmp", "b.ne", "tst", "b.ne", "orr", "stp", "b"]
    assert dis[2].op_str == "w14, w0, #0xfffffff7"
    assert dis[12].op_str == "w14, w4, #0xfffffff7"
    assert dis[15].op_str == "w5, #0xff"
    assert dis[17].op_str == "x5, x5, #1"
    assert dis[18].op_str == "x4, x5, [x29, #0x30]"

    old_cave = z[cave:cave + cave_size]
    new_cave = bytearray(old_cave)
    for idx, val in enumerate(w):
        struct.pack_into("<I", new_cave, 4 * idx, val)

    guards = [
        (0, 16, 0, z[0:16], b""),
        (WRAPPER, 16, 0, z[WRAPPER:WRAPPER + 16], b""),
        (THREAD_STP - 8, 8, 0, z[THREAD_STP - 8:THREAD_STP], b""),
        (THREAD_STP + 4, 8, 0, z[THREAD_STP + 4:THREAD_STP + 12], b""),
    ]
    for c in WRAPPER_CALLERS:
        guards.append((c - 8, 8, 0, z[c - 8:c], b""))

    sites, patches = [], []
    for o in range(0, cave_size, 16):
        n = min(16, cave_size - o)
        s, cn = old_cave[o:o + n], bytes(new_cave[o:o + n])
        sites.append((cave + o, n, 1 if s != cn else 0, s, cn if s != cn else b""))
        if s != cn:
            patches.append(dict(binary="appFw.so", kind="S-cave", file_off=hex(cave + o), va=hex(cave + o),
                                old=s.hex(), new=cn.hex(), code=True, note="ftpbkclamp island + CONST_OFF (dead .rela.dyn)"))

    for c in WRAPPER_CALLERS:
        so = z[c:c + 4]
        sn = struct.pack("<I", bl_imm(c, island_wrapper))
        sites.append((c, 4, 1, so, sn))
        patches.append(dict(binary="appFw.so", kind="S-hook", file_off=hex(c), va=hex(c),
                            old=so.hex(), new=sn.hex(), code=True, note="hook_ftpbkclamp_wrapper_caller_%#x" % c))

    so_t = z[THREAD_STP:THREAD_STP + 4]
    sn_t = struct.pack("<I", b_imm(THREAD_STP, island_thread))
    sites.append((THREAD_STP, 4, 1, so_t, sn_t))
    patches.append(dict(binary="appFw.so", kind="S-hook", file_off=hex(THREAD_STP), va=hex(THREAD_STP),
                        old=so_t.hex(), new=sn_t.hex(), code=True, note="hook_ftpbkclamp_backup_thread_stp"))

    allsites = guards + sites
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    h = [
        "/* Generated by gen_ftpbkclamp_a6700.py ftpbkclamp_a6700_v1, every byte checked against appFw.so %s... (ILCE-6700 (A6700), firmware 2.00). */" % ZV_SHA[:16],
        '#define PB_DESIGN "ftpbkclamp_a6700_v1"',
        '#define PB_LIB "appFw.so"',
        "#define PB_N_S0 %d" % len(allsites),
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_MAX 256",
        "static const struct pb_site pb_s0[%d] = {" % len(allsites),
    ]
    h += ["    { 0x%x, %d, %d, { %s }, { %s } }," % (v, n, k, hx(s), hx(cn)) for v, n, k, s, cn in allsites]
    h += [
        "};",
        "static const struct pb_site pb_ds[1] = { { 0, 0, 0, { 0 }, { 0 } } };",
        "static const volatile u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0, 0, 0, 0 } };",
        "static const volatile struct pb_treev pb_trees[1] = { { 0, 0, 0, 0 } };",
        "#define PB_BLOCK_BYTES 8UL",
        "static const u8 pb_block[8] = { 0 };",
    ]
    (out / "expected_pb_ftpbkclamp_a6700_v1.h").write_text("\n".join(h) + "\n", encoding="ascii")

    design = dict(
        design="ftpbkclamp_a6700_v1",
        build="a6700_200",
        camera="ILCE-6700 (A6700), firmware 2.00",
        title="FTP Backup-only clamp: flash Backup_write of FTP_FUNCTION (0x02cf03e0) and AUTO_FTP_TRANSFER (0x02cf03e8) with low byte 0x00 (ON) is stored as 0x01 (OFF); caller buffers and live RAM state are never written; 0 bytes of BSS RAM; OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        source="own design",
        artifact_sha256={"appFw.so": ZV_SHA},
        hooks=[hex(c) for c in WRAPPER_CALLERS] + [hex(THREAD_STP)],
        ram=[],
        window=[hex(cave), hex(cave + cave_size)],
        bkids=[hex(BKID_FTP_FUNC), hex(BKID_AUTO_FTP)],
        patches=patches,
        not_checked=["on a camera"],
    )
    (out / "ftpbkclamp_a6700_v1.json").write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")
    print("wrote", out / "ftpbkclamp_a6700_v1.json", "and", out / "expected_pb_ftpbkclamp_a6700_v1.h", "(%d guards, %d sites)" % (len(guards), len(sites)))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
