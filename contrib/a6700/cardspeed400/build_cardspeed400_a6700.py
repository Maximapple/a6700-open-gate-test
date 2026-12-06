"""A6700 (ILCE-6700) 2.00: tiered V30/V60 safe card-speed cap (<= 400 Mbps allowed on V30/V60, 500M-1200M blocked),
derived from libmpr.so and verified by running RateCheck::GetMediaTransferRateInh end-to-end in Unicorn.
OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

  python build_cardspeed400_a6700.py LIBMPR.so OUT.json
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
)

# PT_LOAD[1] VA - file_off delta on A6700 2.00 libmpr.so
DATA_DELTA = 0x10000
PAGE = 0x1000

# Code sites (PT_LOAD[0], RX, VA == file_off)
CODE_SITES = [
    (0xE40C0, "00328052", "000f8052", "mov w0, #0x190 -> mov w0, #0x78 (rateClass 3: 400 -> 120 Mbps V30 threshold)"),
    (0xE40D0, "e1179f1a", "21008052", "cset w1, eq -> mov w1, #1 (rateClass 3: accept V30 UHS-I as well as UHS-II)"),
]

# Data table sites (PT_LOAD[1], RW, file_off = VA - 0x10000):
# Reclassify single-card <= 400 Mbps All-Intra modes from rateClass 4 (V90) to rateClass 3 (V30/V60),
# while leaving 50p 500M (0x2b5c21), 60p 600M (0x2b5c09), dual=1 rows, and SnQ 120p untouched.
DATA_GUARDS = [
    (0x2B5C00, 120, "RateCheck Normal_AVC_Intra_4K table (10 rows x 12 bytes)"),
    (0x2B5E88, 120, "RateCheck Normal_AVC_Intra_FHD table (10 rows x 12 bytes)"),
]
DATA_SITES = [
    (0x2B5C39, "04", "03", "Normal_AVC_Intra_4K 24p 240M (vq=15, dual=0): rateClass 4 -> 3"),
    (0x2B5C51, "04", "03", "Normal_AVC_Intra_4K 30p 300M (vq=16, dual=0): rateClass 4 -> 3"),
    (0x2B5C69, "04", "03", "Normal_AVC_Intra_4K 25p 250M (vq=20, dual=0): rateClass 4 -> 3"),
    (0x2B5E91, "04", "03", "Normal_AVC_Intra_FHD 60p 222M (vq=51, dual=0): rateClass 4 -> 3"),
    (0x2B5EA9, "04", "03", "Normal_AVC_Intra_FHD 50p 185M (vq=50, dual=0): rateClass 4 -> 3"),
    (0x2B5EC1, "04", "03", "Normal_AVC_Intra_FHD 24p  89M (vq=47, dual=0): rateClass 4 -> 3"),
    (0x2B5ED9, "04", "03", "Normal_AVC_Intra_FHD 30p 111M (vq=49, dual=0): rateClass 4 -> 3"),
    (0x2B5EF1, "04", "03", "Normal_AVC_Intra_FHD 25p  93M (vq=48, dual=0): rateClass 4 -> 3"),
]


def load_libmpr_into_unicorn(raw, elf, patched=False):
    IMG = 0x10000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    mu.mem_map(IMG, 0x500000)

    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    for s in loads:
        off, va, fsz = s["p_offset"], s["p_vaddr"], s["p_filesz"]
        mu.mem_write(IMG + va, raw[off:off + fsz])

    rela_dyn = elf.get_section_by_name(".rela.dyn")
    for r in rela_dyn.iter_relocations():
        if r["r_info_type"] == 1027:
            mu.mem_write(IMG + r["r_offset"], struct.pack("<Q", IMG + r["r_addend"]))

    symtab = list(elf.get_section_by_name(".dynsym").iter_symbols())
    rela_plt = elf.get_section_by_name(".rela.plt")
    plt_hooks = {}
    for r in rela_plt.iter_relocations():
        sym = symtab[r["r_info_sym"]]
        if sym["st_value"]:
            mu.mem_write(IMG + r["r_offset"], struct.pack("<Q", IMG + sym["st_value"]))
        else:
            plt_hooks[sym.name] = r["r_offset"]

    TRAMP = 0x18000000
    mu.mem_map(TRAMP, 0x10000, UC_PROT_READ | UC_PROT_EXEC)
    ret_insn = bytes.fromhex("c0035fd6")
    fsys_tramp = TRAMP + 0x1000
    memcpy_tramp = TRAMP + 0x2000
    mu.mem_write(fsys_tramp, ret_insn)
    mu.mem_write(memcpy_tramp, ret_insn)
    mu.mem_write(IMG + plt_hooks["Fsys_GetDriveInfo"], struct.pack("<Q", fsys_tramp))
    mu.mem_write(IMG + plt_hooks["memcpy"], struct.pack("<Q", memcpy_tramp))
    # Stub debug logger 0xe3468 with mov w0, #0; ret
    mu.mem_write(IMG + 0xE3468, bytes.fromhex("00008052c0035fd6"))

    if patched:
        for va, _, new_hex, _ in CODE_SITES:
            mu.mem_write(IMG + va, bytes.fromhex(new_hex))
        for va, _, new_hex, _ in DATA_SITES:
            mu.mem_write(IMG + va, bytes.fromhex(new_hex))

    rodata = elf.get_section_by_name(".rodata")
    ro_lo = (rodata["sh_addr"] + PAGE - 1) & ~(PAGE - 1)
    ro_hi = (rodata["sh_addr"] + rodata["sh_size"] + PAGE - 1) & ~(PAGE - 1)
    mu.mem_protect(IMG, ro_lo, UC_PROT_READ | UC_PROT_EXEC)
    mu.mem_protect(IMG + ro_lo, ro_hi - ro_lo, UC_PROT_READ)
    rw_lo = loads[1]["p_vaddr"] & ~(PAGE - 1)
    mu.mem_protect(IMG + rw_lo, 0x500000 - rw_lo, UC_PROT_READ | UC_PROT_WRITE)

    mu.mem_map(0x20000000, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    mu.mem_map(0x30000000, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    return mu, IMG, fsys_tramp, memcpy_tramp


def eval_rate_check(mu, IMG, fsys_tramp, memcpy_tramp, card_rate, card_type, capture_type, codec_type, vquality, frame_rate, dual_rec=0, snq_fps=6):
    state = {"rate": card_rate, "type": card_type}

    def hook_code(u, addr, size, _):
        if addr == fsys_tramp:
            buf = u.reg_read(UC_ARM64_REG_X1)
            u.mem_write(buf + 0x58, struct.pack("<I", state["rate"]))
            u.mem_write(buf + 0x5C, struct.pack("<H", state["type"]))
            u.reg_write(UC_ARM64_REG_W0, 0)
        elif addr == memcpy_tramp:
            dst = u.reg_read(UC_ARM64_REG_X0)
            src = u.reg_read(UC_ARM64_REG_X1)
            n = u.reg_read(UC_ARM64_REG_X2)
            u.mem_write(dst, bytes(u.mem_read(src, n)))

    hk = mu.hook_add(UC_HOOK_CODE, hook_code)
    try:
        param = 0x20010000
        ok_ptr = 0x20020000
        inh_ptr = 0x20020010
        mu.mem_write(param, b"\x00" * 0x1D8)
        mu.mem_write(param + 0x3C, struct.pack("<I", capture_type))
        mu.mem_write(param + 0x174, struct.pack("<I", codec_type))
        mu.mem_write(param + 0x178, struct.pack("<I", vquality))
        mu.mem_write(param + 0x17C, struct.pack("<I", frame_rate))
        mu.mem_write(param + 0x194, struct.pack("<I", snq_fps))
        mu.mem_write(param + 0x1A2, struct.pack("<B", dual_rec))
        mu.mem_write(ok_ptr, b"\x00")
        mu.mem_write(inh_ptr, struct.pack("<I", 0xFFFFFFFF))

        mu.reg_write(UC_ARM64_REG_SP, 0x20080000)
        mu.reg_write(UC_ARM64_REG_LR, 0x30000000)
        mu.reg_write(UC_ARM64_REG_X0, ord("A"))
        mu.reg_write(UC_ARM64_REG_X1, param)
        mu.reg_write(UC_ARM64_REG_X2, ok_ptr)
        mu.reg_write(UC_ARM64_REG_X3, inh_ptr)
        mu.emu_start(IMG + 0xE3F0C, 0x30000000, count=20000)
        inh = struct.unpack("<I", bytes(mu.mem_read(inh_ptr, 4)))[0]
        ok = mu.mem_read(ok_ptr, 1)[0]
        return inh, ok
    finally:
        mu.hook_del(hk)


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: build_cardspeed400_a6700.py LIBMPR.so OUT.json")
    libmpr_path, out_path = Path(sys.argv[1]), Path(sys.argv[2])
    b = libmpr_path.read_bytes()
    elf = ELFFile(libmpr_path.open("rb"))

    sym = next(
        s
        for sec in (".dynsym", ".symtab")
        if elf.get_section_by_name(sec)
        for s in elf.get_section_by_name(sec).iter_symbols()
        if "GetMediaTransferRateInh" in s.name
    )
    F, SZ = sym["st_value"], sym["st_size"]
    assert F == 0xE3F0C and SZ == 592
    HELPER = F - 32
    assert HELPER == 0xE3EEC

    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    assert loads[0]["p_offset"] == 0 and loads[0]["p_vaddr"] == 0 and loads[0]["p_filesz"] == 0x291484
    assert loads[1]["p_vaddr"] - loads[1]["p_offset"] == DATA_DELTA

    rela = elf.get_section_by_name(".rela.dyn")
    for r in rela.iter_relocations():
        off = r["r_offset"]
        assert not (HELPER <= off < F + SZ), f"unexpected reloc in code guard: {off:#x}"
        for gva, glen, _ in DATA_GUARDS:
            assert not (gva <= off < gva + glen), f"unexpected reloc in data guard: {off:#x}"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    ins = {i.address: i for i in md.disasm(b[F:F + SZ], F)}
    assert ins[0xE40C0].mnemonic == "mov" and ins[0xE40C0].op_str == "w0, #0x190"
    assert ins[0xE40D0].mnemonic == "cset" and ins[0xE40D0].op_str == "w1, eq"
    for va, old_hex, new_hex, _ in CODE_SITES:
        assert b[va:va + 4] == bytes.fromhex(old_hex)
        assert old_hex != new_hex
    for va, old_hex, new_hex, _ in DATA_SITES:
        foff = va - DATA_DELTA
        assert b[foff:foff + 1] == bytes.fromhex(old_hex)
        assert old_hex != new_hex

    CARDS = {
        "c10": (80, 3),
        "v30": (240, 3),
        "v60": (480, 4),
        "v90": (720, 4),
        "cfx": (1600, 4),
    }
    PROFILES = [
        ("XAVC S 4K 24p 100M", 0, 0, 12, 1, 0, 6, 100, {"c10": (0x1000, 0x1000), "v30": (0, 0), "v60": (0, 0), "v90": (0, 0)}),
        ("XAVC S 4K 60p 200M", 0, 0, 22, 7, 0, 6, 200, {"c10": (0x1000, 0x1000), "v30": (0, 0), "v60": (0, 0), "v90": (0, 0)}),
        ("XAVC S 4K 120p 280M", 0, 0, 46, 9, 0, 6, 280, {"c10": (0x2000, 0x2000), "v30": (0x2000, 0), "v60": (0, 0), "v90": (0, 0)}),
        ("XAVC HS 4K 120p 280M", 0, 5, 46, 9, 0, 6, 280, {"c10": (0x2000, 0x2000), "v30": (0x2000, 0), "v60": (0, 0), "v90": (0, 0)}),
        ("XAVC S-I HD 24p 89M", 0, 10, 47, 1, 0, 6, 89, {"c10": (0x4000, 0x2000), "v30": (0x4000, 0), "v60": (0x4000, 0), "v90": (0, 0)}),
        ("XAVC S-I HD 25p 93M", 0, 10, 48, 2, 0, 6, 93, {"c10": (0x4000, 0x2000), "v30": (0x4000, 0), "v60": (0x4000, 0), "v90": (0, 0)}),
        ("XAVC S-I HD 30p 111M", 0, 10, 49, 3, 0, 6, 111, {"c10": (0x4000, 0x2000), "v30": (0x4000, 0), "v60": (0x4000, 0), "v90": (0, 0)}),
        ("XAVC S-I HD 50p 185M", 0, 10, 50, 5, 0, 6, 185, {"c10": (0x4000, 0x2000), "v30": (0x4000, 0), "v60": (0x4000, 0), "v90": (0, 0)}),
        ("XAVC S-I HD 60p 222M", 0, 10, 51, 7, 0, 6, 222, {"c10": (0x4000, 0x2000), "v30": (0x4000, 0), "v60": (0x4000, 0), "v90": (0, 0)}),
        ("XAVC S-I 4K 24p 240M", 0, 9, 15, 1, 0, 6, 240, {"c10": (0x4000, 0x2000), "v30": (0x4000, 0), "v60": (0x4000, 0), "v90": (0, 0)}),
        ("XAVC S-I 4K 25p 250M", 0, 9, 20, 2, 0, 6, 250, {"c10": (0x4000, 0x2000), "v30": (0x4000, 0), "v60": (0x4000, 0), "v90": (0, 0)}),
        ("XAVC S-I 4K 30p 300M", 0, 9, 16, 3, 0, 6, 300, {"c10": (0x4000, 0x2000), "v30": (0x4000, 0), "v60": (0x4000, 0), "v90": (0, 0)}),
        ("XAVC S-I 4K 50p 500M", 0, 9, 19, 5, 0, 6, 500, {"c10": (0x4000, 0x4000), "v30": (0x4000, 0x4000), "v60": (0x4000, 0x4000), "v90": (0, 0)}),
        ("XAVC S-I 4K 60p 600M", 0, 9, 17, 7, 0, 6, 600, {"c10": (0x4000, 0x4000), "v30": (0x4000, 0x4000), "v60": (0x4000, 0x4000), "v90": (0, 0)}),
        ("S&Q S-I 4K 24p@120fps (1200M)", 1, 9, 15, 1, 0, 120, 1200, {"v30": (0x8000, 0x8000), "v60": (0x8000, 0x8000), "v90": (0x8000, 0x8000), "cfx": (0, 0)}),
        ("S&Q S-I 4K 30p@120fps (1200M)", 1, 9, 16, 3, 0, 120, 1200, {"v30": (0x8000, 0x8000), "v60": (0x8000, 0x8000), "v90": (0x8000, 0x8000), "cfx": (0, 0)}),
        ("XAVC S-I 4K 24p dual=1", 0, 9, 15, 1, 1, 6, 240, {"v30": (0x8000, 0x8000), "v60": (0x8000, 0x8000), "v90": (0x8000, 0x8000), "cfx": (0, 0)}),
        ("Unknown S-I 4K setting", 0, 9, 99, 1, 0, 6, 0, {"v30": (0x400, 0x400), "v60": (0x400, 0x400), "cfx": (0x400, 0x400)}),
    ]

    mu_stock, img_s, fsys_s, mc_s = load_libmpr_into_unicorn(b, elf, patched=False)
    mu_patch, img_p, fsys_p, mc_p = load_libmpr_into_unicorn(b, elf, patched=True)

    rows = []
    for label, cap, codec, vq, fps, dual, snq_fps, mbps, expectations in PROFILES:
        for cname, (exp_stock, exp_patched) in expectations.items():
            crate, ctype = CARDS[cname]
            got_s, _ = eval_rate_check(mu_stock, img_s, fsys_s, mc_s, crate, ctype, cap, codec, vq, fps, dual, snq_fps)
            got_p, _ = eval_rate_check(mu_patch, img_p, fsys_p, mc_p, crate, ctype, cap, codec, vq, fps, dual, snq_fps)
            assert got_s == exp_stock, f"{label} on {cname} stock: got {got_s:#x}, want {exp_stock:#x}"
            assert got_p == exp_patched, f"{label} on {cname} patched: got {got_p:#x}, want {exp_patched:#x}"
            rows.append([label, mbps, cname, hex(got_s), hex(got_p)])

    print(f"Verified {len(rows)} end-to-end RateCheck::GetMediaTransferRateInh matrix cases in Unicorn: ALL PASS")

    design = {
        "design": "cardspeed400_a6700_v1",
        "build": "a6700_200",
        "camera": "ILCE-6700 (A6700), firmware 2.00",
        "title": "Tiered safe V30/V60 card-speed cap (<= 400 Mbps allowed on V30/V60; 500M-1200M remain blocked by RateCheck::GetMediaTransferRateInh)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "generated_by": "build_cardspeed400_a6700.py",
        "artifact_sha256": {"libmpr.so": hashlib.sha256(b).hexdigest()},
        "function": {"va": hex(F), "size": SZ, "file_off": hex(F)},
        "compare_helper": hex(HELPER),
        "data_delta": hex(DATA_DELTA),
        "sites": [
            {"va": hex(va), "file_off": hex(va), "len": 4, "stock": old_hex, "new": new_hex, "label": label}
            for va, old_hex, new_hex, label in CODE_SITES
        ],
        "data_sites": [
            {"va": hex(va), "file_off": hex(va - DATA_DELTA), "len": 1, "stock": old_hex, "new": new_hex, "label": label}
            for va, old_hex, new_hex, label in DATA_SITES
        ],
        "guard": {
            "va": hex(HELPER),
            "file_off": hex(HELPER),
            "len": SZ + 32,
            "stock": b[HELPER:F + SZ].hex(),
            "about": "compare helper and RateCheck::GetMediaTransferRateInh (bytes at our two code sites excluded)",
        },
        "data_guards": [
            {
                "va": hex(gva),
                "file_off": hex(gva - DATA_DELTA),
                "len": glen,
                "stock": b[gva - DATA_DELTA:gva - DATA_DELTA + glen].hex(),
                "about": about,
            }
            for gva, glen, about in DATA_GUARDS
        ],
        "elf_header": {"stock": b[:64].hex()},
        "verify": {
            "ok": True,
            "method": "Full RateCheck::GetMediaTransferRateInh + getMediaTransferRateCheckType_* execution in Unicorn ARM64 across Class 10 / V30 / V60 / V90 / CFexpress",
            "cases": len(rows),
            "rows": rows,
        },
        "while_applied": [
            "<= 400 Mbps profiles (XAVC HS/S 4K up to 280M/300M, XAVC S-I HD 89M-222M, XAVC S-I 4K 24p/25p/30p 240M-300M) pass on V30 and V60 cards",
            "Class 10 cards (rate <= 120 Mbps) remain blocked for rateClass >= 2",
            "500M-1200M profiles (XAVC S-I 4K 50p 500M, 60p 600M, S&Q 4K 120p 1000M-1200M, dual-slot) remain blocked by the camera's own speed check",
            "unknown settings missing from Sony's tables remain blocked (0x400)",
        ],
    }
    out_path.write_text(json.dumps(design, indent=1) + "\n", encoding="utf8")
    print(f"Wrote {out_path} ({len(CODE_SITES)} code sites, {len(DATA_SITES)} data sites)")


if __name__ == "__main__":
    main()
