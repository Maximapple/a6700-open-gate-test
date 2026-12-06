/*
 * a6700_xml3x2: scoped 3:2 XML sidecar (NrtMetaWrapper::Init hook + .rela.dyn cave)
 * and Long-GOP AVC level fix (CalcCodecLevel) for Sony ILCE-6700 firmware 2.00
 * (design xml3x2_a6700_v1). OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE.
 *
 *   level 19 (X19): APPLY (guards + ELF check, then cave -> L2-lvl-avc -> hook LAST; readback + rollback)
 *   level 20 (X20): PUT BACK (guards + ELF check, then hook FIRST -> L2-lvl-avc -> cave LAST; readback + rollback)
 *
 * Volatile RAM only via /proc/self/mem (pread64 / pwrite64); cold boot restores stock.
 * Build: freestanding AArch64 shared library (no libc, DT_NEEDED == []). -DLEVEL=19|20.
 */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;
#include "expected_xml3x2_a6700_v1.h"

#ifndef LEVEL
#define LEVEL 19
#endif
#if LEVEL != 19 && LEVEL != 20
#error "LEVEL must be 19 or 20"
#endif

#define RESULT_PATH "/tmp_wbshd/readcheck_result.txt"
#define TOTAL_CAP (64 * 1024)
#define MAPS_CAP (384 * 1024)
#define N_GUARDS (sizeof xml_guards / sizeof xml_guards[0])
#define N_SITES (sizeof xml_sites / sizeof xml_sites[0])
#define STR_(x) #x
#define STR(x) STR_(x)

/* ------------------------------------------------------------------ AArch64 Linux syscalls */
#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_write 64
#define NR_pread64 67
#define NR_pwrite64 68
#define NR_geteuid 175

static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

#define AT_FDCWD (-100)
#define F_RDONLY 0
#define F_RDWR 2
#define F_NEW (1 | 0x40 | 0x80) /* O_WRONLY | O_CREAT | O_EXCL */
static i64 sys_open(const char *p, int flags, int mode) { return sc(NR_openat, AT_FDCWD, (i64)p, flags, mode, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n) { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n) { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_close(int fd) { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void) { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }

/* ------------------------------------------------------------------ output helpers */
static int out_fd = -1;
static u64 out_total;

static u64 slen(const char *s)
{
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static void put(const void *b, u64 n)
{
    if (out_fd < 0 || out_total >= TOTAL_CAP) return;
    if (n > TOTAL_CAP - out_total) n = TOTAL_CAP - out_total;
    const u8 *p = b;
    while (n) {
        i64 w = sys_write(out_fd, p, n);
        if (w <= 0) break;
        p += w;
        n -= (u64)w;
        out_total += (u64)w;
    }
}

static void puts_(const char *s) { put(s, slen(s)); }

static void puthex(const u8 *b, u64 n)
{
    static const char hx[] = "0123456789abcdef";
    char buf[64];
    u64 i = 0;
    while (i < n) {
        u64 take = n - i;
        if (take > 32) take = 32;
        for (u64 k = 0; k < take; k++) {
            buf[2 * k] = hx[b[i + k] >> 4];
            buf[2 * k + 1] = hx[b[i + k] & 15];
        }
        put(buf, 2 * take);
        i += take;
    }
}

static void putaddr(u64 v)
{
    u8 be[8];
    int k = 0;
    for (int i = 0; i < 8; i++) be[i] = (u8)(v >> (8 * (7 - i)));
    while (k < 7 && !be[k]) k++;
    puts_("0x");
    puthex(be + k, (u64)(8 - k));
}

static void putnum(i64 v)
{
    char buf[24];
    int i = 0;
    u64 u = v < 0 ? (u64)(-v) : (u64)v;
    if (v < 0) puts_("-");
    do {
        buf[i++] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    while (i) put(&buf[--i], 1);
}

static int same(const u8 *a, const u8 *b, u64 n)
{
    for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

/* ------------------------------------------------------------------ /proc/self/mem */
static int pm = -1;

__attribute__((noinline)) static int mem_get(u64 addr, u8 *out, u64 n)
{
    return pm >= 0 && sc(NR_pread64, pm, (i64)out, (i64)n, (i64)addr, 0, 0) == (i64)n;
}

__attribute__((noinline)) static int mem_put(u64 addr, const u8 *bytes, u64 n)
{
    return pm >= 0 && sc(NR_pwrite64, pm, (i64)bytes, (i64)n, (i64)addr, 0, 0) == (i64)n;
}

/* ------------------------------------------------------------------ /proc/self/maps */
static char maps[MAPS_CAP];
static u64 maps_len;

static u64 read_maps(void)
{
    i64 fd = sys_open("/proc/self/maps", F_RDONLY, 0);
    u64 got = 0;
    if (fd < 0) return 0;
    for (;;) {
        i64 r = sys_read((int)fd, maps + got, sizeof maps - 1 - got);
        if (r <= 0) break;
        got += (u64)r;
        if (got >= sizeof maps - 1) break;
    }
    sys_close((int)fd);
    maps[got] = 0;
    return got;
}

static u64 hexval(const char **p)
{
    u64 v = 0;
    for (;; (*p)++) {
        char c = **p;
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else break;
        v = (v << 4) | (u64)d;
    }
    return v;
}

static int ends_with(const char *s, u64 n, const char *suffix)
{
    u64 m = slen(suffix);
    return n >= m && same((const u8 *)s + n - m, (const u8 *)suffix, m);
}

/* mode 0: load base of `name` (file offset 0).
 * mode 1: 1 if [addr, addr + len) lies in an r-xp mapping of `name` at file offset `foff`. */
static u64 maps_scan(const char *name, int mode, u64 addr, u64 len, u64 foff)
{
    const char *p = maps, *end = maps + maps_len;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') p++;
        u64 n = (u64)(p - line);
        if (p < end) p++;
        if (!ends_with(line, n, name)) continue;
        u64 lo = hexval(&q);
        if (*q != '-') continue;
        q++;
        u64 hi = hexval(&q);
        if (*q != ' ' || hi <= lo) continue;
        q++;
        char r = q[0], x = q[2];
        q += 4;
        if (*q != ' ') continue;
        q++;
        u64 fo = hexval(&q);
        if (mode == 0) {
            if (fo == 0) return lo;
            continue;
        }
        if (r != 'r' || x != 'x') continue;
        if (addr >= lo && addr < hi && len <= hi - addr && fo + (addr - lo) == foff) return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ guards & judgement */
static u64 mpr_base;
static u8 site_now[N_SITES][16];
static u8 todo[N_SITES]; /* 0 leave, 1 to write, 2 touched by this run */

static int guards_ok(void)
{
    u8 elf[64];
    u8 buf[32];
    if (!mpr_base) {
        puts_("!! libmpr.so is not mapped in this process\n");
        return 0;
    }
    if (!mem_get(mpr_base, elf, 64) || !same(elf, xml_elf, 64)) {
        puts_("!! libmpr.so ELF header is not the ILCE-6700 2.00 file's\n");
        return 0;
    }
    for (u64 g = 0; g < N_GUARDS; g++) {
        const struct xml_guard *gd = &xml_guards[g];
        if (gd->len > sizeof buf) {
            puts_("!! internal guard buffer overflow\n");
            return 0;
        }
        if (!maps_scan("/libmpr.so", 1, mpr_base + gd->va, gd->len, gd->va)) {
            puts_("!! guard ");
            putaddr(gd->va);
            puts_(" is not in r-xp libmpr.so at file offset\n");
            return 0;
        }
        if (!mem_get(mpr_base + gd->va, buf, gd->len) || !same(buf, gd->bytes, gd->len)) {
            puts_("!! guard mismatch at ");
            putaddr(gd->va);
            puts_(": libmpr.so is not stock/compatible\n");
            return 0;
        }
    }
    for (u64 s = 0; s < N_SITES; s++) {
        const struct xml_site *st = &xml_sites[s];
        if (!maps_scan("/libmpr.so", 1, mpr_base + st->va, st->len, st->va)) {
            puts_("!! site ");
            putaddr(st->va);
            puts_(" is not in r-xp libmpr.so at file offset\n");
            return 0;
        }
    }
    return 1;
}

static int judge_site(u64 s)
{
    const struct xml_site *st = &xml_sites[s];
    if (!mem_get(mpr_base + st->va, site_now[s], st->len)) return -1;
    if (same(site_now[s], st->stock, st->len)) return 0;
    if (same(site_now[s], st->changed, st->len)) return 1;
    return 2;
}

static int write_site(u64 s, int target)
{
    const struct xml_site *st = &xml_sites[s];
    const u8 *want = target ? st->changed : st->stock;
    u8 got[16];
    u64 at = mpr_base + st->va;
    return mem_put(at, want, st->len) && mem_get(at, got, st->len) && same(got, want, st->len);
}

#define FROM (LEVEL == 19 ? 0 : 1)
#define TO (LEVEL == 19 ? 1 : 0)
#define VERB (LEVEL == 19 ? "apply" : "put back")

static void level_write(void)
{
    u32 n_todo = 0;
    int failed = 0, undo_bad = 0;
    puts_("== level " STR(LEVEL) ": ");
    puts_(VERB);
    puts_(" the sites of " XML_DESIGN "\n");
    puts_("libmpr.so load base ");
    putaddr(mpr_base);
    puts_("\n");
    if (!guards_ok()) {
        puts_("!! nothing is written\n");
        return;
    }
    for (u64 s = 0; s < N_SITES; s++) {
        int j = judge_site(s);
        todo[s] = 0;
        puts_("  site ");
        putaddr(xml_sites[s].va);
        puts_(" (");
        putnum((i64)xml_sites[s].len);
        puts_(" B)  ");
        if (j < 0) {
            puts_("UNREADABLE\n!! site ");
            putaddr(xml_sites[s].va);
            puts_(" cannot be read; nothing is written\n");
            return;
        }
        puthex(site_now[s], xml_sites[s].len);
        puts_(j == 0 ? "  STOCK\n" : j == 1 ? "  TARGET\n" : "  OTHER\n");
        if (j == 2) {
            puts_("!! site ");
            putaddr(xml_sites[s].va);
            puts_(" holds neither stock nor target bytes; nothing is written\n");
            return;
        }
        if (j == FROM) {
            todo[s] = 1;
            n_todo++;
        }
    }
    puts_("checks passed: all guards match ILCE-6700 2.00 and every site holds stock or target\n");
    if (!n_todo) {
        puts_("NOTHING TO DO: every site already holds the target bytes (");
        puts_(VERB);
        puts_(")\n");
        return;
    }
    for (u64 k = 0; k < N_SITES && !failed; k++) {
        u64 idx = LEVEL == 19 ? k : N_SITES - 1 - k;
        if (todo[idx] != 1) continue;
        todo[idx] = 2;
        if (write_site(idx, TO)) {
            puts_("site ");
            putaddr(xml_sites[idx].va);
            puts_(": written and read back\n");
        } else {
            puts_("!! site ");
            putaddr(xml_sites[idx].va);
            puts_(": write did not hold on readback\n");
            failed = 1;
        }
    }
    if (!failed) {
        puts_("DONE: every site holds the target bytes (");
        puts_(VERB);
        puts_(")\n");
        return;
    }
    for (u64 k = 0; k < N_SITES; k++) {
        u64 idx = LEVEL == 19 ? N_SITES - 1 - k : k;
        if (todo[idx] != 2) continue;
        if (write_site(idx, FROM)) {
            puts_("undo site ");
            putaddr(xml_sites[idx].va);
            puts_(": put back\n");
        } else {
            puts_("!! undo site ");
            putaddr(xml_sites[idx].va);
            puts_(": NOT put back\n");
            undo_bad = 1;
        }
    }
    puts_(undo_bad ? "UNDO INCOMPLETE: the camera's memory may be partly changed; cold boot the camera before anything else\n"
                   : "NOT DONE: a step failed; every site this run touched was put back\n");
}

/* ------------------------------------------------------------------ entrypoint */
static void run(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    puts_("readcheck 1 level ");
    putnum(LEVEL);
    puts_("\neuid ");
    putnum(sys_geteuid());
    puts_("\n");
    puts_("a6700_xml3x2 " XML_DESIGN " for ILCE-6700 2.00, level " STR(LEVEL));
    puts_(LEVEL == 19 ? ": apply\n" : ": put back\n");
    maps_len = read_maps();
    if (!maps_len) puts_("!! /proc/self/maps cannot be read\n");
    mpr_base = maps_scan("/libmpr.so", 0, 0, 0, 0);
    i64 m = sys_open("/proc/self/mem", F_RDWR, 0);
    if (m < 0) {
        puts_("!! /proc/self/mem open failed ");
        putnum(m);
        puts_("; nothing is written\n");
    } else {
        pm = (int)m;
        level_write();
        sys_close(pm);
        pm = -1;
    }
    puts_("== done\n");
    sys_close((int)fd);
    out_fd = -1;
}

__attribute__((constructor)) static void a6700_xml3x2_ctor(void) { run(); }
