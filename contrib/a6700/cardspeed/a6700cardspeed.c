/*
 * a6700cardspeed: full card-speed check off for ILCE-6700 (A6700) firmware 2.00, design cardspeed_off_a6700_v1.
 * OFFLINE-EMULATED ONLY — not yet tested on physical ILCE-6700 (2.00); volatile RAM only.
 *
 * Loaded into the camera's main application process (where libmpr.so is mapped).
 * Patches two inhibit-store instructions in libmpr.so's RateCheck::GetMediaTransferRateInh
 * (0xe404c and 0xe40e0: str w0, [x19] -> nop). Settings missing from Sony's tables still
 * store 0x400 and remain refused.
 *
 *   LEVEL 36: READ-ONLY check (ELF header + 624 B guard range 0xe3eec..0xe415c). Verdict READY / APPLIED / NOT READY.
 *   LEVEL 37: apply (both sites -> nop), each written via /proc/self/mem and read back, with automatic rollback on failure.
 *   LEVEL 38: put back (reverse order, restores stock str w0, [x19]).
 *
 * Note: Strictly disjoint from Wave 1 cardspeed400_a6700_v1 (0xe40c0, 0xe40d0, 0x2b5c39..); if cardspeed400 is applied,
 * the guard range detects the modified instructions and W37 refuses with 0 writes.
 */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;
#include "expected_cardspeed_a6700_v1.h"

#ifndef LEVEL
#define LEVEL 36
#endif
#if LEVEL != 36 && LEVEL != 37 && LEVEL != 38
#error "LEVEL must be 36, 37 or 38"
#endif
#define RESULT_PATH "/tmp_wbshd/readcheck_result.txt"
#define TOTAL_CAP (64 * 1024)
#define MAPS_CAP (384 * 1024)
#define N_SITE (sizeof cs_sites / sizeof cs_sites[0])
#define STR_(x) #x
#define STR(x) STR_(x)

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
#define F_NEW (1 | 0x40 | 0x80)
static i64 sys_open(const char *p, int flags, int mode) { return sc(NR_openat, AT_FDCWD, (i64)p, flags, mode, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n) { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n) { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_close(int fd) { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void) { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }

static int out_fd = -1;
static u64 out_total;
static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void put(const void *b, u64 n)
{
    if (out_fd < 0 || out_total >= TOTAL_CAP) return;
    if (n > TOTAL_CAP - out_total) n = TOTAL_CAP - out_total;
    const u8 *p = b;
    while (n) {
        i64 w = sys_write(out_fd, p, n);
        if (w <= 0) { out_fd = -1; return; }
        p += w; n -= (u64)w; out_total += (u64)w;
    }
}
static void puts_(const char *s) { put(s, slen(s)); }
static void putnum(i64 v)
{
    char t[24]; int i = 23; int neg = v < 0; u64 u = neg ? (u64)(-v) : (u64)v;
    t[i] = 0;
    do { t[--i] = (char)('0' + u % 10); u /= 10; } while (u);
    if (neg) t[--i] = '-';
    puts_(t + i);
}
static void puthex(const u8 *b, u64 n)
{
    static const char d[] = "0123456789abcdef";
    char line[128]; u64 k = 0;
    for (u64 i = 0; i < n; i++) {
        line[k++] = d[b[i] >> 4]; line[k++] = d[b[i] & 15];
        if (k == sizeof line) { put(line, k); k = 0; }
    }
    if (k) put(line, k);
}
static void putaddr(u64 v)
{
    u8 a[8]; int k = 0;
    for (int i = 0; i < 8; i++) a[i] = (u8)(v >> (8 * (7 - i)));
    while (k < 7 && !a[k]) k++;
    puts_("0x"); puthex(a + k, (u64)(8 - k));
}
static int same(const u8 *a, const u8 *b, u64 n) { for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0; return 1; }

static int pm = -1;
__attribute__((noinline)) static int mem_get(u64 addr, u8 *out, u64 n)
{
    return pm >= 0 && sc(NR_pread64, pm, (i64)out, (i64)n, (i64)addr, 0, 0) == (i64)n;
}
#if LEVEL != 36
__attribute__((noinline)) static int mem_put(u64 addr, const u8 *bytes, u64 n)
{
    return pm >= 0 && sc(NR_pwrite64, pm, (i64)bytes, (i64)n, (i64)addr, 0, 0) == (i64)n;
}
#endif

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
        char c = **p; int d;
        if (c >= '0' && c <= '9') d = c - '0'; else if (c >= 'a' && c <= 'f') d = c - 'a' + 10; else break;
        v = v << 4 | (u64)d;
    }
    return v;
}
static int ends_with(const char *s, u64 n, const char *suffix)
{
    u64 m = slen(suffix);
    return n >= m && same((const u8 *)s + n - m, (const u8 *)suffix, m);
}
static u64 maps_scan(const char *name, int mode, u64 addr, u64 len, u64 foff)
{
    const char *p = maps, *end = maps + maps_len;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') p++;
        u64 n = (u64)(p - line);
        if (p < end) p++;
        if (!ends_with(line, n, name)) continue;
        u64 lo = hexval(&q); if (*q != '-') continue; q++;
        u64 hi = hexval(&q); if (*q != ' ' || hi <= lo) continue; q++;
        char r = q[0], x = q[2];
        q += 4; if (*q != ' ') continue; q++;
        u64 fo = hexval(&q);
        if (mode == 0) { if (fo == 0) return lo; continue; }
        if (r == 'r' && x == 'x' && addr >= lo && addr < hi && len <= hi - addr && fo + (addr - lo) == foff) return 1;
    }
    return 0;
}

static u64 mpr_base;
static u8 guard_now[CS_GUARD_LEN];
static int n_stock, n_target, n_other;

static int in_site(u64 va)
{
    for (u64 s = 0; s < N_SITE; s++) if (va >= cs_sites[s].va && va < cs_sites[s].va + 4) return 1;
    return 0;
}
static int guards_ok(void)
{
    u8 elf[64];
    if (!mpr_base) { puts_("!! libmpr.so is not mapped in this process\n"); return 0; }
    if (!maps_scan("/libmpr.so", 1, mpr_base + CS_GUARD_VA, CS_GUARD_LEN, CS_GUARD_VA)) {
        puts_("!! the check is not in an executable mapping of libmpr.so at its file offset\n"); return 0;
    }
    if (!mem_get(mpr_base, elf, 64) || !same(elf, cs_elf, 64)) { puts_("!! libmpr.so's ELF header is not the 2.00 file's\n"); return 0; }
    if (!mem_get(mpr_base + CS_GUARD_VA, guard_now, CS_GUARD_LEN)) { puts_("!! the check cannot be read\n"); return 0; }
    for (u32 k = 0; k < CS_GUARD_LEN; k++) {
        if (in_site(CS_GUARD_VA + k)) continue;
        if (guard_now[k] != cs_guard[k]) {
            puts_("!! libmpr.so differs from the 2.00 file at "); putaddr(CS_GUARD_VA + k); puts_(": the check is not as expected (or another patch is applied)\n");
            return 0;
        }
    }
    return 1;
}
static int judge(u64 s)
{
    const u8 *got = guard_now + (cs_sites[s].va - CS_GUARD_VA);
    return same(got, cs_sites[s].stock, 4) ? 0 : same(got, cs_sites[s].changed, 4) ? 1 : 2;
}
static void report(u64 s, int j)
{
    puts_("  site "); putaddr(cs_sites[s].va); puts_(j == 0 ? " STOCK " : j == 1 ? " TARGET " : " OTHER ");
    puthex(guard_now + (cs_sites[s].va - CS_GUARD_VA), 4); puts_("\n");
    if (j == 0) n_stock++; else if (j == 1) n_target++; else n_other++;
}

#if LEVEL == 36
static void level36(void)
{
    puts_("== level 36: the sites of " CS_DESIGN ", read-only\n");
    puts_("libmpr.so load base "); putaddr(mpr_base); puts_("\n");
    int ok = guards_ok();
    if (ok) {
        puts_("libmpr.so: ELF header and the check (helper + RateCheck::GetMediaTransferRateInh) as in the 2.00 file\n");
        for (u64 s = 0; s < N_SITE; s++) report(s, judge(s));
    }
    puts_("== summary\nsites stock "); putnum(n_stock); puts_(", target "); putnum(n_target); puts_(", other "); putnum(n_other); puts_("\n");
    if (ok && !n_other && !n_target) puts_("== level 36 verdict: READY: the check is as in the file and both sites hold the stock instructions (card speed checked)\n");
    else if (ok && !n_other && !n_stock) puts_("== level 36 verdict: APPLIED: the check is as in the file and both sites hold the design's instructions (card speed not checked)\n");
    else puts_("== level 36 verdict: NOT READY: see the lines above\n");
}
#endif

#if LEVEL == 37 || LEVEL == 38
#define FROM (LEVEL == 37 ? 0 : 1)
#define TO (LEVEL == 37 ? 1 : 0)
#define VERB (LEVEL == 37 ? "apply" : "put back")
static u8 todo[N_SITE];

static int write_site(u64 s, int which)
{
    const u8 *w = which ? cs_sites[s].changed : cs_sites[s].stock;
    u8 got[4];
    u64 at = mpr_base + cs_sites[s].va;
    return mem_put(at, w, 4) && mem_get(at, got, 4) && same(got, w, 4);
}
static void level37(void)
{
    u32 n_todo = 0;
    int failed = 0, undo_bad = 0;
    puts_("== level " STR(LEVEL) ": "); puts_(VERB); puts_(" the sites of " CS_DESIGN "\n");
    puts_("libmpr.so load base "); putaddr(mpr_base); puts_("\n");
    if (!guards_ok()) { puts_("!! nothing is written\n"); return; }
    for (u64 s = 0; s < N_SITE; s++) {
        int j = judge(s);
        todo[s] = 0;
        report(s, j);
        if (j == 2) { puts_("!! site "); putaddr(cs_sites[s].va); puts_(" holds neither instruction; nothing is written\n"); return; }
        if (j == FROM) { todo[s] = 1; n_todo++; }
    }
    puts_("checks passed: the check is as in the file and every site holds one of the two instructions\n");
    if (!n_todo) { puts_("NOTHING TO DO: every site already holds the target bytes ("); puts_(VERB); puts_(")\n"); return; }
    for (u64 k = 0; k < N_SITE && !failed; k++) {
        u64 s = LEVEL == 37 ? k : N_SITE - 1 - k;
        if (todo[s] != 1) continue;
        todo[s] = 2;
        if (write_site(s, TO)) { puts_("site "); putaddr(cs_sites[s].va); puts_(": written and read back\n"); }
        else { puts_("!! site "); putaddr(cs_sites[s].va); puts_(": the write through /proc/self/mem failed or is not seen\n"); failed = 1; }
    }
    if (!failed) { puts_("DONE: every site holds the target bytes ("); puts_(VERB); puts_(")\n"); return; }
    for (u64 k = 0; k < N_SITE; k++) {
        u64 s = LEVEL == 37 ? N_SITE - 1 - k : k;
        if (todo[s] != 2) continue;
        if (write_site(s, FROM)) { puts_("undo site "); putaddr(cs_sites[s].va); puts_(": put back\n"); }
        else { puts_("!! undo site "); putaddr(cs_sites[s].va); puts_(": NOT put back\n"); undo_bad = 1; }
    }
    puts_(undo_bad ? "UNDO INCOMPLETE: the camera's memory may be partly changed; cold boot the camera before anything else\n"
                   : "NOT DONE: a step failed; every site this run touched was put back\n");
}
#endif

static void run(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    puts_("readcheck 1 level "); putnum(LEVEL); puts_("\neuid "); putnum(sys_geteuid()); puts_("\n");
    puts_("a6700cardspeed " CS_DESIGN " for ILCE-6700 2.00, level " STR(LEVEL));
    puts_(LEVEL == 36 ? ": read-only check\n" : LEVEL == 37 ? ": apply\n" : ": put back\n");
    maps_len = read_maps();
    if (!maps_len) puts_("!! /proc/self/maps cannot be read\n");
    mpr_base = maps_scan("/libmpr.so", 0, 0, 0, 0);
    i64 m = sys_open("/proc/self/mem", LEVEL == 36 ? F_RDONLY : F_RDWR, 0);
    if (m < 0) { puts_("!! /proc/self/mem open failed "); putnum(m); puts_("; nothing is written\n"); }
    else {
        pm = (int)m;
#if LEVEL == 36
        level36();
#else
        level37();
#endif
        sys_close(pm);
        pm = -1;
    }
    puts_("== done\n");
    sys_close((int)fd);
    out_fd = -1;
}

__attribute__((constructor)) static void a6700cardspeed_ctor(void) { run(); }
