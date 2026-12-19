/* SPDX-License-Identifier: GPL-3.0-only */
/* Freestanding AArch64 RAM-only helper for ILCE-6700 2.00 Power-Off Shutter Curtain.
 *
 * Strictly volatile RAM only (zero flash writes, zero /dev/mem).
 * Research credit: Mehanna98/Project-Wildcard-a6700 (src/a6700_features_spec.h).
 * Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
 *
 * Build with -DLEVEL=1 (apply) or -DLEVEL=0 (putback).
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

#ifndef LEVEL
#define LEVEL 1
#endif

enum {
    PAGE = 4096,
    AT_FDCWD = -100,
    O_RDONLY = 0,
    O_WRONLY_CREAT_EXCL = 0xc1,
    PROT_READ = 1,
    PROT_WRITE = 2,
    PROT_EXEC = 4,
    SYS_OPENAT = 56,
    SYS_CLOSE = 57,
    SYS_READ = 63,
    SYS_WRITE = 64,
    SYS_MPROTECT = 226,
};

struct byte_guard {
    u64 va;
    u8 len;
    u8 bytes[16];
};

struct byte_write {
    u64 va;
    u8 old_val;
    u8 new_val;
    u8 ro_page; /* 1 = PT_LOAD[0] RX/RO, needs mprotect RW->RO */
};

struct excl_pair {
    u64 cnt_va;
    u64 flg_va;
};

static const u64 MAP_PID_SUPPORT_VA = 0x138bd888UL;
static const u32 TARGET_PIDS[2] = {0x4bbU, 0x6b2U};

#if LEVEL
static const struct excl_pair EXCL_PAIRS[6] = {
    {0x08cf8434UL, 0x08d37374UL}, /* 0x4bb node 2269  */
    {0x08d08c54UL, 0x08d37375UL}, /* 0x4bb node 19173 */
    {0x08d08c58UL, 0x08d37376UL}, /* 0x4bb node 19174 */
    {0x08cf893cUL, 0x08d39590UL}, /* 0x6b2 node 2591  */
    {0x08d0ba50UL, 0x08d39591UL}, /* 0x6b2 node 22116 */
    {0x08d0ba54UL, 0x08d39592UL}, /* 0x6b2 node 22117 */
};
#endif

static const struct byte_guard GUARDS[19] = {
    {0x00000000UL, 16, {0x7f,0x45,0x4c,0x46,0x02,0x01,0x01,0x03,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}},
    {0x03f17330UL, 4,  {0xbb,0x04,0x00,0x00}},
    {0x03f17335UL, 3,  {0x00,0x00,0x00}},
    {0x03f17738UL, 4,  {0xb2,0x06,0x00,0x00}},
    {0x03f1773dUL, 3,  {0x00,0x00,0x00}},
    {0x04beeb8cUL, 4,  {0x01,0x00,0x00,0x00}},
    {0x04beeb91UL, 3,  {0x00,0x00,0x00}},
    {0x04c2d8eeUL, 4,  {0x01,0x00,0x00,0x00}},
    {0x04c2d8f3UL, 3,  {0x00,0x00,0x00}},
    {0x04c2ff96UL, 4,  {0x01,0x00,0x00,0x00}},
    {0x04c2ff9bUL, 3,  {0x00,0x00,0x00}},
    {0x04c30036UL, 4,  {0x01,0x00,0x00,0x00}},
    {0x04c3003bUL, 3,  {0x00,0x00,0x00}},
    {0x04c362b6UL, 4,  {0x01,0x00,0x00,0x00}},
    {0x04c362bbUL, 3,  {0x00,0x00,0x00}},
    {0x04c3d956UL, 4,  {0x01,0x00,0x00,0x00}},
    {0x04c3d95bUL, 3,  {0x00,0x00,0x00}},
    {0x04c3d9f6UL, 4,  {0x01,0x00,0x00,0x00}},
    {0x04c3d9fbUL, 3,  {0x00,0x00,0x00}},
};

static const struct byte_write WRITES[9] = {
    {0x03f17334UL, 0x00, 0x01, 1},
    {0x03f1773cUL, 0x00, 0x01, 1},
    {0x04beeb90UL, 0x00, 0x01, 0},
    {0x04c2d8f2UL, 0x00, 0x01, 0},
    {0x04c2ff9aUL, 0x00, 0x01, 0},
    {0x04c3003aUL, 0x00, 0x01, 0},
    {0x04c362baUL, 0x00, 0x01, 0},
    {0x04c3d95aUL, 0x00, 0x01, 0},
    {0x04c3d9faUL, 0x00, 0x01, 0},
};

#ifdef HOST_TEST
extern long sc(long n, long a, long b, long c, long d, long e, long f);
#else
static long sc(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 asm("x8") = n;
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    register long x3 asm("x3") = d;
    register long x4 asm("x4") = e;
    register long x5 asm("x5") = f;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                 : "memory");
    return x0;
}
#endif

static void out_str(long fd, const char *s)
{
    u64 n = 0;
    while (s[n]) ++n;
    while (n) {
        long w = sc(SYS_WRITE, fd, (long)s, (long)n, 0, 0, 0);
        if (w == -4) continue;
        if (w <= 0) break;
        s += w;
        n -= (u64)w;
    }
}

static void out_hex(long fd, u64 v)
{
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 15; i >= 0; --i) {
        buf[2 + i] = "0123456789abcdef"[v & 0xf];
        v >>= 4;
    }
    buf[18] = 0;
    out_str(fd, buf);
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int line_ends_with(const char *s, u64 len, const char *suffix)
{
    u64 slen = 0;
    while (suffix[slen]) ++slen;
    if (len < slen) return 0;
    for (u64 i = 0; i < slen; ++i) {
        if (s[len - slen + i] != suffix[i]) return 0;
    }
    return 1;
}

static int parse_maps_line_base(const char *line, u64 len, const char *suffix, u64 *out_base)
{
    if (!line_ends_with(line, len, suffix)) return 0;
    /* Must be file offset 00000000 mapping so base matches ELF VA 0. */
    u64 i = 0, base = 0;
    while (i < len) {
        int d = hex_val(line[i]);
        if (d < 0) break;
        base = (base << 4) | (u64)d;
        ++i;
    }
    if (i == 0 || i >= len || line[i] != '-') return 0;
    while (i < len && line[i] != ' ') ++i; /* end addr */
    if (i < len) ++i;
    while (i < len && line[i] != ' ') ++i; /* perms */
    if (i < len) ++i;
    u64 off = 0, od = 0;
    while (i < len) {
        int d = hex_val(line[i]);
        if (d < 0) break;
        off = (off << 4) | (u64)d;
        ++od;
        ++i;
    }
    if (od == 0 || off != 0) return 0;
    *out_base = base;
    return 1;
}

static u64 find_lib_base(const char *suffix)
{
    long fd = sc(SYS_OPENAT, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0, 0, 0);
    if (fd < 0) return 0;
    char buf[4096];
    char line[512];
    u64 lpos = 0, found = 0;
    while (!found) {
        long r = sc(SYS_READ, fd, (long)buf, (long)sizeof(buf), 0, 0, 0);
        if (r == -4) continue;
        if (r <= 0) break;
        for (long i = 0; i < r; ++i) {
            if (buf[i] == '\n') {
                if (parse_maps_line_base(line, lpos, suffix, &found)) break;
                lpos = 0;
            } else if (lpos < sizeof(line) - 1) {
                line[lpos++] = buf[i];
            }
        }
    }
    sc(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    return found;
}

struct umap_node {
    struct umap_node *next;
    u32 key;
    u8 val;
};

struct umap_hdr {
    struct umap_node **buckets;
    u64 bucket_count;
};

static int set_live_pid_support(u64 base, u32 pid, u8 want)
{
    const struct umap_hdr *m = (const struct umap_hdr *)(base + MAP_PID_SUPPORT_VA);
    if (!m->buckets || m->bucket_count == 0 || m->bucket_count > 0x100000UL) return 0;
    u64 idx = (u64)pid % m->bucket_count;
    struct umap_node *n = m->buckets[idx];
    for (unsigned step = 0; n && step < 128; ++step) {
        if (n->key == pid) {
            n->val = want;
            return 1;
        }
        n = n->next;
    }
    return 0;
}

static int apply_poweroff(u64 base, long fd)
{
    /* 1. Verify all 19 guards before writing anything. */
    for (unsigned i = 0; i < 19; ++i) {
        const volatile u8 *p = (const volatile u8 *)(base + GUARDS[i].va);
        for (unsigned j = 0; j < GUARDS[i].len; ++j) {
            if (p[j] != GUARDS[i].bytes[j]) {
                out_str(fd, "NOT DONE: guard mismatch at ");
                out_hex(fd, GUARDS[i].va);
                out_str(fd, "\n");
                return 0;
            }
        }
    }

    /* 2. Verify all 9 bytes match expected pre-state. */
    for (unsigned i = 0; i < 9; ++i) {
        u8 cur = *(const volatile u8 *)(base + WRITES[i].va);
        u8 expect = LEVEL ? WRITES[i].old_val : WRITES[i].new_val;
        if (cur != expect) {
            out_str(fd, "NOT DONE: unexpected byte at ");
            out_hex(fd, WRITES[i].va);
            out_str(fd, "\n");
            return 0;
        }
    }

    /* 3. Write 9 static bytes (mprotect RW->RO for .rodata pages). */
    for (unsigned i = 0; i < 9; ++i) {
        u64 addr = base + WRITES[i].va;
        u64 page = addr & ~(u64)(PAGE - 1);
        if (WRITES[i].ro_page) {
            if (sc(SYS_MPROTECT, (long)page, PAGE, PROT_READ | PROT_WRITE, 0, 0, 0) < 0) {
                out_str(fd, "NOT DONE: mprotect RW failed at ");
                out_hex(fd, WRITES[i].va);
                out_str(fd, "\n");
                return 0;
            }
        }
        *(volatile u8 *)addr = LEVEL ? WRITES[i].new_val : WRITES[i].old_val;
        if (WRITES[i].ro_page) {
            sc(SYS_MPROTECT, (long)page, PAGE, PROT_READ | PROT_EXEC, 0, 0, 0);
        }
    }

    /* 4. Update live MAP_PID_SUPPORT_VA entries for 0x4bb and 0x6b2. */
    unsigned map_ok = 0;
    for (unsigned i = 0; i < 2; ++i) {
        map_ok += (unsigned)set_live_pid_support(base, TARGET_PIDS[i], (u8)(LEVEL ? 1 : 0));
    }

    /* 5. On apply, safely decrement-by-1 the 6 live .bss exclusion pairs. */
#if LEVEL
    unsigned excl_dec = 0;
    for (unsigned i = 0; i < 6; ++i) {
        volatile u32 *cnt = (volatile u32 *)(base + EXCL_PAIRS[i].cnt_va);
        volatile u8 *flg = (volatile u8 *)(base + EXCL_PAIRS[i].flg_va);
        if (*cnt > 0) {
            u32 nv = *cnt - 1;
            *cnt = nv;
            if (nv == 0) *flg = 0;
            ++excl_dec;
        }
    }
#endif

    out_str(fd, LEVEL ? "DONE: poweroff-curtain applied (RAM only, 9/9 static"
                      : "DONE: poweroff-curtain reverted (RAM only, 9/9 static");
    out_str(fd, map_ok == 2 ? ", 2/2 map" : ", map partial");
#if LEVEL
    out_str(fd, excl_dec == 6 ? ", 6/6 excl)\n" : ", excl partial)\n");
#else
    out_str(fd, "; cold boot restores .bss excl counters)\n");
#endif
    return 1;
}

#ifndef HOST_TEST
__attribute__((constructor)) static void go(void)
{
    long fd = sc(SYS_OPENAT, AT_FDCWD,
                 (long)"/tmp_wbshd/wildcard_poweroff_result.txt",
                 O_WRONLY_CREAT_EXCL, 0644, 0, 0);
    if (fd < 0) return;
    out_str(fd, LEVEL ? "== a6700 2.00 wildcard poweroff-curtain APPLY (OFFLINE-EMULATED ONLY)\n"
                      : "== a6700 2.00 wildcard poweroff-curtain PUTBACK (OFFLINE-EMULATED ONLY)\n");
    u64 base = find_lib_base("/appFw.so");
    if (!base) {
        out_str(fd, "NOT DONE: /appFw.so not found in /proc/self/maps\n");
    } else {
        apply_poweroff(base, fd);
    }
    sc(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
}
#endif
