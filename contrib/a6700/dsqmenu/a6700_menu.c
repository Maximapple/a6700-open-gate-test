/* dsqmenu_a6700_v1, A6700 (ILCE-6700) firmware 2.00 (OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL HARDWARE):
 * Freestanding position-independent AArch64 block behind the De-Squeeze Display menu item (volatile RAM-only, zero flash writes).
 *
 * Architecture matching dsqmenu_s3_v1 & dsqmenu_zve10m2_v1, adapted to A6700 2.00:
 *   - native   Sony's own De-Squeeze commit/apply/setter are NOT referenced anywhere in this block. Only SONY_GET (leaf 1331 +0x68)
 *              is called read-only after checking its first 8 instructions match the firmware file.
 *   - rows     A6700 0xa0-byte option rows in appFw RELRO: text id at +0x04, help id at +0x0c (ROW_TEXT / ROW_HELP from pool_a6700.h).
 *   - movie    Rear 3:2 LCD (panel 1, 720x480 physical / 640x480 widget grid), EVF 4:3, HDMI 16:9. Line A (0x1f5f9c), line B (0x1f61a4,
 *              with candidate 9 = stock 9/16), and AF/tracking frame tables T0 (0xe99e68), T1 (0xe99ec8).
 *   - stills   SS bypass (0x1f5f4c), SF table_1[0..2] (0x1f5fb0..0x1f5fb8), SK (0x1f61b8), SJ (0x1f6184), ST0 (0xe99e50), ST1 (0xe99eb0).
 *              Pre-check SS..SJ; on off (t == 0) restore SJ first, then SS, SF, SK, ST0..ST1; on non-zero first update SS, SF, SK, ST0..ST1, then SJ.
 *
 * The block's header is first; the builder writes entry offsets and the rows copy; the helper sets H.base and H.data.
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;

typedef void *(*dlsym_t)(void *handle, const char *name);
typedef u32 *(*mode_t_)(void);
typedef void (*layout_t)(void *in, void *out);
typedef u64 (*alloc_t)(u32 size, u32 *handle);
typedef u64 (*free_t)(u32 handle);
typedef u32 (*xfer_t)(u32 dir, u64 src, u64 dst, u32 size);
typedef int (*mktext_t)(void *table, const char *text, void *record_ptr);
typedef u32 (*sget_t)(void);

struct desc { u32 line; unsigned char base, ng, ncand, nw; u16 g, c; };
struct label { u32 row, text, help; char s[12]; };
#include "pool.h"

struct hdr {
    u32 magic, version;
    u64 base;
    u64 data;
    u32 e_avail, e_get, e_set, e_commit, rows, nrows;
    u32 e_cond, pad[3];
};

struct data { u32 staged, gets, commits, last, label, label_id, native, natives; u64 rec[2 * NLABELS]; };

__attribute__((section(".text.0hdr"), used)) static const volatile struct hdr H = {
    MAGIC, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, { 0, 0, 0 }
};

#define FN(type, addr) ((type)(H.base + (addr)))
#define DATA() ((volatile struct data *)H.data)

#define NONE 99u
#define ANY 98u
#define READ 97u

static inline long sc1(long n, long a)
{
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}
static inline long sc2(long n, long a, long b)
{
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}
static inline long sc3(long n, long a, long b, long c)
{
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}
static inline long sc4(long n, long a, long b, long c, long d)
{
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}
static inline long sc6(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 __asm__("x8") = n, x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

struct ctx { xfer_t xfer; u64 phys; volatile u32 *buf; };

__attribute__((noinline)) static u32 rd(const struct ctx *c, u64 line)
{
    for (u32 k = 0; k < 16; k++) c->buf[k] = 0xeeeeeeeeu;
    return c->xfer(0, line, c->phys, 64);
}

__attribute__((noinline)) static u32 upd(const struct ctx *c, u32 d, u32 want, u32 next)
{
    const struct desc *D = &DESC[d];
    const u32 *g = POOL + D->g, *cand = POOL + D->c;
    volatile u32 *w = c->buf + D->base;
    u32 nw = D->nw, m = NONE;
    if (rd(c, D->line)) return NONE;
    for (u32 k = 0; k < D->ng; k++)
        if (w[(int)g[2 * k]] != g[2 * k + 1]) return NONE;
    for (u32 k = 0; k < D->ncand && m == NONE; k++) {
        u32 same = want == ANY || want == k;
        for (u32 i = 0; i < nw; i++)
            if (w[i] != cand[k * nw + i]) same = 0;
        if (same) m = k;
    }
    if (m == NONE || next == NONE) return m;
    cand += next * nw;
    for (u32 i = 0; i < nw; i++) w[i] = cand[i];
    if (c->xfer(1, c->phys, D->line, 64) || rd(c, D->line)) return NONE;
    for (u32 i = 0; i < nw; i++)
        if (w[i] != cand[i]) return NONE;
    return next;
}

static u32 sysmode(void)
{
    u32 *m = FN(mode_t_, APPFW_SYSTEM_MODE)();
    return m ? *m : 0;
}

__attribute__((noinline)) static u32 stills(const struct ctx *c, u32 s, u32 t)
{
    u32 n = 0;
    for (u32 d = D_SS; d <= D_SJ; d++)
        if (upd(c, d, d == D_SK ? s : ANY, NONE) == NONE) return 0;
    if (!t) {
        if (upd(c, D_SJ, ANY, 0) == NONE) return n;
        n = 2;
    }
    if (upd(c, D_SS, ANY, t) == NONE) return n;
    n = 2;
    if (upd(c, D_SF, ANY, t) == NONE) return n;
    if (upd(c, D_SK, s, t) == NONE) return n;
    for (u32 d = D_ST0; d <= D_STLAST; d++)
        upd(c, d, ANY, t);
    if (t && upd(c, D_SJ, ANY, t) == NONE) return n;
    return 1;
}

__attribute__((noinline)) static u32 lines(u32 target)
{
    static const char s_alloc[] = "_Z9dmm_allocjPj", s_free[] = "_Z8dmm_freej", s_xfer[] = "sen_dma_transfer";
    static const char s_mem[] __attribute__((aligned(8))) = "/dev/mem";
    struct ctx c;
    dlsym_t dl = FN(dlsym_t, APPFW_DLSYM);
    alloc_t alloc = (alloc_t)dl(0, s_alloc);
    free_t dfree = (free_t)dl(0, s_free);
    c.xfer = (xfer_t)dl(0, s_xfer);
    if (!alloc || !dfree || !c.xfer) return NONE;
    u32 handle = 0;
    u64 phys = c.phys = alloc(4096, &handle);
    if (!phys) return NONE;
    u32 out = NONE, wrote = 0;
    if (!(phys & 0x3f) && phys >= 0x400000000UL && phys + 4096 <= 0x500000000UL) {
        long fd = sc3(56, -100, (long)s_mem, 2 | 0x101000);
        if (fd >= 0) {
            u64 lead = phys & 0xfff, maplen = (lead + 4096 + 0xfff) & ~0xfffUL;
            long m = sc6(222, 0, (long)maplen, 3, 1, fd, (long)(phys - lead));
            if ((m & 0xfff) == 0 && (unsigned long)m < 0xfffffffffffff000UL) {
                c.buf = (volatile u32 *)(m + (long)lead);
                u32 movie = sysmode() == 3;
                u32 now_m = upd(&c, D_B, ANY, NONE), now_s = upd(&c, D_SK, ANY, NONE);
                if (target == READ) out = movie ? now_m : now_s;
                else {
                    u32 ok_m = 0, ok_s = 0;
                    if (now_m <= STATES) {
                        if (now_m == target) ok_m = 1;
                        else if (upd(&c, D_A, now_m, target) != NONE && upd(&c, D_B, now_m, target) != NONE) {
                            ok_m = 1;
                            wrote = 1;
                            for (u32 t = D_T0; t <= D_TLAST; t++)
                                upd(&c, t, ANY, target);
                        }
                    }
                    if (now_s < STATES) {
                        if (now_s == target) ok_s = 1;
                        else {
                            u32 r = stills(&c, now_s, target);
                            if (r) wrote = 1;
                            ok_s = r == 1;
                        }
                    }
                    if (movie ? ok_m : ok_s) out = target;
                }
                sc2(215, m, (long)maplen);
            }
            sc1(57, fd);
        }
    }
    dfree(handle);
    __asm__("" : "+r"(wrote));
    if (wrote) {
        volatile u32 io[16];
        for (u32 k = 0; k < 16; k++) io[k] = 0;
        FN(layout_t, APPFW_VDF_LAYOUT)((void *)io, (void *)(io + 12));
    }
    return out;
}

__attribute__((noinline)) static u32 label_make(void)
{
    static const char s_inst[] = "_ZN2ux6resmgr15ResourceManager15sys_getInstanceEv";
    static const char s_pm[] __attribute__((aligned(8))) = "/proc/self/mem";
    volatile struct data *d = DATA();
    u64 a = (u64)FN(dlsym_t, APPFW_DLSYM)(0, s_inst);
    u64 lb = a - LIBOBJ_INST;
    if (!a || (lb & 0xfff)) return 2;
    for (u32 k = 0; k < 7; k++)
        if (((const volatile u32 *)(lb + LIBOBJ_INST))[k] != G_INST[k]) return 2;
    for (u32 k = 0; k < 8; k++)
        if (((const volatile u32 *)(lb + LIBOBJ_MKTEXT))[k] != G_MKTEXT[k]) return 2;
    u64 impl = *(const volatile u64 *)(lb + LIBOBJ_IMPL);
    u64 table = impl ? *(const volatile u64 *)(impl + 0x20) : 0;
    if (!table) return 3;
    for (u32 k = 0; k < NLABELS; k++) {
        u64 row = H.base + LABELS[k].row;
        u32 t = *(const volatile u32 *)(row + ROW_TEXT), h = *(const volatile u32 *)(row + ROW_HELP);
        if (!(t == LABELS[k].text || (t >> 24) == 1) || !(h == LABELS[k].help || (h >> 24) == 1)) return 4;
    }
    long fd = sc3(56, -100, (long)s_pm, 2);
    if (fd < 0) return 5;
    u32 code = 1;
    for (u32 k = 0; k < NLABELS && code == 1; k++) {
        int id = ((mktext_t)(lb + LIBOBJ_MKTEXT))((void *)table, LABELS[k].s, (void *)&d->rec[2 * k]);
        if (id == -1 || ((u32)id >> 24) != 1) { code = 3; break; }
        if (!k) d->label_id = (u32)id;
        volatile u32 v = (u32)id;
        u64 row = H.base + LABELS[k].row;
        if (sc4(68, fd, (long)&v, 4, (long)(row + ROW_TEXT)) != 4 || sc4(68, fd, (long)&v, 4, (long)(row + ROW_HELP)) != 4) code = 5;
    }
    sc1(57, fd);
    return code;
}

static void label(void)
{
    volatile struct data *d = DATA();
    if (d->label) return;
    d->label = 9;
    d->label = label_make();
}

static u32 shooting(void)
{
    u32 m = sysmode();
    return m == 2 || m == 3;
}

__attribute__((noinline)) static u32 native_read(void)
{
    const volatile u32 *p = (const volatile u32 *)(H.base + SONY_GET);
    for (u32 k = 0; k < 8; k++)
        if (p[k] != G_SGET[k]) return 2;
    return FN(sget_t, SONY_GET)() ? 1 : 0;
}

u32 dsq_avail(void)
{
    label();
    return !shooting();
}

u32 dsq_get(void)
{
    volatile struct data *d = DATA();
    label();
    u32 s = d->staged;
    d->gets++;
    if (s) return s - 1;
    u32 now = lines(READ);
    d->last = now;
    return now < STATES ? now : 0;
}

void dsq_set(u32 raw)
{
    label();
    if (raw < STATES) DATA()->staged = raw + 1;
}

u32 dsq_commit(u32 alias)
{
    volatile struct data *d = DATA();
    label();
    u32 t = NONE;
    for (u32 k = 0; k < STATES; k++)
        if (ALIAS[k] == alias) t = k;
    d->staged = 0;
    d->commits++;
    if (t >= STATES || !shooting()) {
        d->native = 4;
        return 0;
    }
    u32 n = native_read();
    d->native = n;
    if (n == 1) d->natives++;
    u32 r = lines(t);
    d->last = r;
    return r == t;
}
