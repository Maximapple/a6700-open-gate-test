/* nrmenu_a6700_v1 (ILCE-6700 / A6700 2.00, offline-emulated only, volatile RAM):
 * freestanding AArch64 PB_BLOCK behind Custom Key > Shooting (Tab 0 grp 3, 0x376ac5c gid=3, slot 5)
 * driving leaf 927 (0x4bb3bb8, setting 0x69c, rows 2756..2760).
 *
 * Uses the async/cache-safe v2 architecture:
 *   - nr_avail() and nr_get() perform zero DMA, DMM, or /dev/mem calls (cached d->active).
 *   - nr_commit() uses appFw.so's _Z9dmm_allocjPj, _Z8dmm_freej, and sen_dma_transfer (via dlsym)
 *     to read/write only the three verified 64-byte coprocessor NR lines in cpapp-b.bin:
 *       - CamNrv 3DNR:   0x004b2a00 (word +3 @ 0x004b2a0c; adjacent words +2, +4 guarded)
 *       - CamNrs Spatial: 0x00380d80 (word +10 @ 0x00380da8; adjacent words +9, +11 guarded)
 *       - LIM28 clamp:   0x0038b1c0 (word +0 @ 0x0038b1c0; adjacent words +1, +2 guarded)
 *   - Runtime labels: leaf 927 +0x00 ("Video NR") + rows 2756..2760 +0x04 ("Stock NR", ...).
 *   - Null-guarded sysmode().
 * Zero flash writes, zero Backup.bin / BKID writes, zero /etc/ld.so.preload.
 */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

typedef void *(*dlsym_t)(void *handle, const char *name);
typedef u32 *(*mode_t_)(void);
typedef u64 (*alloc_t)(u32 size, u32 *handle);
typedef u64 (*free_t)(u32 handle);
typedef u32 (*xfer_t)(u32 dir, u64 src, u64 dst, u32 size);
typedef int (*mktext_t)(void *table, const char *text, void *record_ptr);

#define MAGIC             0x554E524Eu
#define APPFW_DLSYM       0x176b3d0UL
#define APPFW_SYSTEM_MODE 0x2f8cab8UL
#define LIBOBJ_INST       0x18dfccUL
#define LIBOBJ_MKTEXT     0x13da88UL
#define LIBOBJ_IMPL       0x330390UL

#define LINE_NRV          0x004B2A00ULL
#define WORD_NRV          3u
#define NRV_GUARD2        0x9e02d008u
#define NRV_GUARD4        0xf47f2a01u
#define NRV_STOCK         0xd00a2a02u
#define NRV_BYPASS        0xbf00e003u

#define LINE_NRS          0x00380D80ULL
#define WORD_NRS          10u
#define NRS_GUARD9        0xf899e0f1u
#define NRS_GUARD11       0xd01c2902u
#define NRS_STOCK         0xb1f11179u
#define NRS_BYPASS        0xe7f61179u

#define LINE_LIM          0x0038B1C0ULL
#define WORD_LIM          0u
#define LIM_GUARD1        0x60282000u
#define LIM_GUARD2        0x0182f891u
#define LIM_STOCK         0xd1012801u
#define LIM_BYPASS        0xbf002801u

#define STATES            5u
#define NLABELS           6u
#define NONE              99u
#define READ              97u

struct label { u32 text_va, help_va, text, help; char s[16]; };

static const u32 ALIAS[STATES]   = { 2756u, 2757u, 2758u, 2759u, 2760u };
static const u32 NRV_VAL[STATES] = { NRV_STOCK, NRV_BYPASS, NRV_BYPASS, NRV_BYPASS, NRV_STOCK };
static const u32 NRS_VAL[STATES] = { NRS_STOCK, NRS_BYPASS, NRS_BYPASS, NRS_STOCK,  NRS_BYPASS };
static const u32 LIM_VAL[STATES] = { LIM_STOCK, LIM_STOCK,  LIM_BYPASS, LIM_STOCK,  LIM_STOCK };

static const struct label LABELS[NLABELS] = {
    { 0x4bb3bb8u, 0u, 0x021c6e74u, 0u, "Video NR" },
    { 0x4bb66e4u, 0u, 0x0204e86bu, 0u, "Stock NR" },
    { 0x4bb6784u, 0u, 0x0204e05eu, 0u, "NR Off" },
    { 0x4bb6824u, 0u, 0x0204e05du, 0u, "NR+LIM Off" },
    { 0x4bb68c4u, 0u, 0x0204e777u, 0u, "3DNR Off" },
    { 0x4bb6964u, 0u, 0x0204e778u, 0u, "Spatial Off" },
};

static const u32 G_INST[7]   = { 0xf0000d00u, 0xf941c800u, 0xf100001fu, 0xf0000d00u, 0x910e6000u, 0x9a9f1000u, 0xd65f03c0u };
static const u32 G_MKTEXT[8] = { 0xa9bb7bfdu, 0x910003fdu, 0xa90153f3u, 0xaa0003f4u, 0xaa0103e0u, 0xa9025bf5u, 0xaa0103f5u, 0xaa0203f6u };

struct hdr {
    u32 magic, version;
    u64 base;
    u64 data;
    u32 e_avail, e_get, e_set, e_commit, rows, nrows;
    u32 e_cond, pad[3];
};

struct data {
    u32 staged, gets, commits, last, label, label_id, active, reserved1;
    u64 rec[2 * NLABELS];
};

__attribute__((section(".text.0hdr"), used)) static const volatile struct hdr H = {
    MAGIC, 1, 0, 0,
    NR_E_AVAIL, NR_E_GET, NR_E_SET, NR_E_COMMIT, 0, STATES,
    NR_E_COND, { 0, 0, 0 }
};

#define FN(type, addr) ((type)(H.base + (addr)))
#define DATA() ((volatile struct data *)H.data)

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

static u32 sysmode(void)
{
    u32 *m = FN(mode_t_, APPFW_SYSTEM_MODE)();
    return m ? *m : 0u;
}

static u32 shooting(void)
{
    u32 m = sysmode();
    return m == 2 || m == 3;
}

__attribute__((noinline)) static u32 nr_rd(xfer_t xfer, u64 phys, volatile u32 *buf, u64 line)
{
    for (u32 k = 0; k < 16; k++) buf[k] = 0xeeeeeeeeu;
    return xfer(0, line, phys, 64);
}

__attribute__((noinline)) static u32 nr_line_set(xfer_t xfer, u64 phys, volatile u32 *buf, u64 line, u32 word_idx, u32 g_idx0, u32 g_val0, u32 g_idx1, u32 g_val1, u32 want)
{
    if (nr_rd(xfer, phys, buf, line) || buf[g_idx0] != g_val0 || buf[g_idx1] != g_val1) return 0u;
    if (buf[word_idx] == want) return 1u;
    buf[word_idx] = want;
    if (xfer(1, phys, line, 64) || nr_rd(xfer, phys, buf, line)) return 0u;
    return (buf[g_idx0] == g_val0 && buf[g_idx1] == g_val1 && buf[word_idx] == want) ? 1u : 0u;
}

__attribute__((noinline)) static u32 nr_lines(u32 target)
{
    static const char s_alloc[] = "_Z9dmm_allocjPj", s_free[] = "_Z8dmm_freej", s_xfer[] = "sen_dma_transfer";
    static const char s_mem[] __attribute__((aligned(8))) = "/dev/mem";
    dlsym_t dl = FN(dlsym_t, APPFW_DLSYM);
    alloc_t alloc = (alloc_t)dl(0, s_alloc);
    free_t dfree = (free_t)dl(0, s_free);
    xfer_t xfer = (xfer_t)dl(0, s_xfer);
    if (!alloc || !dfree || !xfer) return NONE;

    u32 handle = 0;
    u64 phys = alloc(4096, &handle);
    if (!phys) return NONE;
    u32 out = NONE;
    if (!(phys & 0x3fULL) && phys >= 0x400000000ULL && phys + 4096ULL <= 0x500000000ULL) {
        long fd = sc3(56, -100, (long)s_mem, 2 | 0x101000);
        if (fd >= 0) {
            u64 lead = phys & 0xfffULL, maplen = (lead + 4096ULL + 0xfffULL) & ~0xfffULL;
            long m = sc6(222, 0, (long)maplen, 3, 1, fd, (long)(phys - lead));
            if ((m & 0xfffL) == 0 && (u64)m < 0xfffffffffffff000ULL) {
                volatile u32 *buf = (volatile u32 *)(m + (long)lead);
                if (target == READ) {
                    u32 cur_nrv = 0u, cur_nrs = 0u, cur_lim = 0u;
                    if (!nr_rd(xfer, phys, buf, LINE_NRV) && buf[2] == NRV_GUARD2 && buf[4] == NRV_GUARD4) {
                        cur_nrv = buf[WORD_NRV];
                        if (!nr_rd(xfer, phys, buf, LINE_NRS) && buf[9] == NRS_GUARD9 && buf[11] == NRS_GUARD11) {
                            cur_nrs = buf[WORD_NRS];
                            if (!nr_rd(xfer, phys, buf, LINE_LIM) && buf[1] == LIM_GUARD1 && buf[2] == LIM_GUARD2) {
                                cur_lim = buf[WORD_LIM];
                                for (u32 k = 0; k < STATES; k++) {
                                    if (NRV_VAL[k] == cur_nrv && NRS_VAL[k] == cur_nrs && LIM_VAL[k] == cur_lim) { out = k; break; }
                                }
                            }
                        }
                    }
                } else if (target < STATES) {
                    u32 ok1 = nr_line_set(xfer, phys, buf, LINE_NRV, WORD_NRV, 2u, NRV_GUARD2, 4u, NRV_GUARD4, NRV_VAL[target]);
                    u32 ok2 = nr_line_set(xfer, phys, buf, LINE_NRS, WORD_NRS, 9u, NRS_GUARD9, 11u, NRS_GUARD11, NRS_VAL[target]);
                    u32 ok3 = nr_line_set(xfer, phys, buf, LINE_LIM, WORD_LIM, 1u, LIM_GUARD1, 2u, LIM_GUARD2, LIM_VAL[target]);
                    if (ok1 && ok2 && ok3) out = target;
                }
                sc2(215, m, (long)maplen);
            }
            sc1(57, fd);
        }
    }
    dfree(handle);
    return out;
}

__attribute__((noinline)) static u32 label_make(void)
{
    static const char s_inst[] = "_ZN2ux6resmgr15ResourceManager15sys_getInstanceEv";
    static const char s_pm[] __attribute__((aligned(8))) = "/proc/self/mem";
    volatile struct data *d = DATA();
    u64 a = (u64)FN(dlsym_t, APPFW_DLSYM)(0, s_inst);
    u64 lb = a - LIBOBJ_INST;
    if (!a || (lb & 0xfffULL)) return 2;
    for (u32 k = 0; k < 7; k++)
        if (((const volatile u32 *)(lb + LIBOBJ_INST))[k] != G_INST[k]) return 2;
    for (u32 k = 0; k < 8; k++)
        if (((const volatile u32 *)(lb + LIBOBJ_MKTEXT))[k] != G_MKTEXT[k]) return 2;
    u64 impl = *(const volatile u64 *)(lb + LIBOBJ_IMPL);
    u64 table = impl ? *(const volatile u64 *)(impl + 0x20) : 0;
    if (!table) return 3;
    for (u32 k = 0; k < NLABELS; k++) {
        u32 t = *(const volatile u32 *)(H.base + LABELS[k].text_va);
        if (!(t == LABELS[k].text || (t >> 24) == 1)) return 4;
        if (LABELS[k].help_va) {
            u32 h = *(const volatile u32 *)(H.base + LABELS[k].help_va);
            if (!(h == LABELS[k].help || (h >> 24) == 1)) return 4;
        }
    }
    long fd = sc3(56, -100, (long)s_pm, 2);
    if (fd < 0) return 5;
    u32 code = 1;
    for (u32 k = 0; k < NLABELS && code == 1; k++) {
        int id = ((mktext_t)(lb + LIBOBJ_MKTEXT))((void *)table, LABELS[k].s, (void *)&d->rec[2 * k]);
        if (id == -1 || ((u32)id >> 24) != 1) { code = 3; break; }
        if (!k) d->label_id = (u32)id;
        volatile u32 v = (u32)id;
        if (sc4(68, fd, (long)&v, 4, (long)(H.base + LABELS[k].text_va)) != 4)
            code = 5;
        else if (LABELS[k].help_va && sc4(68, fd, (long)&v, 4, (long)(H.base + LABELS[k].help_va)) != 4)
            code = 5;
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

u32 nr_avail(void)
{
    label();
    return !shooting();
}

u32 nr_cond(void)
{
    return 1;
}

u32 nr_get(void)
{
    volatile struct data *d = DATA();
    label();
    u32 s = d->staged;
    d->gets++;
    if (s) return s - 1u;
    u32 cur = d->active;
    return cur < STATES ? cur : 0u;
}

void nr_set(u32 raw)
{
    label();
    if (raw < STATES) DATA()->staged = raw + 1;
}

u32 nr_commit(u32 alias)
{
    volatile struct data *d = DATA();
    label();
    u32 t = NONE;
    for (u32 k = 0; k < STATES; k++)
        if (ALIAS[k] == alias) t = k;
    d->staged = 0;
    d->commits++;
    if (t >= STATES || !shooting()) return 0;
    u32 r = nr_lines(t);
    d->last = r;
    if (r == t) {
        d->active = t;
        return 1;
    }
    return 0;
}
