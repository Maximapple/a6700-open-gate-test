/* Generated for vnroff_a6700_v1. Do not edit. */
/* Video NR Off (Temporal CamNrv D840 + Spatial CAMNRS/IsCamNrsDisabled, Gen-2, 3x1 B writes in cpapp-b.bin, 0 caves; 0 overlap with existing a6700 designs). OFFLINE-EMULATED ONLY. */
#define DESIGN_NAME "vnroff_a6700_v1"
#define ALL_PAGE_COUNT 3U
#define WRITE_PAGE_COUNT 3U
#define GUARD_COUNT 3U
#define WRITE_COUNT 3U
struct patch_guard { unsigned int addr; unsigned int len; const unsigned char *bytes; };
struct patch_write { unsigned int addr; unsigned int len; unsigned int page; const unsigned char *old_bytes; const unsigned char *new_bytes; };
static const unsigned int all_pages[ALL_PAGE_COUNT] = {
    0x00380000U, 0x00382000U, 0x0076c000U
};
static const unsigned int write_pages[WRITE_PAGE_COUNT] = {
    0x00380000U, 0x00382000U, 0x0076c000U
};
static const unsigned char g_0[24] = { 0x06, 0xe0, 0x00, 0x23, 0x13, 0x60, 0x4d, 0xf6, 0x40, 0x02, 0x90, 0xf8, 0x24, 0x00, 0x88, 0x50, 0x01, 0x20, 0xc1, 0xf8, 0x10, 0x09, 0x70, 0x47 };
static const unsigned char g_1[24] = { 0x39, 0x20, 0x99, 0xf8, 0x8a, 0x01, 0x01, 0x28, 0x05, 0xd1, 0x00, 0x20, 0x70, 0x82, 0xc6, 0xe9, 0x00, 0x00, 0xb0, 0x60, 0xf1, 0xe0, 0x99, 0xf8 };
static const unsigned char g_2[24] = { 0x1a, 0xf8, 0x00, 0x10, 0x03, 0x29, 0x02, 0xd2, 0x01, 0xf0, 0x01, 0x00, 0x04, 0xe0, 0x0f, 0xf6, 0x40, 0x40, 0xa6, 0xf3, 0x47, 0xf0, 0x00, 0x20 };
static const unsigned char w_old_0[1] = { 0x88 };
static const unsigned char w_new_0[1] = { 0x8b };
static const unsigned char w_old_1[1] = { 0x05 };
static const unsigned char w_new_1[1] = { 0xff };
static const unsigned char w_old_2[1] = { 0x01 };
static const unsigned char w_new_2[1] = { 0x41 };
static const struct patch_guard patch_guards[GUARD_COUNT] = {
    { 0x0076ce00U, 24U, g_0 },
    { 0x00380d90U, 24U, g_1 },
    { 0x00382710U, 24U, g_2 },
};
static const struct patch_write patch_writes[WRITE_COUNT] = {
    { 0x0076ce0eU, 1U, 2U, w_old_0, w_new_0 },
    { 0x00380d98U, 1U, 0U, w_old_1, w_new_1 },
    { 0x00382718U, 1U, 1U, w_old_2, w_new_2 },
};
