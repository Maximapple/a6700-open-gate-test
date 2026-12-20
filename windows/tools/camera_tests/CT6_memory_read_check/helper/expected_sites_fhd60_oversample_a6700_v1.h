/* SPDX-License-Identifier: GPL-3.0-only */
/* ILCE-6700 (A6700) FW 2.00: whole P32 Thumb-2 instructions, in address order.
 * Ported from gudelgado1's FX30 6.01 1080p oversampling patch (PR #34) and a6700-open-gate-test#21.
 * A1/A2: LiveGetMode (0x00b0d978/0x00b0d97c). A3/A4: RecGetMode (0x004b45c6/0x004b45ca).
 * Each pair changes 1080p59.94/50p drive mode in r6 and r1 from 0x0b20 (Col 4, 3x3 skip)
 * to 0x0820 (Col 1, 6K 1:1 5952x3348). Note 0x004b45c6/ca are Thumb-2 halfword aligned (addr & 3 == 2).
 * DMA rewrites full 4 KiB pages; only the site bytes may differ.
 *
 * Stock sensor-window guards (read-only precheck on APPLY):
 * Refuses to apply if Open Gate L5 (3876 rows) or T5 / ogsq_a6700_200 (3968 rows) is active,
 * because 3876/3968 rows exceed the 16.68 ms 59.94p frame budget (~18.30 / ~18.74 ms). */
#ifndef EXPECTED_SITES_FHD60_OVERSAMPLE_A6700_V1_H
#define EXPECTED_SITES_FHD60_OVERSAMPLE_A6700_V1_H

enum {
    SITE_COUNT = 4,
    SITE_PAGE_COUNT = 2,
    CODE_ANCHOR_COUNT = 3,
    SENSOR_GUARD_COUNT = 4,
    SENSOR_GUARD_PAGE_COUNT = 4,
};

struct site {
    unsigned int addr;
    unsigned int page;
    unsigned char stock[4];
    unsigned char target[4];
};

struct guard {
    unsigned int addr;
    unsigned int page;
    unsigned int len;
    unsigned char bytes[16];
};

static const unsigned int site_pages[SITE_PAGE_COUNT] = {
    0x004b4000U,
    0x00b0d000U,
};

static const struct site expected_sites[SITE_COUNT] = {
    {0x00b0d978U, 1U, {0x4f, 0xf4, 0x32, 0x66}, {0x4f, 0xf4, 0x02, 0x66}}, /* A1: LiveGetMode mov.w r6, #0xb20 -> #0x820 */
    {0x00b0d97cU, 1U, {0x4f, 0xf4, 0x32, 0x61}, {0x4f, 0xf4, 0x02, 0x61}}, /* A2: LiveGetMode mov.w r1, #0xb20 -> #0x820 */
    {0x004b45c6U, 0U, {0x4f, 0xf4, 0x32, 0x66}, {0x4f, 0xf4, 0x02, 0x66}}, /* A3: RecGetMode mov.w r6, #0xb20 -> #0x820 */
    {0x004b45caU, 0U, {0x4f, 0xf4, 0x32, 0x61}, {0x4f, 0xf4, 0x02, 0x61}}, /* A4: RecGetMode mov.w r1, #0xb20 -> #0x820 */
};

/* Surrounding Thumb-2 code anchors on site_pages[site_page] (checked in both apply and putback). */
static const struct guard code_anchors[CODE_ANCHOR_COUNT] = {
    {0x004b45b0U, 0U, 8U, {0x4f, 0xf4, 0x38, 0x61, 0x4f, 0xf4, 0x38, 0x66}}, /* RecGetMode mov.w r1, #0xb80; mov.w r6, #0xb80 */
    {0x004b4638U, 0U, 8U, {0x4f, 0xf4, 0x02, 0x66, 0x4f, 0xf4, 0x02, 0x61}}, /* RecGetMode mov.w r6, #0x820; mov.w r1, #0x820 */
    {0x00b0d982U, 1U, 8U, {0x4f, 0xf4, 0x02, 0x66, 0x4f, 0xf4, 0x02, 0x61}}, /* LiveGetMode mov.w r6, #0x820; mov.w r1, #0x820 */
};

/* Read-only stock sensor-window guards (checked on APPLY; never written). */
static const unsigned int sensor_guard_pages[SENSOR_GUARD_PAGE_COUNT] = {
    0x00dc7000U,
    0x00eb4000U,
    0x00eb5000U,
    0x010cd000U,
};

static const struct guard sensor_guards[SENSOR_GUARD_COUNT] = {
    {0x00dc7c06U, 0U, 2U, {0x96, 0x01}}, /* crop[2] (0x0820) start row 406 (L5=214, T5=94) */
    {0x00eb4d28U, 1U, 2U, {0x14, 0x0d}}, /* stream0[2] (0x0820) height 3348 (L5=3876, T5=3968) */
    {0x00eb561aU, 2U, 2U, {0x96, 0x01}}, /* lc[2] (0x0820) reg start row 406 (L5=214, T5=94) */
    {0x010cd675U, 3U, 1U, {0xe7}},       /* register matrix col 1 first_row low byte (L5=0x27, T5=0xaf) */
};

#endif
