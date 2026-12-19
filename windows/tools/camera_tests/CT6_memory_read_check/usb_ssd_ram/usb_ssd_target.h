/* Per-target verified offsets for ILCE-6700 (Ver. 2.00).
 * libInfraMediaCommon.so SHA-256: dafaaf1680bd066b083b6b14ef0d650bc99721b1664a20578df97e74346dd1eb
 * libObj.so SHA-256:              a8103e850d638df2939536fb1a2fcc041320920aa3c024f7db48bc4b5b07b8a9
 *
 * NOTE: On ILCE-6700 2.00, libInfraMediaConfig.so is NOT a standalone shared library;
 * InfraMediaConfig (IMCFG VER:109) is statically linked into libObj.so, which im.elf
 * dlopens from /usr/lib/libObj.so. BSS slot 0x32f408 (GOT 0x2bf250) is set by helper
 * 0x10bd74 from the InfraMediaConfig ctor 0x10b550 (called by InfraMediaConfig_Init
 * @ 0x10b768) and read by IMCFG_Support (0x10b850) / IMCFG_Info (0x10ba24).
 */
#pragma once
#include <stdint.h>

#define TARGET_LABEL                   "A6700 2.00"
#define TARGET_DAEMON_NAME             "a6700_usb_ssd_ram"
#define TARGET_LOG_PATH                "/tmp_wbshd/usb_ssd_ram.log"
#define TARGET_LOCK_PATH               "/tmp_wbshd/usb_ssd_ram.lock"
#define TARGET_BIN_PATH                "/tmp_wbshd/a6700_usb_ssd_ram"

/* Single-slot body: target Slot 1 (0x1000) ONLY via live InfraMediaConfig match.
 * No blind TARGET_SLOT_FALLBACK — aborts safely if 0x1000 is not found in live MCFG. */
#define TARGET_MEDIA_ID                0x1000u
#define TARGET_SLOT1_ID                0x1000u
#define TARGET_REQUIRE_DISTINCT_SLOT1  0
#define TARGET_SLOT_DESC               "Slot 1"

/* Tally IPC queue not independently verified on A6700 2.00: disabled. */
#define TARGET_HAS_VERIFIED_TALLY      0

/* InfraMediaConfig statically linked into libObj.so */
#define MCFG_SONAME                    "libObj.so"
#define MCFG_SINGLETON_PTR_OFF         0x0032f408ULL /* InfraMediaConfigMcmd::mp_infraIns in libObj.so */

/* libInfraMediaCommon.so */
#define MCMN_DEVINFO_PTR_OFF           0x000944f8ULL
#define MCMN_DEVINFO_CNT_OFF           0x000944e4ULL
#define MCMN_FN_SCSI_OPEN_OFF          0x0003a4c0ULL
#define MCMN_FN_RM_OPEN_OFF            0x0003763cULL

/* Byte-verified 5-instruction RAM patch inside mcmn_drv_scsi_open -> "/dev/sda" @ 0x6ecb1 */
#define MCMN_PATCH_ADRP_OFF            0x0003a52cULL
#define MCMN_PATCH_ADRP_ORIG           0xf9403660u
#define MCMN_PATCH_ADRP_NEW            0x900001b6u /* adrp x22, #0x6e000 */

#define MCMN_PATCH_ADD_OFF             0x0003a538ULL
#define MCMN_PATCH_ADD_ORIG            0xf9400016u
#define MCMN_PATCH_ADD_NEW             0x9132c6d6u /* add x22, x22, #0xcb1 ("/dev/sda") */

#define MCMN_PATCH_XFER_OFF            0x0003a87cULL
#define MCMN_PATCH_XFER_ORIG           0xd2a00040u
#define MCMN_PATCH_XFER_NEW            0xd2a00200u /* mov x0, #0x100000 (1 MB DMA) */

#define MCMN_PATCH_SPD_OFF             0x0003a884ULL
#define MCMN_PATCH_SPD_ORIG            0x52800061u
#define MCMN_PATCH_SPD_NEW             0x52805a01u /* mov w1, #0x2d0 (V90 720 Mbps) */

#define MCMN_PATCH_TYPE_OFF            0x0003a8b0ULL
#define MCMN_PATCH_TYPE_ORIG           0x52906000u
#define MCMN_PATCH_TYPE_NEW            0x52904040u /* mov w0, #0x8202 (SDXC) */
