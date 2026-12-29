/* ILCE-6600 FW 1.10 (8.2.6.0, 38114_02.2020071501) OpenGate v3 4K-only table (fail-closed). */
/* av-cam.bin SHA-256: c17bdd14bb3f51ab14b6ffcd385b81786c4201ab5a0d2bea8a2c7be5c6aed8b5 */
/* libmpr.so  SHA-256: 0a57805b6c27ba5f107e7cb1bf4ff2be605967e22e22f08274d8ae3b78a6e67a */
#ifndef OG_GENERATED_TABLES_H
#define OG_GENERATED_TABLES_H

#define OG_TARGET_NAME           "ilce_6600"
#define OG_AVCAM_SHA256          "c17bdd14bb3f51ab14b6ffcd385b81786c4201ab5a0d2bea8a2c7be5c6aed8b5"
#define OG_LIBMPR_SHA256         "0a57805b6c27ba5f107e7cb1bf4ff2be605967e22e22f08274d8ae3b78a6e67a"

#define AVCAM_PHYS_BASE          0x035C6000u
#define ORIL_MAGIC_0             0xEA00000Au
#define ORIL_MAGIC_1             0x4C49524Fu
#define ORIL_VERSION             0x00000004u
#define ORIL_DATA_VA_EXP         0x644F7A00u
#define ORIL_DATA_SZ_EXP         0x000CF70Cu

#define LIBMPR_REF_BASE          0x07144000u
#define LIBMPR_TKHD_HOOK_OFF     0x008376CCu
#define LIBMPR_TKHD_HOOK_VA      0x0797B6CCu
#define LIBMPR_TKHD_RET_VA       0x0797B6D9u
#define LIBMPR_TKHD_PROLOGUE     "2de9f04fb7b004af4ff00008"
#define LIBMPR_TKHD_PROLOGUE_LEN 12u

/* Patch group bitmasks (4K 5.1K OpenGate only; HD M10 not yet ported for ILCE-6600). */
#define OG_GRP_4K_6K             (1u << 0)
#define OG_GRP_4K_5K1            (1u << 1)
#define OG_GRP_HD_M10_CORE       (1u << 2)
#define OG_GRP_HD_M10_UNCROP     (1u << 3)
#define OG_GRP_HD_M10_24P_TIME   (1u << 4)
#define OG_GRP_HD_SYNCRCCALC     (1u << 5)
#define OG_GRP_HD_M10_25P_TIME   (1u << 6)
#define OG_GRP_LCD_DESQUEEZE     (1u << 7)

#define OG_GRP_HD_PATCH_A_V4     (OG_GRP_HD_M10_CORE | OG_GRP_HD_M10_UNCROP)
#define OG_GRP_HD_A3_SYNCRC      (OG_GRP_HD_M10_CORE | OG_GRP_HD_SYNCRCCALC)
#define OG_GRP_HD_COMBINED       (OG_GRP_HD_M10_CORE | OG_GRP_HD_M10_UNCROP | OG_GRP_HD_SYNCRCCALC)
#define OG_GRP_ALL               (OG_GRP_4K_5K1)

#define OG_PATCH_COUNT                 1u
#define OG_PATCH_COUNT_4K_6K           0u
#define OG_PATCH_COUNT_4K_5K1          1u
#define OG_PATCH_COUNT_HD_M10_CORE     0u
#define OG_PATCH_COUNT_HD_M10_UNCROP   0u
#define OG_PATCH_COUNT_HD_M10_24P_TIME 0u
#define OG_PATCH_COUNT_HD_SYNCRCCALC   0u
#define OG_PATCH_COUNT_HD_M10_25P_TIME 0u
#define OG_PATCH_COUNT_LCD_DESQUEEZE   0u

#ifndef __ASSEMBLER__
#include <stdint.h>

typedef struct {
    uint32_t pa;
    uint32_t stock;
    uint32_t patched;
    uint8_t  width;      /* 1, 2, or 4 bytes */
    uint8_t  optional;   /* 1 for runtime .bss slots that may be 0 pre-init */
    uint16_t group_mask; /* bitmask of OG_GRP_* flags */
} og_patch_entry_t;

#ifndef OG_PATCH_TABLE_DECL
#define OG_PATCH_TABLE_DECL __attribute__((visibility("default"))) const og_patch_entry_t OG_PATCHES[OG_PATCH_COUNT]
#endif

OG_PATCH_TABLE_DECL = {
    {0x039389D6u, 0x1612u, 0x160Cu, 2u, 0u, (uint16_t)(OG_GRP_4K_5K1)}, /* SyncRCCalc tbb[0] (16:9 -> 3:2), 0 FE bytes */
};
#endif /* __ASSEMBLER__ */
#endif /* OG_GENERATED_TABLES_H */
