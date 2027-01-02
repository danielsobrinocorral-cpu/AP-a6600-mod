#!/usr/bin/env python3
"""Offline builder for Sony ILCE-6600 (38114_05.2021081001) DoubleExposure (SMOD v2 + TGT1 + SMNU).

In-camera 24 MP 14-bit RAW double exposure streaming Frame A to SD via live-verified
libInfraFsys.so (<X>:/GYROLOG/DEXP_A.R14) so only ~48 KB of RAM is used!
Uses the exact live-verified Sony Fsys ABI (Fsys_Open(path, &handle, flags)) and walks
g_fsys/g_status via /proc/self/maps to guarantee writes ONLY hit unique /dev/mmca SD drive
(never B: internal flash).

Supports both 16-bit Uncompressed RAW and 14-bit Sony ARW 2.3 cRAW (exact curve + RDC math).

5 blend modes above optical black 512 (zero float, zero __aeabi_*div*):
  0: 50/50 Avg  |  1: Lighten  |  2: Additive  |  3: 70/30  |  4: 30/70

3-item SMNU:
  Mode   : 2-Shot Auto | Hold Frame A | Capture A
  Blend  : 50/50 Avg | Lighten | Additive | 70/30 | 30/70
  Output : Match Input | 14-bit cRAW

Note: Hooks MakeRawInfoArea (libObj.so + 0x00DF1D20) — mutually exclusive with PhotonBin 6MP.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "double_exposure_20210810"
OUT = PORT / "build" / "double_exposure_20210810"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
STAGE_P1 = PORT / "stage" / "phase1_smoke"
LOADER_ROOT = ROOT / "prism-loader"
RESEARCH_ROOT = ROOT / "prism-research"
MOD_LD = PORT / "stage" / "mlv2" / "mod_v2.ld"

sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

PINNED_LOADER_INPUTS = {
    "guard": (
        PORT / "build" / "phase1_smoke" / "guard",
        "a915cf101486967b57c54a8b092344201dd95f7315d9839254a54d411818eef3",
        0o700,
    ),
    "mlv2.req": (
        PORT / "build" / "mlv2" / "mlv2.req",
        "49f4c2329dff4b5e55283220d3b3770d2fb0eff039b7032a4814275ff77fe251",
        0o600,
    ),
    "core.bin": (
        PORT / "build" / "mlv2" / "core.bin",
        "b854d1f9ac8086150b0356e68a4168f30281d88acba6bfe166f2cc1ad02cc70b",
        0o600,
    ),
}

DEFAULT_ORIL_VA = 0x6450E500
DEFAULT_ORIL_SZ = 0x000D103C
DEFAULT_MAKE_RAW = 0x00DF1D20
ORIG_MAKE_RAW_HEX = "2de9f04f85b002af04460e46"

# Live-verified libInfraFsys.so (411504 B, fnv4k 0xe1c5b626) offsets
FSYS_GET_DRIVES = 0x00017D70
FSYS_CLOSE = 0x00018388
FSYS_READ = 0x00018588
FSYS_WRITE = 0x000187B0
FSYS_MKDIR = 0x00019E6C
FSYS_OPEN = 0x0001BF84

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38, 43, 44, 47, 48}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(__aeabi_.*div.*|memcpy|memset|memmove|memcmp|strlen|strcmp)$")

TRAMP_S = r'''.syntax unified
.thumb
.section .text

.balign 4
.global de_orig_make_raw_info_area
.hidden de_orig_make_raw_info_area
.thumb_func
de_orig_make_raw_info_area:
    push.w {r4, r5, r6, r7, r8, r9, r10, r11, lr}
    sub sp, #0x14
    add r7, sp, #8
    mov r4, r0
    mov r6, r1
    ldr.w pc, [pc, #0]
.global de_resume_make_raw_word
.hidden de_resume_make_raw_word
de_resume_make_raw_word:
    .word 0

.section .note.GNU-stack,"",%progbits
'''

DOUBLE_EXP_C = r'''/* Sony ILCE-6600 DoubleExposure (SMOD v2 + TGT1 + SMNU).
 *
 * Streams Shot A to SD via live-verified libInfraFsys.so (<X>:/GYROLOG/DEXP_A.R14)
 * using the exact Sony Fsys ABI and strict /dev/mmca drive verification via g_fsys.
 */
#include <stdint.h>

#define DE_MAGIC             0x50584544u /* "DEXP" */
#define DE_FILE_MAGIC        0x34315244u /* "DR14" */
#define DE_BLACK             512u
#define DE_MAX_W             6048u

/* Live-verified libInfraFsys.so RW offsets (from build_gyrolog_v5_kit.py) */
#define FSYS_OFF_G_STATUS    0x0006C250u
#define FSYS_OFF_G_FSYS      0x000A9998u
#define FSYS_G_FSYS_LEN      32424u
#define FSYS_TABLE_BYTES     (26u * 4u)
#define FSYS_REC_LETTER      0x0Bu
#define FSYS_REC_DEVICE      0x954u
#define FSYS_REC_DEVLEN      0x973u
#define FSYS_REC_NEED        (FSYS_REC_DEVLEN + 1u)
#define SD_DEV_STR           "/dev/mmca"
#define SD_DEV_LEN           9u

/* Sony Fsys_Open flag bits (NOT POSIX O_*!) */
#define FSYS_O_READ          0x01u
#define FSYS_O_WRITE_CREATE  0x06u /* WRITE (0x02) | CREATE (0x04) */

#define SYS_read             3
#define SYS_write            4
#define SYS_open             5
#define SYS_close            6
#define SYS_munmap           91
#define SYS_mmap2            192

#define MAPS_BUF_SZ          8192u

typedef int (*fsys_open_t)(const char *path, uint32_t *out_handle, uint32_t flags);
typedef int (*fsys_read_t)(uint32_t handle, void *buf, int32_t len);
typedef int (*fsys_write_t)(uint32_t handle, const void *buf, int32_t len);
typedef int (*fsys_close_t)(uint32_t handle);
typedef int (*fsys_mkdir_t)(const char *path);

struct de_file_hdr {
    uint32_t magic;
    uint16_t width;
    uint16_t height;
    uint16_t in_comp;
    uint16_t black;
    uint32_t row_bytes;
};

struct de_bss_state {
    uint32_t magic;
    uint8_t  cfg[8];         /* offset 4: Mode, Blend, Output */
    uint32_t active;
    uint32_t have_frame_a;
    uint32_t shots_saved;
    uint32_t shots_blended;
    uint32_t last_err;       /* 0=ok, 1=fsys_sig, 2=no_sd, 3=io, 4=dim_mismatch */
    uint32_t fsys_rx_bias;
    uint32_t fsys_rw_bias;
    uint16_t curve_lut[2048];
    uint16_t row_a[DE_MAX_W];
    uint16_t row_b[DE_MAX_W];
    uint8_t  raw_row[DE_MAX_W * 2u];
    uint8_t  tmp_row[DE_MAX_W * 2u];
    char     sd_path[32];
    uint8_t  maps_buf[MAPS_BUF_SZ];
};

extern uint8_t __smod_bss[] __attribute__((visibility("hidden")));
#define DE_BSS ((struct de_bss_state *)__smod_bss)

extern int de_orig_make_raw_info_area(uint8_t *raw_info_area, void *src, void *out)
    __attribute__((visibility("hidden")));

/* TGT1 word_patches (populated with live libInfraFsys.so base + offset by Mod Loader v2). */
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t de_fsys_get_drives = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t de_fsys_open = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t de_fsys_read = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t de_fsys_write = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t de_fsys_close = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t de_fsys_mkdir = 0;

static long sc3(long n, long a, long b, long c) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}
static long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory");
    return r0;
}

static void de_log(const char *s) {
    uint32_t n = 0u;
    while (s[n]) n++;
    long fd = sc3(SYS_open, (long)"/tmp_bt/mods/double_exp.log", 01 | 0100 | 02000, 0644);
    if (fd >= 0) { sc3(SYS_write, fd, (long)s, (long)n); sc3(SYS_close, fd, 0, 0); }
}

static uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}
static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint32_t rd32_v(const volatile uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd16_v(const volatile uint8_t *p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}
static void wr_u16_le(uint8_t *p, uint16_t v) {
    volatile uint8_t *vp = p;
    vp[0] = (uint8_t)(v & 0xffu);
    vp[1] = (uint8_t)(v >> 8);
}
static void wr_u32_le(uint8_t *p, uint32_t v) {
    volatile uint8_t *vp = p;
    vp[0] = (uint8_t)(v & 0xffu);
    vp[1] = (uint8_t)((v >> 8) & 0xffu);
    vp[2] = (uint8_t)((v >> 16) & 0xffu);
    vp[3] = (uint8_t)(v >> 24);
}

static void copy_mem_words(uint8_t *dst, const uint8_t *src, uint32_t n) {
    uint32_t i = 0u;
    if ((((uintptr_t)dst | (uintptr_t)src) & 3u) == 0u) {
        for (; i + 4u <= n; i += 4u)
            *(volatile uint32_t *)(dst + i) = *(const volatile uint32_t *)(src + i);
    }
    for (; i < n; i++) dst[i] = src[i];
}

static int eq16(uint32_t fn_thumb, const uint8_t sig[16]) {
    if ((fn_thumb & 1u) == 0u || fn_thumb < 0x10000u) return 0;
    const uint8_t *p = (const uint8_t *)(uintptr_t)(fn_thumb & ~1u);
    for (uint32_t i = 0; i < 16u; i++) {
        if (p[i] != sig[i]) return 0;
    }
    return 1;
}

static int de_verify_fsys_sigs(void) {
    static const uint8_t SIG_DRIVES[16] = {0x24,0x49,0x01,0x20,0xf8,0xb5,0x79,0x44,0x00,0xaf,0x23,0x4d,0xf9,0xf7,0x66,0xee};
    static const uint8_t SIG_CLOSE[16]  = {0x7a,0x49,0x2d,0xe9,0xf0,0x41,0x05,0x46,0x90,0xb0,0x01,0x20,0x79,0x44,0x00,0xaf};
    static const uint8_t SIG_READ[16]   = {0x2d,0xe9,0xf0,0x4f,0x0e,0x46,0x82,0x49,0x85,0xb0,0x05,0x46,0x02,0x20,0x92,0x46};
    static const uint8_t SIG_WRITE[16]  = {0x2d,0xe9,0xf0,0x4f,0x88,0x46,0xb8,0x49,0x87,0xb0,0x06,0x46,0x02,0x20,0x92,0x46};
    static const uint8_t SIG_MKDIR[16]  = {0x6f,0x49,0xf0,0xb5,0x04,0x46,0xa5,0xb0,0x01,0x20,0x79,0x44,0x00,0xaf,0x6d,0x4d};
    static const uint8_t SIG_OPEN[16]   = {0x2d,0xe9,0xf0,0x4f,0x89,0x46,0xdf,0xf8,0x20,0x18,0xa9,0xb0,0x04,0x46,0x01,0x20};
    return eq16(de_fsys_get_drives, SIG_DRIVES) &&
           eq16(de_fsys_close, SIG_CLOSE) &&
           eq16(de_fsys_read, SIG_READ) &&
           eq16(de_fsys_write, SIG_WRITE) &&
           eq16(de_fsys_mkdir, SIG_MKDIR) &&
           eq16(de_fsys_open, SIG_OPEN);
}

static uint32_t parse_hex(const char *s, uint32_t *pos, uint32_t len) {
    uint32_t v = 0;
    while (*pos < len) {
        char c = s[*pos];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        (*pos)++;
    }
    return v;
}

static int line_contains(const char *s, uint32_t len, const char *needle) {
    uint32_t nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || len < nlen) return 0;
    for (uint32_t i = 0; i + nlen <= len; i++) {
        uint32_t j = 0;
        while (j < nlen && s[i + j] == needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

static int locate_fsys_bases(struct de_bss_state *s) {
    if (s->fsys_rx_bias && s->fsys_rw_bias) return 0;
    long fd = sc3(SYS_open, (long)"/proc/self/maps", 0, 0);
    if (fd < 0) return -1;
    uint32_t total = 0;
    while (total + 1u < MAPS_BUF_SZ) {
        long r = sc3(SYS_read, fd, (long)(s->maps_buf + total), (long)(MAPS_BUF_SZ - 1u - total));
        if (r <= 0) break;
        total += (uint32_t)r;
    }
    sc3(SYS_close, fd, 0, 0);
    s->maps_buf[total] = 0;

    uint32_t rx_bias = 0, rw_bias = 0;
    uint32_t p = 0;
    while (p < total) {
        uint32_t ls = p;
        while (p < total && s->maps_buf[p] != '\n') p++;
        uint32_t ll = p - ls;
        if (p < total) p++;
        const char *ln = (const char *)(s->maps_buf + ls);
        if (!line_contains(ln, ll, "libInfraFsys.so")) continue;
        uint32_t q = 0;
        uint32_t start = parse_hex(ln, &q, ll);
        if (q < ll && ln[q] == '-') q++;
        (void)parse_hex(ln, &q, ll);
        while (q < ll && ln[q] == ' ') q++;
        if (q + 4u > ll) continue;
        char pr = ln[q], pw = ln[q + 1u], px = ln[q + 2u];
        q += 4u;
        while (q < ll && ln[q] == ' ') q++;
        uint32_t off = parse_hex(ln, &q, ll);
        if (pr == 'r' && px == 'x' && off == 0u && rx_bias == 0u) {
            rx_bias = start;
        } else if (pr == 'r' && pw == 'w' && rw_bias == 0u) {
            rw_bias = start - (off + 0x8000u);
        }
    }
    if (!rx_bias || !rw_bias) return -2;
    s->fsys_rx_bias = rx_bias;
    s->fsys_rw_bias = rw_bias;
    return 0;
}

/* Strictly identify the unique mounted SD card drive letter ('A'..'Z') for "/dev/mmca". */
static uint32_t sd_drive_letter(struct de_bss_state *s) {
    static const char DEV[SD_DEV_LEN + 1u] = SD_DEV_STR;
    if (locate_fsys_bases(s) != 0) return 0;

    uint16_t st = rd16_v((const volatile uint8_t *)(uintptr_t)(s->fsys_rw_bias + FSYS_OFF_G_STATUS));
    if ((st & 1u) == 0u) return 0;

    uint32_t addr = s->fsys_rw_bias + FSYS_OFF_G_FSYS;
    const volatile uint8_t *img = (const volatile uint8_t *)(uintptr_t)addr;
    uint32_t found = 0;

    for (uint32_t k = 0; k < 26u; k++) {
        uint32_t ptr = rd32_v(img + 4u * k);
        if (!ptr || ptr < addr) continue;
        uint32_t off = ptr - addr;
        if (off < FSYS_TABLE_BYTES || off > FSYS_G_FSYS_LEN - FSYS_REC_NEED) continue;
        const volatile uint8_t *rec = img + off;
        if (rec[FSYS_REC_LETTER] != (uint8_t)('A' + k)) continue;
        if (rec[FSYS_REC_DEVLEN] != SD_DEV_LEN) continue;
        uint32_t j = 0;
        while (j <= SD_DEV_LEN && rec[FSYS_REC_DEVICE + j] == (uint8_t)DEV[j]) j++;
        if (j <= SD_DEV_LEN) continue;
        if (rd32_v(img + 4u * k) != ptr) continue;
        if (found) return 0; /* ambiguous: fail closed! */
        found = 'A' + k;
    }
    return found;
}

/* Exact Sony ARW 2.3 curve LUT & 16-byte RDC codec (matching PhotonBin 6MP). */
static void build_arw2_lut(uint16_t *lut, const uint8_t *src_data) {
    uint32_t knots[6];
    knots[0] = 0u;
    knots[1] = (uint32_t)(rd_u16_le(src_data + 0x40u) >> 2) & 0xfffu;
    knots[2] = (uint32_t)(rd_u16_le(src_data + 0x44u) >> 2) & 0xfffu;
    knots[3] = (uint32_t)(rd_u16_le(src_data + 0x48u) >> 2) & 0xfffu;
    knots[4] = (uint32_t)(rd_u16_le(src_data + 0x4cu) >> 2) & 0xfffu;
    knots[5] = 4095u;
    if (!(knots[1] > 0u && knots[1] < knots[2] && knots[2] < knots[3] &&
          knots[3] < knots[4] && knots[4] < 4095u)) {
        knots[1] = 520u; knots[2] = 1104u; knots[3] = 2040u; knots[4] = 3064u;
    }
    uint32_t cur = 0u, idx = 0u;
    lut[0] = 0u;
    for (uint32_t seg = 0u; seg < 5u; seg++) {
        uint32_t step = 1u << seg;
        uint32_t end = knots[seg + 1u];
        while (idx < end && idx < 4095u) {
            idx++; cur += step;
            if (cur > 16383u) cur = 16383u;
            if ((idx & 1u) == 0u) lut[idx >> 1] = (uint16_t)cur;
        }
    }
    while ((idx >> 1) < 2047u) { idx += 2u; lut[idx >> 1] = (uint16_t)cur; }
}

static uint16_t arw2_lin_to_11b(const uint16_t *lut, uint16_t v14) {
    uint32_t lo = 0u, hi = 2047u;
    while (lo < hi) {
        uint32_t mid = (lo + hi + 1u) >> 1;
        if (lut[mid] <= v14) lo = mid; else hi = mid - 1u;
    }
    if (lo < 2047u) {
        uint32_t d0 = (uint32_t)v14 - (uint32_t)lut[lo];
        uint32_t d1 = (uint32_t)lut[lo + 1u] - (uint32_t)v14;
        if (d1 < d0) lo++;
    }
    return (uint16_t)lo;
}

static void decode_arw2_block(const uint8_t *dp, const uint16_t *lut, uint16_t *dst_stride2) {
    uint32_t val = rd_u32_le(dp);
    uint32_t max_v = val & 0x7ffu;
    uint32_t min_v = (val >> 11) & 0x7ffu;
    uint32_t imax = (val >> 22) & 0x0fu;
    uint32_t imin = (val >> 26) & 0x0fu;
    uint32_t sh = 0u;
    while (sh < 4u && (0x80u << sh) <= (max_v - min_v)) sh++;
    uint32_t bit = 30u;
    for (uint32_t i = 0u; i < 16u; i++) {
        uint32_t p11;
        if (i == imax) p11 = max_v;
        else if (i == imin) p11 = min_v;
        else {
            uint32_t bpos = bit >> 3;
            uint32_t raw2 = (bpos < 15u) ? rd_u16_le(dp + bpos) : (uint32_t)dp[15];
            p11 = (((raw2 >> (bit & 7u)) & 0x7fu) << sh) + min_v;
            if (p11 > 0x7ffu) p11 = 0x7ffu;
            bit += 7u;
        }
        dst_stride2[i << 1] = lut[p11];
    }
}

static void encode_arw2_block(const uint16_t *src_stride2, const uint16_t *lut, uint8_t *dp) {
    uint16_t p11[16];
    uint32_t max_v = 0u, min_v = 0x7ffu, imax = 0u, imin = 0u;
    for (uint32_t i = 0u; i < 16u; i++) {
        uint16_t c = arw2_lin_to_11b(lut, src_stride2[i << 1]);
        p11[i] = c;
        if (i == 0u || c > max_v) { max_v = c; imax = i; }
        if (i == 0u || c < min_v) { min_v = c; imin = i; }
    }
    if (imax == imin) imin = (imax == 0u) ? 1u : 0u;
    uint32_t sh = 0u;
    while (sh < 4u && (0x80u << sh) <= (max_v - min_v)) sh++;
    for (uint32_t k = 0u; k < 16u; k++) dp[k] = 0u;
    wr_u16_le(dp, (uint16_t)(max_v | ((min_v & 0x1fu) << 11)));
    wr_u16_le(dp + 2u, (uint16_t)((min_v >> 5) | (imax << 6) | (imin << 10)));
    uint32_t bit = 30u, half = sh ? (1u << (sh - 1u)) : 0u;
    for (uint32_t i = 0u; i < 16u; i++) {
        if (i == imax || i == imin) continue;
        uint32_t delta = ((uint32_t)p11[i] - min_v + half) >> sh;
        if (delta > 0x7fu) delta = 0x7fu;
        uint32_t bpos = bit >> 3, boff = bit & 7u;
        if (bpos < 15u) wr_u16_le(dp + bpos, (uint16_t)(rd_u16_le(dp + bpos) | (delta << boff)));
        else dp[15] = (uint8_t)(dp[15] | (delta << boff));
        bit += 7u;
    }
}

static uint16_t blend_pixel(uint16_t pa, uint16_t pb, uint8_t blend_mode, uint32_t max_val) {
    uint32_t a = pa > DE_BLACK ? (uint32_t)(pa - DE_BLACK) : 0u;
    uint32_t b = pb > DE_BLACK ? (uint32_t)(pb - DE_BLACK) : 0u;
    uint32_t r;
    if (blend_mode == 1u)      r = (a > b) ? a : b;                                 /* Lighten */
    else if (blend_mode == 2u) r = a + b;                                           /* Additive */
    else if (blend_mode == 3u) r = ((a * 7u + b * 3u) * 52429u) >> 19;              /* 70/30 */
    else if (blend_mode == 4u) r = ((a * 3u + b * 7u) * 52429u) >> 19;              /* 30/70 */
    else                       r = (a + b) >> 1;                                    /* 50/50 Avg */
    uint32_t out = DE_BLACK + r;
    return (uint16_t)(out > max_val ? max_val : out);
}

static void decode_row(const uint8_t *rp, uint32_t in_row_bytes, uint32_t in_w,
                       uint16_t in_comp, const uint16_t *lut, uint16_t *dst) {
    if (in_comp == 32767u) {
        uint32_t col = 0u;
        const uint8_t *dp = rp;
        for (; col + 31u < in_w; col += 32u, dp += 32u) {
            decode_arw2_block(dp, lut, dst + col);
            decode_arw2_block(dp + 16u, lut, dst + col + 1u);
        }
        if (col < in_w && (uint32_t)(dp - rp) + 32u <= in_row_bytes) {
            uint16_t tmp[32];
            decode_arw2_block(dp, lut, tmp);
            decode_arw2_block(dp + 16u, lut, tmp + 1u);
            for (uint32_t k = 0u; col + k < in_w; k++) dst[col + k] = tmp[k];
        } else {
            for (; col < in_w; col++) dst[col] = (col >= 2u) ? dst[col - 2u] : (uint16_t)DE_BLACK;
        }
    } else {
        for (uint32_t x = 0u; x < in_w; x++) dst[x] = rd_u16_le(rp + (x << 1));
    }
}

static int resolve_sd_path(struct de_bss_state *s) {
    uint32_t drv_u = sd_drive_letter(s);
    if (!drv_u) { s->last_err = 2u; return 0; }
    char drv = (char)drv_u;
    static const char SUFFIX[] = ":/GYROLOG/DEXP_A.R14";
    static const char DIR_SFX[] = ":/GYROLOG";
    char dir[16];
    dir[0] = drv;
    for (int i = 0; DIR_SFX[i]; i++) dir[i + 1] = DIR_SFX[i];
    dir[9] = 0;
    fsys_mkdir_t fn_mkdir = (fsys_mkdir_t)(uintptr_t)de_fsys_mkdir;
    (void)fn_mkdir(dir);

    s->sd_path[0] = drv;
    uint32_t k = 0u;
    while (SUFFIX[k]) { s->sd_path[1u + k] = SUFFIX[k]; k++; }
    s->sd_path[1u + k] = 0;
    return 1;
}

__attribute__((visibility("default"), used))
void de_process_raw_info_area(uint8_t *raw_info_area) {
    struct de_bss_state *s = DE_BSS;
    if (s->magic != DE_MAGIC || !s->active || !raw_info_area) return;
    if (!de_verify_fsys_sigs()) { s->last_err = 1u; de_log("DE_FSYS_SIG_FAIL\n"); return; }

    uint32_t src_va = rd_u32_le(raw_info_area + 0x104u);
    uint32_t raw_va = rd_u32_le(raw_info_area + 0x110u);
    uint32_t raw_sz = rd_u32_le(raw_info_area + 0x114u);
    if (!src_va || !raw_sz) return;

    uint8_t *src_data = (uint8_t *)(uintptr_t)src_va;
    uint16_t in_w = rd_u16_le(src_data + 0x00u);
    uint16_t in_h = rd_u16_le(src_data + 0x04u);
    uint16_t in_comp = rd_u16_le(src_data + 0x0cu);
    if (in_w < 32u || in_w > DE_MAX_W || in_h < 2u) return;

    uint32_t in_row_bytes = (in_comp == 32767u) ? in_w : ((uint32_t)in_w << 1);
    if ((uint32_t)in_h * in_row_bytes > raw_sz) return;

    long mapped_fd = -1;
    long mapped_base = 0;
    uint32_t mapped_len = 0u;
    uint8_t *raw_buf = (uint8_t *)(uintptr_t)raw_va;
    if (!raw_va) {
        uint32_t raw_pa = rd_u32_le(raw_info_area + 0x10cu);
        if (!raw_pa) return;
        mapped_fd = sc3(SYS_open, (long)"/dev/mem", 02 | 04010000, 0);
        if (mapped_fd < 0) return;
        uint32_t pg_off = raw_pa & 0xfffu;
        mapped_len = (pg_off + raw_sz + 0xfffu) & ~0xfffu;
        mapped_base = sc6(SYS_mmap2, 0, (long)mapped_len, 3, 1, mapped_fd, (long)(raw_pa >> 12));
        if (mapped_base < 0 && mapped_base > -4096) { sc3(SYS_close, mapped_fd, 0, 0); return; }
        raw_buf = (uint8_t *)((uint32_t)mapped_base + pg_off);
    }

    if (!resolve_sd_path(s)) {
        if (mapped_fd >= 0) { sc3(SYS_munmap, mapped_base, (long)mapped_len, 0); sc3(SYS_close, mapped_fd, 0, 0); }
        de_log("DE_NO_SD\n");
        return;
    }

    fsys_open_t  f_open  = (fsys_open_t)(uintptr_t)de_fsys_open;
    fsys_read_t  f_read  = (fsys_read_t)(uintptr_t)de_fsys_read;
    fsys_write_t f_write = (fsys_write_t)(uintptr_t)de_fsys_write;
    fsys_close_t f_close = (fsys_close_t)(uintptr_t)de_fsys_close;

    build_arw2_lut(s->curve_lut, src_data);
    uint8_t mode = s->cfg[0] <= 2u ? s->cfg[0] : 0u;
    uint8_t blend = s->cfg[1] <= 4u ? s->cfg[1] : 0u;
    uint8_t out_craw = (in_comp == 32767u) || (s->cfg[2] == 1u);
    uint32_t max_val = out_craw ? 16383u : 65535u;
    uint32_t out_row_bytes = out_craw ? (uint32_t)in_w : ((uint32_t)in_w << 1);

    if (mode == 2u || !s->have_frame_a) {
        /* Shot 1: Save Frame A to SD without modifying live buffer! */
        uint32_t handle = 0u;
        if (f_open(s->sd_path, &handle, FSYS_O_WRITE_CREATE) != 0) {
            s->last_err = 3u; de_log("DE_OPEN_SAVE_ERR\n");
        } else {
            struct de_file_hdr hdr;
            hdr.magic = DE_FILE_MAGIC;
            hdr.width = in_w;
            hdr.height = in_h;
            hdr.in_comp = in_comp;
            hdr.black = (uint16_t)DE_BLACK;
            hdr.row_bytes = in_row_bytes;
            f_write(handle, &hdr, (int32_t)sizeof(hdr));
            for (uint32_t y = 0u; y < (uint32_t)in_h; y++) {
                copy_mem_words(s->raw_row, raw_buf + y * in_row_bytes, in_row_bytes);
                decode_row(s->raw_row, in_row_bytes, in_w, in_comp, s->curve_lut, s->row_a);
                f_write(handle, s->row_a, (int32_t)((uint32_t)in_w * 2u));
            }
            f_close(handle);
            s->have_frame_a = 1u;
            s->shots_saved++;
            s->last_err = 0u;
            de_log("DE_SAVED_A\n");
        }
    } else {
        /* Shot 2: Stream Frame A back row-by-row and blend with live Shot B! */
        uint32_t handle = 0u;
        if (f_open(s->sd_path, &handle, FSYS_O_READ) != 0) {
            s->last_err = 3u; de_log("DE_OPEN_LOAD_ERR\n");
        } else {
            struct de_file_hdr hdr;
            int r = f_read(handle, &hdr, (int32_t)sizeof(hdr));
            if (r != (int)sizeof(hdr) || hdr.magic != DE_FILE_MAGIC ||
                hdr.width != in_w || hdr.height != in_h) {
                s->last_err = 4u;
                de_log("DE_HDR_MISMATCH\n");
            } else {
                for (uint32_t y = 0u; y < (uint32_t)in_h; y++) {
                    f_read(handle, s->row_a, (int32_t)((uint32_t)in_w * 2u));
                    copy_mem_words(s->raw_row, raw_buf + y * in_row_bytes, in_row_bytes);
                    decode_row(s->raw_row, in_row_bytes, in_w, in_comp, s->curve_lut, s->row_b);
                    for (uint32_t x = 0u; x < (uint32_t)in_w; x++) {
                        s->row_b[x] = blend_pixel(s->row_a[x], s->row_b[x], blend, max_val);
                    }
                    if (out_craw) {
                        uint8_t *wp = s->tmp_row;
                        for (uint32_t col = 0u; col + 31u < (uint32_t)in_w; col += 32u, wp += 32u) {
                            encode_arw2_block(s->row_b + col, s->curve_lut, wp);
                            encode_arw2_block(s->row_b + col + 1u, s->curve_lut, wp + 16u);
                        }
                        copy_mem_words(raw_buf + y * out_row_bytes, s->tmp_row, out_row_bytes);
                    } else {
                        for (uint32_t x = 0u; x < (uint32_t)in_w; x++) {
                            wr_u16_le(s->tmp_row + (x << 1), s->row_b[x]);
                        }
                        copy_mem_words(raw_buf + y * out_row_bytes, s->tmp_row, out_row_bytes);
                    }
                }
                /* If converting 16-bit Uncomp -> 14-bit cRAW, update SubIFD metadata & byte size. */
                if (out_craw && in_comp != 32767u) {
                    wr_u16_le(src_data + 0x08u, 14u);
                    wr_u16_le(src_data + 0x0cu, 32767u);
                    wr_u16_le(src_data + 0x38u, 2u);
                    wr_u32_le(raw_info_area + 0x114u, (uint32_t)in_h * out_row_bytes);
                }
                s->shots_blended++;
                s->last_err = 0u;
                if (mode == 0u) s->have_frame_a = 0u;
                de_log("DE_BLENDED_OK\n");
            }
            f_close(handle);
        }
    }

    if (mapped_fd >= 0) {
        __asm__ volatile("dsb sy" ::: "memory");
        sc3(SYS_munmap, mapped_base, (long)mapped_len, 0);
        sc3(SYS_close, mapped_fd, 0, 0);
    }
}

__attribute__((visibility("default"), used))
int de_hook_make_raw_info_area(uint8_t *raw_info_area, void *src, void *out) {
    int rc = de_orig_make_raw_info_area(raw_info_area, src, out);
    if (rc == 0) de_process_raw_info_area(raw_info_area);
    return rc;
}

__attribute__((visibility("default"), used))
void de_on(int on) {
    (void)on;
    struct de_bss_state *s = DE_BSS;
    s->magic = DE_MAGIC;
    s->active = 1u;
    s->have_frame_a = 0u;
    s->fsys_rx_bias = 0u;
    s->fsys_rw_bias = 0u;
    de_log("DE_ON\n");
}

__attribute__((visibility("default"), used))
void de_off(int on) {
    (void)on;
    struct de_bss_state *s = DE_BSS;
    s->active = 0u;
    s->magic = 0u;
    de_log("DE_OFF\n");
}

__attribute__((visibility("default"), used))
void de_cfg(int reason) {
    (void)reason;
    de_log("DE_CFG\n");
}
'''


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_scan_report(path: Path | None) -> dict[str, str]:
    kv: dict[str, str] = {}
    if not path:
        return kv
    for ln in path.read_text(encoding="utf-8").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print("CMD FAILED:", " ".join(str(c) for c in cmd), file=sys.stderr)
        if res.stdout:
            print("STDOUT:\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("STDERR:\n" + res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)
    return res


def audit_obj_relocs(obj_path: Path) -> None:
    with obj_path.open("rb") as f:
        elf = ELFFile(f)
        bad = []
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection):
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] in STRICT_BAD_RELOC_TYPES:
                        bad.append((sec.name, hex(rel["r_offset"]), rel["r_info_type"]))
        assert not bad, f"Forbidden PIC relocations in {obj_path.name}: {bad}"


def audit_elf(elf_path: Path) -> dict[str, Any]:
    bad_helpers: list[str] = []
    neon_hits: list[str] = []
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        if symtab:
            for s in symtab.iter_symbols():
                if s.name and BAD_HELPER_RE.match(s.name) and s["st_shndx"] == "SHN_UNDEF":
                    bad_helpers.append(s.name)
        md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        for sec in elf.iter_sections():
            if not (sec["sh_flags"] & 0x4):
                continue
            data = sec.data()
            base = sec["sh_addr"]
            maps = []
            if symtab:
                for s in symtab.iter_symbols():
                    nm = s.name or ""
                    if nm in ("$t", "$a", "$d") or nm.startswith(("$t.", "$a.", "$d.")):
                        va = s["st_value"]
                        if base <= va < base + len(data):
                            maps.append((va, nm[:2]))
            if maps:
                maps.sort()
                for idx, (va, kind) in enumerate(maps):
                    end_va = maps[idx + 1][0] if idx + 1 < len(maps) else base + len(data)
                    if kind == "$d" or end_va <= va:
                        continue
                    md = md_t if kind == "$t" else md_a
                    for ins in md.disasm(data[va - base : end_va - base], va):
                        if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                            neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    assert not bad_helpers, f"Bad runtime helpers in {elf_path.name}: {bad_helpers}"
    assert not neon_hits, f"NEON hits in {elf_path.name}: {neon_hits[:10]}"
    return {"elf": elf_path.name, "bad_helpers": bad_helpers, "neon_hits": len(neon_hits)}


def pin_launcher_lf(raw_text: str, digest: str) -> bytes:
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    head, sep, body = text.partition("\nset -eu\n")
    assert sep
    return f"{head}\nset -- {digest}{sep}{body}".encode("ascii")


def c_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return f"static const unsigned char {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Build DoubleExposure_a6600_20210810.mod")
    ap.add_argument("--scan-report", type=Path, help="Optional super_scan_report.txt path")
    ap.add_argument("--check", action="store_true", help="Verify built artifacts match manifest SHA-256")
    args = ap.parse_args()

    if args.check:
        mf = json.loads((OUT / "double_exposure_20210810_manifest.json").read_text(encoding="utf-8"))
        for key in ("mod", "archive", "libjit"):
            p = Path(mf[key]["path"])
            assert sha256_bytes(p.read_bytes()) == mf[key]["sha256"], f"SHA mismatch on {key}"
        print("DOUBLE_EXPOSURE CHECK PASS.")
        return 0

    kv = parse_scan_report(args.scan_report)
    oril_va = int(kv.get("ORIL_DATA_VA", hex(DEFAULT_ORIL_VA)), 0)
    oril_sz = int(kv.get("ORIL_DATA_SZ", hex(DEFAULT_ORIL_SZ)), 0)
    make_raw = int(kv.get("PB_MAKE_RAW_OFF", hex(DEFAULT_MAKE_RAW)), 0)

    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    (STAGE / "double_exposure.c").write_text(DOUBLE_EXP_C, encoding="ascii", newline="\n")
    (STAGE / "double_exposure_trampoline.S").write_text(TRAMP_S, encoding="ascii", newline="\n")

    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Os", "-g0", "-fno-jump-tables",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
    ]
    run([*common, "-c", str(STAGE / "double_exposure.c"), "-o", str(OUT / "de.o")])
    run([*common, "-c", str(STAGE / "double_exposure_trampoline.S"), "-o", str(OUT / "de_tramp.o")])
    audit_obj_relocs(OUT / "de.o")
    audit_obj_relocs(OUT / "de_tramp.o")

    elf_out = OUT / "double_exposure.elf"
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD),
         str(OUT / "de.o"), str(OUT / "de_tramp.o"), "-o", str(elf_out)])
    elf_audit = audit_elf(elf_out)

    targets_spec = {
        "targets": [
            {
                "oril_b8": oril_va,
                "oril_bc": oril_sz,
                "hooks": [
                    {
                        "lib": "libObj.so",
                        "offset": make_raw,
                        "orig_hex": ORIG_MAKE_RAW_HEX,
                        "handler_sym": "de_hook_make_raw_info_area",
                    }
                ],
                "word_patches": [
                    {"symbol": "de_resume_make_raw_word", "lib": "libObj.so", "value": make_raw + 13},
                    {"symbol": "de_fsys_get_drives", "lib": "libInfraFsys.so", "value": FSYS_GET_DRIVES | 1},
                    {"symbol": "de_fsys_open", "lib": "libInfraFsys.so", "value": FSYS_OPEN | 1},
                    {"symbol": "de_fsys_read", "lib": "libInfraFsys.so", "value": FSYS_READ | 1},
                    {"symbol": "de_fsys_write", "lib": "libInfraFsys.so", "value": FSYS_WRITE | 1},
                    {"symbol": "de_fsys_close", "lib": "libInfraFsys.so", "value": FSYS_CLOSE | 1},
                    {"symbol": "de_fsys_mkdir", "lib": "libInfraFsys.so", "value": FSYS_MKDIR | 1},
                ],
            }
        ]
    }
    tgt_json = STAGE / "targets_a6600.json"
    tgt_json.write_text(json.dumps(targets_spec, indent=2) + "\n", encoding="utf-8")

    mod_out = OUT / "DoubleExposure_a6600_20210810.mod"
    pack_res = run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(elf_out),
            "--name", "Double Exposure",
            "--on", "de_on", "--off", "de_off",
            "--bss", "65536",
            "--submenu-bss-off", "4",
            "--submenu-cfg", "de_cfg",
            "--targets-json", str(tgt_json),
            "--submenu-item", "Mode:0:2-Shot Auto|Hold Frame A|Capture A",
            "--submenu-item", "Blend:0:50/50 Avg|Lighten|Additive|70/30|30/70",
            "--submenu-item", "Output:0:Match Input|14-bit cRAW",
            "--excl-group", "1",
            "--out", str(mod_out),
        ],
        cwd=LOADER_ROOT,
    )
    pack_info = json.loads(pack_res.stdout)
    mod_bytes = mod_out.read_bytes()
    mod_sha = sha256_bytes(mod_bytes)
    smod_info = parse_smod(mod_bytes)
    assert smod_info.name == "Double Exposure" and smod_info.lifecycle
    assert pack_info.get("submenu_items") == 3

    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("DoubleExposure_a6600_20210810.mod", (mod_out, mod_sha, 0o600)),
    ]
    verified: dict[str, Any] = {}
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        assert sha256_bytes(data) == expected_sha, f"SHA mismatch for {name}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": expected_sha}

    tar_path = OUT / "MLV2_DOUBLEEXP_A6600_20210810.TAR"
    with tarfile.open(tar_path, "w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, (path, _sha, mode) in all_members:
            data = path.read_bytes()
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = tar_path.read_bytes()
    tar_sha = sha256_bytes(tar_bytes)

    launcher_bytes = pin_launcher_lf((MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8"), tar_sha)
    (STAGE / "ram_kit_blobs.h").write_text(
        f"/* Generated by build_double_exposure_20210810_kit.py */\n/* archive sha256: {tar_sha} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes),
        encoding="ascii", newline="\n",
    )
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")
    libjit_so = OUT / "libJit_doubleexp_a6600_20210810.so"
    run([
        str(ZIG), "cc", "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-tree-vectorize",
        "-fPIC", "-shared", "-nostdlib", "-Wall", "-Wextra", "-Werror",
        "-Wl,-soname,libJit.so,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        "-s", "-I", str(STAGE), str(STAGE / "ram_kit_a6600_usb.c"), "-o", str(libjit_so),
    ])
    libjit_bytes = libjit_so.read_bytes()
    assert tar_sha.encode("ascii") in libjit_bytes

    manifest = {
        "target": "ILCE-6600 (38114_05.2021081001)",
        "oril": {"b8": hex(oril_va), "bc": hex(oril_sz)},
        "make_raw_off": hex(make_raw),
        "mutual_exclusion": "Hooks libObj.so + 0x00DF1D20 (MakeRawInfoArea) — do NOT load with PhotonBin 6MP",
        "scan_report_used": str(args.scan_report) if args.scan_report else None,
        "status": "READY_FOR_SCAN_UPDATE" if not args.scan_report else "SCAN_VERIFIED_BUILD",
        "mod": {
            "path": str(mod_out), "bytes": len(mod_bytes), "sha256": mod_sha,
            "code_bytes": pack_info["code_bytes"], "bss_bytes": 65536,
            "submenu_items": pack_info.get("submenu_items"),
            "audit": elf_audit,
        },
        "archive": {"path": str(tar_path), "bytes": len(tar_bytes), "sha256": tar_sha, "members": verified},
        "libjit": {"path": str(libjit_so), "bytes": len(libjit_bytes), "sha256": sha256_bytes(libjit_bytes)},
    }
    (OUT / "double_exposure_20210810_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
