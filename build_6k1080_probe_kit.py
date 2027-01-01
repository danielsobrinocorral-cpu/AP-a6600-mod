#!/usr/bin/env python3
"""Offline builder for the strictly read-only Sony ILCE-6600 (38114_05.2021081001)
6K-1080 (APL0 bypass + SSYC .bss + IMOLA chroma/stride) & 100p/120p Encoder Row Probe.

Builds:
  a6600_port/build/c6k_probe/libJit_6k1080_probe_a6600_20210810.so
  a6600_port/build/c6k_probe/c6k_probe_manifest.json

100% READ-ONLY SAFETY CONTRACT:
  * /dev/mem opened strictly O_RDONLY and mapped strictly PROT_READ (hardware MMU blocks writes).
  * /system/av-cam.bin opened strictly O_RDONLY.
  * Zero hooks in av-cam.bin or im.elf. Zero flash or SD card writes.
  * Fail-closed ORIL check (ORIL_DATA_VA=0x6450E500, ORIL_DATA_SZ=0x000D103C).
  * Locates and live-verifies on 38114_05.2021081001:
      1. SITE7_APL0     (8 B APL0 bypass + 64 B disassembly window)
      2. SITE8_CHROMA   (2 B IMOLA input_image_chroma = 0 -> 1)
      3. SITE9_IBUFWIDTH (26 B IMOLA InputBufferWidth x2 when compress == 0)
      4. SSYC YC-mode .bss table ({0x295, 1} at +0x00, +0x48, +0x6C in 0x04300000..0x044C0000)
      5. Live 100p/120p encoder rows 6..9 + create_ch rows 6..9 (plus sanity rows 0 and 10)
  * Writes <= 4 KiB text report to /tmp_bt/c6k_probe/report.txt.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "c6k_probe"
OUT = PORT / "build" / "c6k_probe"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

ORIL_DATA_VA = 0x6450E500
ORIL_DATA_SZ = 0x000D103C
AVC_ROW_BASE_PA = 0x03E51108
CH_4K_BASE_PA = 0x03E55AA8

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

PROBE_C = r'''/* Strictly read-only ILCE-6600 (38114_05.2021081001) 6K-1080 & 100p/120p Probe.
 * Zero writes to /dev/mem, flash, or SD. /dev/mem strictly O_RDONLY + PROT_READ.
 */
#include <stdint.h>

#ifndef CFG_EXPECT_ORIL_DATA_VA
#define CFG_EXPECT_ORIL_DATA_VA  0x6450E500u
#endif
#ifndef CFG_EXPECT_ORIL_DATA_SZ
#define CFG_EXPECT_ORIL_DATA_SZ  0x000D103Cu
#endif
#ifndef CFG_ROW_BASE_PA
#define CFG_ROW_BASE_PA          0x03E51108u
#endif
#ifndef CFG_CH_4K_BASE_PA
#define CFG_CH_4K_BASE_PA        0x03E55AA8u
#endif
#ifndef CFG_BSS_SCAN_START
#define CFG_BSS_SCAN_START       0x04300000u
#endif
#ifndef CFG_BSS_SCAN_END
#define CFG_BSS_SCAN_END         0x044C0000u
#endif

#define AVCAM_PA                 0x035C6000u
#define ORIL_MAGIC_0             0xEA00000Au
#define ORIL_MAGIC_1             0x4C49524Fu
#define ORIL_VERSION             0x00000004u

#define OUT_DIR                  "/tmp_bt/c6k_probe"
#define OUT_REPORT               OUT_DIR "/report.txt"
#define AVCAM_PATH               "/system/av-cam.bin"

#define SCAN_BUF_SZ              163840u
#define OVERLAP_SZ               256u
#define FMT_SZ                   4096
#define MOUNTS_SZ                16384

#define O_RDONLY                 00000000
#define O_WRONLY                 00000001
#define O_CREAT                  00000100
#define O_TRUNC                  00001000
#define O_NOFOLLOW               00400000
#define MS_NOSUID                2
#define MS_NODEV                 4
#define PROT_READ                1
#define PROT_WRITE               2
#define MAP_SHARED               0x01
#define MAP_PRIVATE              0x02
#define MAP_ANONYMOUS            0x20

#define SYS_exit                 1
#define SYS_fork                 2
#define SYS_read                 3
#define SYS_write                4
#define SYS_open                 5
#define SYS_close                6
#define SYS_mount                21
#define SYS_mkdir                39
#define SYS_dup2                 63
#define SYS_setsid               66
#define SYS_munmap               91
#define SYS_wait4                114
#define SYS_mmap2                192
#define SYS_getuid               199

static inline long sc0(long n) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = 0;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc1(long n, long a) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc2(long n, long a, long b) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r1), "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc3(long n, long a, long b, long c) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc4(long n, long a, long b, long c, long d) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b,
                  r2 __asm__("r2") = c, r3 __asm__("r3") = d;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc5(long n, long a, long b, long c, long d, long e) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b,
                  r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b,
                  r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory", "cc");
    return r0;
}

typedef struct {
    char *buf;
    int   len;
    int   cap;
} sb_t;

static void sb_ch(sb_t *s, char c) {
    if (s->len + 1 < s->cap) s->buf[s->len++] = c;
}
static void sb_str(sb_t *s, const char *p) {
    while (*p) sb_ch(s, *p++);
}
static void sb_hex8(sb_t *s, uint8_t v) {
    static const char H[17] = "0123456789abcdef";
    sb_ch(s, H[(v >> 4) & 0xfu]);
    sb_ch(s, H[v & 0xfu]);
}
static void sb_hex32(sb_t *s, uint32_t v) {
    static const char H[17] = "0123456789abcdef";
    for (int sh = 28; sh >= 0; sh -= 4) sb_ch(s, H[(v >> sh) & 0xfu]);
}
static void sb_bytes(sb_t *s, const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) sb_hex8(s, p[i]);
}
static void sb_u32(sb_t *s, uint32_t v) {
    char tmp[12];
    int n = 0;
    if (v == 0u) { sb_ch(s, '0'); return; }
    while (v > 0u && n < 11) {
        uint32_t q = 0u, r = v;
        while (r >= 10u) { r -= 10u; q++; }
        tmp[n++] = (char)('0' + r);
        v = q;
    }
    while (n > 0) sb_ch(s, tmp[--n]);
}

static int tmp_bt_mount_state(void) {
    long mem = sc6(SYS_mmap2, 0, MOUNTS_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)mem >= 0xfffff000UL) return -1;
    char *buf = (char *)mem;
    long fd = sc3(SYS_open, (long)"/proc/mounts", O_RDONLY, 0);
    if (fd < 0) { sc2(SYS_munmap, mem, MOUNTS_SZ); return -1; }
    int total = 0;
    while (total < MOUNTS_SZ - 1) {
        long r = sc3(SYS_read, fd, (long)(buf + total), MOUNTS_SZ - 1 - total);
        if (r <= 0) break;
        total += (int)r;
    }
    sc1(SYS_close, fd);
    buf[total] = '\0';
    int found = 0;
    for (int i = 0; i < total; ) {
        int ls = i;
        while (i < total && buf[i] != '\n') i++;
        int le = i;
        if (i < total && buf[i] == '\n') i++;
        int p = ls;
        while (p < le && buf[p] != ' ') p++;
        while (p < le && buf[p] == ' ') p++;
        int ms = p;
        while (p < le && buf[p] != ' ') p++;
        int ml = p - ms;
        if (ml == 7 && buf[ms]=='/' && buf[ms+1]=='t' && buf[ms+2]=='m' &&
            buf[ms+3]=='p' && buf[ms+4]=='_' && buf[ms+5]=='b' && buf[ms+6]=='t') {
            found = 1;
            break;
        }
    }
    sc2(SYS_munmap, mem, MOUNTS_SZ);
    return found;
}

static int write_file(const char *path, const char *buf, uint32_t len) {
    long fd = sc3(SYS_open, (long)path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    uint32_t pos = 0;
    while (pos < len) {
        long w = sc3(SYS_write, fd, (long)(buf + pos), (long)(len - pos));
        if (w <= 0) { sc1(SYS_close, fd); return -1; }
        pos += (uint32_t)w;
    }
    sc1(SYS_close, fd);
    return 0;
}

/* Strictly PROT_READ physical memory helper (handles cross-page reads up to 4096 B). */
static int read_pa_bytes(long memfd, uint32_t pa, uint8_t *out, uint32_t len) {
    uint32_t page = pa & ~0xfffu;
    uint32_t off = pa & 0xfffu;
    uint32_t map_sz = (off + len > 4096u) ? 8192u : 4096u;
    long m = sc6(SYS_mmap2, 0, (long)map_sz, PROT_READ, MAP_SHARED, memfd, (long)(page >> 12));
    if ((unsigned long)m >= 0xfffff000UL) return -1;
    const volatile uint8_t *src = (const volatile uint8_t *)m + off;
    for (uint32_t i = 0; i < len; i++) out[i] = src[i];
    sc2(SYS_munmap, m, (long)map_sz);
    return 0;
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int eq_bytes(const uint8_t *a, const uint8_t *b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static void do_probe(void) {
    sc2(SYS_mkdir, (long)OUT_DIR, 0700);
    long fmt_mem = sc6(SYS_mmap2, 0, FMT_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long scan_mem = sc6(SYS_mmap2, 0, SCAN_BUF_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)fmt_mem >= 0xfffff000UL || (unsigned long)scan_mem >= 0xfffff000UL) return;

    sb_t sb = { (char *)fmt_mem, 0, FMT_SZ };
    sb_str(&sb, "C6K_PROBE_V1\n");

    long memfd = sc3(SYS_open, (long)"/dev/mem", O_RDONLY, 0);
    if (memfd < 0) {
        sb_str(&sb, "DEVMEM_OPEN_ERR=1\n");
        write_file(OUT_REPORT, sb.buf, (uint32_t)sb.len);
        sc2(SYS_munmap, scan_mem, SCAN_BUF_SZ);
        sc2(SYS_munmap, fmt_mem, FMT_SZ);
        return;
    }

    /* 1. Fail-closed ORIL header check */
    uint8_t hdr[0xC0];
    int oril_ok = 0;
    if (read_pa_bytes(memfd, AVCAM_PA, hdr, 0xC0u) == 0) {
        uint32_t m0 = rd_le32(hdr + 0x00u);
        uint32_t m1 = rd_le32(hdr + 0x04u);
        uint32_t ver = rd_le32(hdr + 0x08u);
        uint32_t dva = rd_le32(hdr + 0xB8u);
        uint32_t dsz = rd_le32(hdr + 0xBCu);
        sb_str(&sb, "ORIL="); sb_hex32(&sb, m0); sb_ch(&sb, ':'); sb_hex32(&sb, m1);
        sb_ch(&sb, ':'); sb_hex32(&sb, ver); sb_ch(&sb, ':'); sb_hex32(&sb, dva);
        sb_ch(&sb, ':'); sb_hex32(&sb, dsz); sb_ch(&sb, '\n');
        oril_ok = (m0 == ORIL_MAGIC_0 && m1 == ORIL_MAGIC_1 && ver == ORIL_VERSION &&
                   dva == CFG_EXPECT_ORIL_DATA_VA && dsz == CFG_EXPECT_ORIL_DATA_SZ);
    }
    sb_str(&sb, "ORIL_OK="); sb_ch(&sb, oril_ok ? '1' : '0'); sb_ch(&sb, '\n');
    if (!oril_ok) {
        sc1(SYS_close, memfd);
        write_file(OUT_REPORT, sb.buf, (uint32_t)sb.len);
        sc2(SYS_munmap, scan_mem, SCAN_BUF_SZ);
        sc2(SYS_munmap, fmt_mem, FMT_SZ);
        return;
    }

    /* 2. Stream /system/av-cam.bin (O_RDONLY) for the 3 6K-1080 code sites */
    static const uint8_t SIG7_PRE[14]  = {0xc4,0xf8,0x2c,0x3d,0xd4,0xf8,0x58,0x3e,0x01,0x3b,0x04,0x2b,0x1a,0xd8};
    static const uint8_t SIG7_POST[7]  = {0x4b,0xf3,0x58,0x93,0xf8,0x3c,0x30};
    static const uint8_t SIG8[18]      = {0x36,0x30,0x03,0xb1,0x01,0x23,0x63,0x61,0x00,0x23,0xe3,0x61,0x42,0x46,0x10,0x9b,0x30,0x46};
    static const uint8_t SIG9[26]      = {0x84,0xf8,0x20,0x60,0x84,0xf8,0x21,0x60,0xe3,0x61,0x02,0x23,
                                          0x84,0xf8,0x22,0x60,0x84,0xf8,0x23,0x30,0xd5,0xf8,0xb0,0x77,0x00,0x2f};

    uint32_t s7_hits = 0u, s7_pa = 0u;
    uint32_t s8_hits = 0u, s8_pa = 0u;
    uint32_t s9_hits = 0u, s9_pa = 0u;
    uint8_t  s7_win[64];
    for (uint32_t i = 0; i < 64u; i++) s7_win[i] = 0u;

    long afd = sc3(SYS_open, (long)AVCAM_PATH, O_RDONLY, 0);
    if (afd >= 0) {
        uint8_t *buf = (uint8_t *)scan_mem;
        uint32_t file_off = 0u;
        uint32_t have = 0u;
        for (;;) {
            long r = sc3(SYS_read, afd, (long)(buf + have), (long)(SCAN_BUF_SZ - have));
            if (r <= 0) break;
            uint32_t total = have + (uint32_t)r;
            uint32_t scan_end = (total > 80u) ? (total - 80u) : 0u;
            for (uint32_t i = 0; i < scan_end; i += 2u) {
                if (buf[i] == 0xc4u && buf[i + 1u] == 0xf8u &&
                    eq_bytes(buf + i, SIG7_PRE, 14u) &&
                    eq_bytes(buf + i + 15u, SIG7_POST, 7u)) {
                    uint32_t hit_pa = AVCAM_PA + file_off + i + 8u;
                    if (s7_hits == 0u || hit_pa != s7_pa) {
                        s7_hits++;
                        if (s7_hits == 1u) {
                            s7_pa = hit_pa;
                            for (uint32_t k = 0; k < 64u; k++) s7_win[k] = buf[i + 8u + k];
                        }
                    }
                }
                if (buf[i] == 0x36u && buf[i + 1u] == 0x30u && eq_bytes(buf + i, SIG8, 18u)) {
                    uint32_t hit_pa = AVCAM_PA + file_off + i + 8u;
                    if (s8_hits == 0u || hit_pa != s8_pa) {
                        s8_hits++;
                        if (s8_hits == 1u) s8_pa = hit_pa;
                    }
                }
                if (buf[i] == 0x84u && buf[i + 1u] == 0xf8u && eq_bytes(buf + i, SIG9, 26u)) {
                    uint32_t hit_pa = AVCAM_PA + file_off + i;
                    if (s9_hits == 0u || hit_pa != s9_pa) {
                        s9_hits++;
                        if (s9_hits == 1u) s9_pa = hit_pa;
                    }
                }
            }
            if (total > OVERLAP_SZ) {
                uint32_t shift = total - OVERLAP_SZ;
                for (uint32_t k = 0; k < OVERLAP_SZ; k++) buf[k] = buf[shift + k];
                file_off += shift;
                have = OVERLAP_SZ;
            } else {
                have = total;
            }
        }
        sc1(SYS_close, afd);
    } else {
        sb_str(&sb, "AVCAM_OPEN_ERR=1\n");
    }

    /* Cross-check all 3 matched code sites in live /dev/mem (PROT_READ) */
    uint8_t live_buf[26];
    int s7_live_ok = 0, s8_live_ok = 0, s9_live_ok = 0;
    if (s7_pa && read_pa_bytes(memfd, s7_pa, live_buf, 8u) == 0)
        s7_live_ok = eq_bytes(live_buf, s7_win, 8u);
    if (s8_pa && read_pa_bytes(memfd, s8_pa, live_buf, 2u) == 0)
        s8_live_ok = (live_buf[0] == 0x00u && live_buf[1] == 0x23u);
    if (s9_pa && read_pa_bytes(memfd, s9_pa, live_buf, 26u) == 0)
        s9_live_ok = eq_bytes(live_buf, SIG9, 26u);

    sb_str(&sb, "SITE7_HITS="); sb_u32(&sb, s7_hits);
    sb_str(&sb, " PA=0x"); sb_hex32(&sb, s7_pa);
    sb_str(&sb, " LIVE="); sb_ch(&sb, s7_live_ok ? '1' : '0');
    sb_str(&sb, " STOCK="); sb_bytes(&sb, s7_win, 8u); sb_ch(&sb, '\n');
    sb_str(&sb, "SITE7_WIN="); sb_bytes(&sb, s7_win, 64u); sb_ch(&sb, '\n');

    sb_str(&sb, "SITE8_HITS="); sb_u32(&sb, s8_hits);
    sb_str(&sb, " PA=0x"); sb_hex32(&sb, s8_pa);
    sb_str(&sb, " LIVE="); sb_ch(&sb, s8_live_ok ? '1' : '0'); sb_ch(&sb, '\n');

    sb_str(&sb, "SITE9_HITS="); sb_u32(&sb, s9_hits);
    sb_str(&sb, " PA=0x"); sb_hex32(&sb, s9_pa);
    sb_str(&sb, " LIVE="); sb_ch(&sb, s9_live_ok ? '1' : '0'); sb_ch(&sb, '\n');

    /* 3. Live /dev/mem (PROT_READ) scan of av-cam .bss for SSYC YC-mode table */
    uint32_t ssyc_hits = 0u;
    uint32_t ssyc_pas[4] = {0u, 0u, 0u, 0u};
    uint32_t pair_hits = 0u;
    uint32_t pair_pas[12];
    for (uint32_t i = 0; i < 12u; i++) pair_pas[i] = 0u;

    for (uint32_t pg = CFG_BSS_SCAN_START; pg < CFG_BSS_SCAN_END; pg += 4096u) {
        long m = sc6(SYS_mmap2, 0, 8192, PROT_READ, MAP_SHARED, memfd, (long)(pg >> 12));
        if ((unsigned long)m >= 0xfffff000UL) continue;
        const volatile uint32_t *w = (const volatile uint32_t *)m;
        for (uint32_t idx = 0; idx < 1024u; idx++) {
            if (w[idx] == 0x00000295u && w[idx + 1u] == 0x00000001u) {
                uint32_t pa = pg + (idx << 2);
                if (pair_hits < 12u) pair_pas[pair_hits] = pa;
                pair_hits++;
                /* +0x48 = +18 words, +0x6C = +27 words */
                if (w[idx + 18u] == 0x00000295u && w[idx + 19u] == 0x00000001u &&
                    w[idx + 27u] == 0x00000295u && w[idx + 28u] == 0x00000001u) {
                    if (ssyc_hits < 4u) ssyc_pas[ssyc_hits] = pa;
                    ssyc_hits++;
                }
            }
        }
        sc2(SYS_munmap, m, 8192);
    }

    sb_str(&sb, "SSYC_HITS="); sb_u32(&sb, ssyc_hits);
    sb_str(&sb, " PAIR295_HITS="); sb_u32(&sb, pair_hits); sb_ch(&sb, '\n');
    for (uint32_t i = 0; i < ssyc_hits && i < 4u; i++) {
        uint32_t base = ssyc_pas[i];
        sb_str(&sb, "SSYC["); sb_u32(&sb, i);
        sb_str(&sb, "]=0x"); sb_hex32(&sb, base);
        sb_str(&sb, ",0x"); sb_hex32(&sb, base + 0x48u);
        sb_str(&sb, ",0x"); sb_hex32(&sb, base + 0x6Cu);
        uint8_t ctx[0x90];
        if (read_pa_bytes(memfd, base, ctx, 0x90u) == 0) {
            sb_str(&sb, " W00="); sb_hex32(&sb, rd_le32(ctx + 0x00u)); sb_ch(&sb, ':'); sb_hex32(&sb, rd_le32(ctx + 0x04u));
            sb_str(&sb, " W24="); sb_hex32(&sb, rd_le32(ctx + 0x24u)); sb_ch(&sb, ':'); sb_hex32(&sb, rd_le32(ctx + 0x28u));
            sb_str(&sb, " W48="); sb_hex32(&sb, rd_le32(ctx + 0x48u)); sb_ch(&sb, ':'); sb_hex32(&sb, rd_le32(ctx + 0x4Cu));
            sb_str(&sb, " W6C="); sb_hex32(&sb, rd_le32(ctx + 0x6Cu)); sb_ch(&sb, ':'); sb_hex32(&sb, rd_le32(ctx + 0x70u));
        }
        sb_ch(&sb, '\n');
    }
    if (ssyc_hits == 0u && pair_hits > 0u) {
        sb_str(&sb, "PAIR295_LIST=");
        for (uint32_t i = 0; i < pair_hits && i < 12u; i++) {
            if (i) sb_ch(&sb, ',');
            sb_str(&sb, "0x"); sb_hex32(&sb, pair_pas[i]);
        }
        sb_ch(&sb, '\n');
    }

    /* 4. Live /dev/mem (PROT_READ) dump of 100p/120p rows 6..9 + sanity rows 0, 10 */
    static const uint8_t CHECK_ROWS[6] = {0u, 6u, 7u, 8u, 9u, 10u};
    for (uint32_t k = 0; k < 6u; k++) {
        uint32_t r = CHECK_ROWS[k];
        uint8_t rb[0x50];
        uint8_t cb[8];
        if (read_pa_bytes(memfd, CFG_ROW_BASE_PA + r * 0x64u, rb, 0x50u) == 0 &&
            read_pa_bytes(memfd, CFG_CH_4K_BASE_PA + r * 0x28u, cb, 8u) == 0) {
            sb_str(&sb, "ROW"); sb_u32(&sb, r);
            sb_str(&sb, " mn="); sb_hex32(&sb, rd_le32(rb + 0x1Cu));
            sb_str(&sb, " idr="); sb_hex32(&sb, rd_le32(rb + 0x20u));
            sb_str(&sb, " p="); sb_bytes(&sb, rb + 0x25u, 6u);
            sb_str(&sb, " c="); sb_bytes(&sb, cb, 6u);
            sb_str(&sb, " t="); sb_hex32(&sb, rd_le32(rb + 0x38u));
            sb_str(&sb, " pv="); sb_hex32(&sb, rd_le32(rb + 0x40u));
            sb_str(&sb, " cv="); sb_hex32(&sb, rd_le32(rb + 0x48u));
            sb_ch(&sb, '\n');
        }
    }

    sb_str(&sb, "PROBE_DONE\n");
    sc1(SYS_close, memfd);
    write_file(OUT_REPORT, sb.buf, (uint32_t)sb.len);
    sc2(SYS_munmap, scan_mem, SCAN_BUF_SZ);
    sc2(SYS_munmap, fmt_mem, FMT_SZ);
}

__attribute__((constructor)) static void c6k_probe_entry(void) {
    if (sc0(SYS_getuid) != 0) return;
    long child = sc0(SYS_fork);
    if (child < 0) return;
    if (child > 0) {
        while (sc4(SYS_wait4, child, 0, 0, 0) == -4) {}
        return;
    }
    if (sc0(SYS_fork) != 0) sc1(SYS_exit, 0);
    if (sc0(SYS_setsid) < 0) sc1(SYS_exit, 1);
    for (long fd = 0; fd < 256; fd++) sc1(SYS_close, fd);
    if (sc3(SYS_open, (long)"/dev/null", O_RDONLY, 0) != 0 ||
        sc3(SYS_open, (long)"/dev/null", O_WRONLY, 0) != 1 ||
        sc2(SYS_dup2, 1, 2) != 2)
        sc1(SYS_exit, 1);

    int st = tmp_bt_mount_state();
    if (st < 0) sc1(SYS_exit, 2);
    if (st == 0) {
        if (sc5(SYS_mount, (long)"tmpfs", (long)"/tmp_bt", (long)"tmpfs", MS_NOSUID | MS_NODEV,
                (long)"size=4096k,mode=0700") != 0)
            sc1(SYS_exit, 3);
    }
    do_probe();
    sc1(SYS_exit, 0);
}
'''


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_so(so_path: Path, c_path: Path, extra_defs: list[str] | None = None) -> bytes:
    cmd = [
        str(ZIG), "cc",
        "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-tree-vectorize",
        "-fPIC", "-shared", "-nostdlib",
        "-Wall", "-Wextra", "-Werror",
        "-Wl,-soname,libJit.so,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        "-s",
    ]
    if extra_defs:
        cmd.extend(extra_defs)
    cmd.extend([str(c_path), "-o", str(so_path)])
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)
    return so_path.read_bytes()


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "libjit_6k1080_probe_a6600.c"
    c_path.write_text(PROBE_C, encoding="ascii", newline="\n")
    so_path = OUT / "libJit_6k1080_probe_a6600_20210810.so"
    raw = build_so(so_path, c_path)

    assert len(raw) <= 32 * 1024, f"Too large: {len(raw)}"
    for bad in (b"/setting", b"/etc", b"/mnt", b"/dev/mmca", b"execve", b"ptrace"):
        assert bad not in raw, f"Forbidden string {bad!r} in {so_path.name}"

    with so_path.open("rb") as f:
        elf = ELFFile(f)
        dt_needed = [
            t.needed
            for sec in elf.iter_sections() if isinstance(sec, DynamicSection)
            for t in sec.iter_tags() if t.entry.d_tag == "DT_NEEDED"
        ]
        assert not dt_needed, f"DT_NEEDED: {dt_needed}"
        dynsym = elf.get_section_by_name(".dynsym")
        bad_helpers = [s.name for s in dynsym.iter_symbols() if s.name and BAD_HELPER_RE.match(s.name)]
        assert not bad_helpers, f"Bad helpers: {bad_helpers}"
        text = elf.get_section_by_name(".text")
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.skipdata = True
        neon_hits = sum(
            1 for ins in md.disasm(text.data(), text["sh_addr"])
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str)
        )
        assert neon_hits == 0, f"NEON hits: {neon_hits}"

    manifest = {
        "target": "ILCE-6600",
        "fw_build": "38114_05.2021081001",
        "purpose": "readonly_6k1080_and_100p_probe",
        "libjit": {
            "path": str(so_path),
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "dt_needed": [],
            "neon_hits": 0,
        },
        "safety": {
            "devmem_flags": "O_RDONLY + PROT_READ only",
            "avcam_flags": "O_RDONLY only",
            "sd_writes": 0,
            "flash_writes": 0,
            "hooks": 0,
            "ptrace": False,
        },
    }
    (OUT / "c6k_probe_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
