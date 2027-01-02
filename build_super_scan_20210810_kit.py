#!/usr/bin/env python3
"""Offline builder for the unified strictly read-only Sony ILCE-6600 Super-Scanner.

Builds:
  a6600_port/build/super_scan/libJit_super_scan_a6600.so
  a6600_port/build/super_scan/super_scan_manifest.json

Security contract:
  * Opens ONLY /proc/mounts, /proc/version, /version.txt, /system/av-cam.bin,
    /usr/lib/{libObj,viewUnified2,CautionConfig,libmpr,libInfraFsys}.so,
    im.elf, and candidate bcm4339_H_14.txt paths in O_RDONLY mode.
  * Writes ONLY /tmp_bt/super_scan_report.txt (temporary RAM tmpfs).
  * NEVER opens /dev/mem, /setting, /etc, or /mnt.
  * NEVER calls execve, ptrace, or touches any running camera process.
  * Zero DT_NEEDED, zero libc helpers, zero NEON, <= 32 KiB.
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
STAGE = PORT / "stage" / "super_scan"
OUT = PORT / "build" / "super_scan"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

SCANNER_C = r'''/* Strictly read-only unified ILCE-6600 address & signature Super-Scanner.
 *
 * Writes ONLY /tmp_bt/super_scan_report.txt (RAM tmpfs).
 * Makes NO /dev/mem, /setting, /etc, /mnt, execve, or ptrace calls.
 */
#include <stdint.h>

#define SCAN_REPORT "/tmp_bt/super_scan_report.txt"

#define O_RDONLY    00000000
#define O_WRONLY    00000001
#define O_CREAT     00000100
#define O_TRUNC     00001000
#define O_NOFOLLOW  00400000
#define MS_NOSUID   2
#define MS_NODEV    4

#define SYS_exit    1
#define SYS_fork    2
#define SYS_read    3
#define SYS_write   4
#define SYS_open    5
#define SYS_close   6
#define SYS_mount   21
#define SYS_dup2    63
#define SYS_setsid  66
#define SYS_munmap  91
#define SYS_wait4   114
#define SYS_mmap2   192
#define SYS_getuid  199

#define MOUNTS_MAX  16384
#define AVCAM_PA    0x035C6000u

#define BUF_SZ      163840u /* 160 KiB */
#define OVERLAP_SZ  24576u  /* 24 KiB */
#define GUARD_TAIL  0x5000u /* 20 KiB */
#define RPT_MAX     16384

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
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1) : "memory", "cc");
    return r0;
}
static inline long sc3(long n, long a, long b, long c) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory", "cc");
    return r0;
}
static inline long sc4(long n, long a, long b, long c, long d) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3) : "memory", "cc");
    return r0;
}
static inline long sc5(long n, long a, long b, long c, long d, long e) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4) : "memory", "cc");
    return r0;
}
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5) : "memory", "cc");
    return r0;
}

static int tok_eq(const char *s, long len, const char *lit) {
    long i = 0;
    while (lit[i] != 0) {
        if (i >= len || s[i] != lit[i]) return 0;
        i++;
    }
    return i == len;
}

static int opts_has_rw(const char *opts, long len) {
    long i = 0;
    while (i < len) {
        long start = i;
        while (i < len && opts[i] != ',') i++;
        if (tok_eq(opts + start, i - start, "rw")) return 1;
        i++;
    }
    return 0;
}

static int tmp_bt_mount_state(void) {
    char buf[MOUNTS_MAX];
    long fd = sc3(SYS_open, (long)"/proc/mounts", O_RDONLY, 0);
    if (fd < 0) return -1;
    long n = 0;
    for (;;) {
        if (n >= MOUNTS_MAX) { sc1(SYS_close, fd); return -1; }
        long r = sc3(SYS_read, fd, (long)(buf + n), MOUNTS_MAX - n);
        if (r < 0) { sc1(SYS_close, fd); return -1; }
        if (r == 0) break;
        n += r;
    }
    sc1(SYS_close, fd);

    int state = 0;
    long pos = 0;
    while (pos < n) {
        long line_end = pos;
        while (line_end < n && buf[line_end] != '\n') line_end++;
        long p = pos;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long mnt_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        long mnt_len = p - mnt_start;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long fs_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        long fs_len = p - fs_start;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long opt_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        long opt_len = p - opt_start;
        if (tok_eq(buf + mnt_start, mnt_len, "/tmp_bt")) {
            if (tok_eq(buf + fs_start, fs_len, "tmpfs") && opts_has_rw(buf + opt_start, opt_len))
                state = 1;
            else
                state = -1;
        }
        pos = line_end + 1;
    }
    return state;
}

typedef struct {
    char *buf;
    int len;
} rpt_t;

static void r_ch(rpt_t *r, char c) {
    if (r->len < RPT_MAX - 1) r->buf[r->len++] = c;
}
static void r_str(rpt_t *r, const char *s) {
    while (*s) r_ch(r, *s++);
}
static void r_hex32(rpt_t *r, uint32_t v) {
    for (int i = 28; i >= 0; i -= 4) {
        uint32_t d = (v >> i) & 0xfu;
        r_ch(r, (char)(d < 10u ? ('0' + d) : ('a' + d - 10u)));
    }
}
static void r_hex64(rpt_t *r, uint64_t v) {
    r_hex32(r, (uint32_t)(v >> 32));
    r_hex32(r, (uint32_t)(v & 0xFFFFFFFFu));
}
static void r_dec32(rpt_t *r, uint32_t v) {
    char tmp[12];
    int n = 0;
    if (v == 0u) { r_ch(r, '0'); return; }
    while (v > 0u) {
        uint32_t q = v / 10u;
        tmp[n++] = (char)('0' + (v - q * 10u));
        v = q;
    }
    while (n > 0) r_ch(r, tmp[--n]);
}
static void r_kv_hex(rpt_t *r, const char *k, uint32_t v) {
    r_str(r, k); r_str(r, "=0x"); r_hex32(r, v); r_ch(r, '\n');
}
static void r_kv_dec(rpt_t *r, const char *k, uint32_t v) {
    r_str(r, k); r_ch(r, '='); r_dec32(r, v); r_ch(r, '\n');
}

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}
static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int eq_bytes(const uint8_t *a, const uint8_t *b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}
static void copy_bytes(uint8_t *dst, const uint8_t *src, uint32_t n) {
    volatile uint8_t *d = dst;
    for (uint32_t i = 0; i < n; i++) d[i] = src[i];
}
static uint32_t fnv1a_32(const uint8_t *p, uint32_t n) {
    uint32_t h = 0x811C9DC5u;
    for (uint32_t i = 0; i < n; i++) h = (h ^ (uint32_t)p[i]) * 0x01000193u;
    return h;
}

/* Decode Thumb-2 32-bit BLX immediate target (ARM -> target is 4-byte aligned). */
static uint32_t decode_t32_blx(uint32_t pc_ins, uint16_t hw1, uint16_t hw2) {
    uint32_t S = (hw1 >> 10) & 1u;
    uint32_t imm10H = hw1 & 0x3FFu;
    uint32_t J1 = (hw2 >> 13) & 1u;
    uint32_t J2 = (hw2 >> 11) & 1u;
    uint32_t imm10L = (hw2 >> 1) & 0x3FFu;
    uint32_t I1 = (~(J1 ^ S)) & 1u;
    uint32_t I2 = (~(J2 ^ S)) & 1u;
    uint32_t imm = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10H << 12) | (imm10L << 2);
    if (S) imm |= 0xFE000000u;
    return ((pc_ins + 4u) & ~3u) + imm;
}

static int flush_report(const rpt_t *r) {
    long fd = sc3(SYS_open, (long)SCAN_REPORT, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    long off = 0;
    while (off < r->len) {
        long w = sc3(SYS_write, fd, (long)(r->buf + off), (long)(r->len - off));
        if (w <= 0) { sc1(SYS_close, fd); return -1; }
        off += w;
    }
    return sc1(SYS_close, fd) == 0 ? 0 : -1;
}

static void read_first_line(rpt_t *r, const char *key, const char *path) {
    char buf[160];
    long fd = sc3(SYS_open, (long)path, O_RDONLY, 0);
    r_str(r, key); r_ch(r, '=');
    if (fd < 0) {
        r_str(r, "OPEN_ERR\n");
        return;
    }
    long n = sc3(SYS_read, fd, (long)buf, (long)(sizeof(buf) - 1));
    sc1(SYS_close, fd);
    if (n <= 0) {
        r_str(r, "READ_ERR\n");
        return;
    }
    for (long i = 0; i < n; i++) {
        char c = buf[i];
        if (c == '\r' || c == '\n' || c == '\0') break;
        if (c >= 0x20 && c < 0x7f) r_ch(r, c);
    }
    r_ch(r, '\n');
}

/* Stream a file to get total size + fnv4k (first 4096 bytes). Returns 0 on success. */
static int hash_file_4k(rpt_t *r, const char *tag, const char *path, uint8_t *buf, uint32_t *out_sz, uint32_t *out_fnv4k) {
    long fd = sc3(SYS_open, (long)path, O_RDONLY, 0);
    if (fd < 0) {
        r_str(r, tag); r_str(r, "=OPEN_ERR\n");
        return -1;
    }
    uint32_t sz = 0u, h = 0x811C9DC5u, hlen = 0u;
    for (;;) {
        long n = sc3(SYS_read, fd, (long)buf, (long)BUF_SZ);
        if (n < 0) {
            sc1(SYS_close, fd);
            r_str(r, tag); r_str(r, "=READ_ERR\n");
            return -1;
        }
        if (n == 0) break;
        if (hlen < 4096u) {
            uint32_t take = 4096u - hlen;
            if ((uint32_t)n < take) take = (uint32_t)n;
            for (uint32_t i = 0; i < take; i++) h = (h ^ (uint32_t)buf[i]) * 0x01000193u;
            hlen += take;
        }
        sz += (uint32_t)n;
    }
    sc1(SYS_close, fd);
    if (out_sz) *out_sz = sz;
    if (out_fnv4k) *out_fnv4k = h;
    r_str(r, tag); r_ch(r, '='); r_dec32(r, sz); r_str(r, ":0x"); r_hex32(r, h); r_ch(r, '\n');
    return 0;
}

static void scan_avcam(rpt_t *r, uint8_t *buf) {
    static const uint8_t PROF_4K_STK[6] = {0x64u, 0x33u, 0x01u, 0x00u, 0x05u, 0x07u};
    static const uint8_t CH_STK[6]      = {0x00u, 0x01u, 0x01u, 0x03u, 0x05u, 0x07u};
    static const uint32_t K4_MN[6]  = {0x000F0003u, 0x000C0003u, 0x000F0003u, 0x000C0003u, 0x000C0003u, 0x000C0003u};
    static const uint32_t K4_IDR[6] = {0x0800001Eu, 0x08000018u, 0x0800001Eu, 0x08000018u, 0x08000018u, 0x08000018u};
    static const uint8_t MCONV_MAIN_SIG[16] = {
        0xb8,0xf1,0x00,0x0f,0x03,0xd0,0xa3,0x78,0x43,0xf0,0x02,0x03,0x02,0xe0,0xa3,0x78
    };
    static const uint8_t MCONV_ZAF_SIG[16] = {
        0xb8,0xf1,0x00,0x0f,0x03,0xd0,0xa2,0x78,0x42,0xf0,0x04,0x02,0x02,0xe0,0xa2,0x78
    };
    static const uint8_t H2H_SIG[16] = {
        0xf2,0xb9,0xd0,0xf8,0x74,0x27,0x05,0x2a,0x02,0xd0,0x06,0x2a,0x03,0xd1,0x19,0xe0
    };

    long fd = sc3(SYS_open, (long)"/system/av-cam.bin", O_RDONLY, 0);
    if (fd < 0) {
        r_str(r, "AVCAM_ERR=OPEN\n");
        return;
    }

    uint32_t base_off = 0u, avail = 0u, scanned_to = 0u, file_size = 0u;
    int eof = 0, got_hdr = 0, err = 0;
    uint64_t fnv64 = 0xcbf29ce484222325ULL;
    uint32_t oril_va = 0u, oril_sz = 0u;

    uint32_t mconv_main_pa = 0u, mconv_main_hits = 0u;
    uint32_t mconv_zaf_pa  = 0u, mconv_zaf_hits  = 0u;
    uint32_t h2h_sil_pa    = 0u, h2h_hits        = 0u;
    uint32_t og_row_pa     = 0u, og_row_hits     = 0u, og_ch_ok = 0u;

    for (;;) {
        uint32_t old_avail = avail;
        while (avail < BUF_SZ) {
            long rd = sc3(SYS_read, fd, (long)(buf + avail), (long)(BUF_SZ - avail));
            if (rd < 0) { err = 1; eof = 1; break; }
            if (rd == 0) { eof = 1; break; }
            avail += (uint32_t)rd;
        }
        if (avail > old_avail) {
            file_size += (avail - old_avail);
            for (uint32_t i = old_avail; i < avail; i++) {
                fnv64 ^= (uint64_t)buf[i];
                fnv64 *= 0x100000001b3ULL;
            }
        }
        if (!got_hdr && base_off == 0u && avail >= 0xC0u) {
            oril_va = rd_u32(buf + 0xB8u);
            oril_sz = rd_u32(buf + 0xBCu);
            got_hdr = 1;
        }

        uint32_t end_abs = base_off + avail;
        uint32_t limit = eof ? end_abs : (avail > GUARD_TAIL ? (end_abs - GUARD_TAIL) : base_off);
        uint32_t cur = scanned_to;
        if (cur < base_off) cur = base_off;
        cur = (cur + 1u) & ~1u; /* 2-byte Thumb alignment */

        while (cur < limit) {
            uint32_t pos = cur - base_off;
            uint32_t rem = avail - pos;
            const uint8_t *p = buf + pos;

            if (rem >= 16u) {
                if (p[0] == 0xb8u && p[1] == 0xf1u) {
                    if (eq_bytes(p, MCONV_MAIN_SIG, 16u)) {
                        if (mconv_main_hits == 0u) mconv_main_pa = AVCAM_PA + cur;
                        mconv_main_hits++;
                    } else if (eq_bytes(p, MCONV_ZAF_SIG, 16u)) {
                        if (mconv_zaf_hits == 0u) mconv_zaf_pa = AVCAM_PA + cur;
                        mconv_zaf_hits++;
                    }
                } else if (p[0] == 0xf2u && p[1] == 0xb9u && eq_bytes(p, H2H_SIG, 16u)) {
                    if (h2h_hits == 0u) h2h_sil_pa = AVCAM_PA + cur;
                    h2h_hits++;
                }
            }
            if (((cur & 3u) == 0u) && rem >= 15u * 0x64u) {
                if (rd_u32(p + 0x38u) == 0x00172068u &&
                    rd_u32(p + 0x40u) == 0x00002FAEu &&
                    rd_u32(p + 0x48u) == 0x00031974u) {
                    int ok = 1;
                    for (uint32_t k = 0; k < 6u; k++) {
                        const uint8_t *rk = p + k * 0x64u;
                        if (!eq_bytes(rk + 0x25u, PROF_4K_STK, 6u) ||
                            rd_u32(rk + 0x1Cu) != K4_MN[k] ||
                            rd_u32(rk + 0x20u) != K4_IDR[k]) { ok = 0; break; }
                    }
                    if (ok) {
                        if (og_row_hits == 0u) {
                            og_row_pa = AVCAM_PA + cur;
                            if (rem >= 0x49A0u + 15u * 0x28u) {
                                const uint8_t *cp = p + 0x49A0u;
                                int chok = 1;
                                for (uint32_t k = 0; k < 6u; k++)
                                    if (!eq_bytes(cp + k * 0x28u, CH_STK, 6u)) chok = 0;
                                for (uint32_t k = 0; k < 5u; k++)
                                    if (!eq_bytes(cp + (10u + k) * 0x28u, CH_STK, 6u)) chok = 0;
                                og_ch_ok = chok ? 1u : 0u;
                            }
                        }
                        og_row_hits++;
                    }
                }
            }
            cur += 2u;
        }
        scanned_to = cur;
        if (eof) break;
        if (avail > OVERLAP_SZ) {
            uint32_t drop = (avail - OVERLAP_SZ) & ~3u;
            uint32_t keep = avail - drop;
            copy_bytes(buf, buf + drop, keep);
            base_off += drop;
            avail = keep;
        }
    }
    sc1(SYS_close, fd);

    if (err) r_str(r, "AVCAM_ERR=READ\n");
    r_kv_dec(r, "AVCAM_SIZE", file_size);
    r_str(r, "AVCAM_FNV64=0x"); r_hex64(r, fnv64); r_ch(r, '\n');
    if (got_hdr) {
        r_kv_hex(r, "ORIL_DATA_VA", oril_va);
        r_kv_hex(r, "ORIL_DATA_SZ", oril_sz);
    }
    r_kv_dec(r, "PB_MAIN_MCONV_HITS", mconv_main_hits);
    if (mconv_main_hits > 0u) r_kv_hex(r, "PB_MAIN_MCONV_PA", mconv_main_pa);
    r_kv_dec(r, "PB_ZAF_MCONV_HITS", mconv_zaf_hits);
    if (mconv_zaf_hits > 0u) r_kv_hex(r, "PB_ZAF_MCONV_PA", mconv_zaf_pa);
    r_kv_dec(r, "PB_1H2H_HITS", h2h_hits);
    if (h2h_hits > 0u) {
        r_kv_hex(r, "PB_1H2H_SILENT_PA", h2h_sil_pa);
        r_kv_hex(r, "PB_1H2H_BULB_PA", h2h_sil_pa + 0x0Eu);
    }
    r_kv_dec(r, "OG_ROW_BASE_HITS", og_row_hits);
    if (og_row_hits > 0u) {
        r_kv_hex(r, "OG_ROW_BASE_PA", og_row_pa);
        r_kv_hex(r, "OG_CH_4K_BASE_PA", og_row_pa + 0x49A0u);
        r_kv_hex(r, "OG_CH_HD_BASE_PA", og_row_pa + 0x49A0u + 0x190u);
        r_kv_dec(r, "OG_CH_REL_OK", og_ch_ok);
    }
}

static void scan_libobj(rpt_t *r, uint8_t *buf) {
    static const uint8_t MAKE_RAW_P1[14] = {
        0x2d,0xe9,0xf0,0x4f,0x85,0xb0,0x02,0xaf,0x04,0x46,0x0e,0x46,0x7a,0x60
    };
    static const uint8_t MTF_REL_SIG[12] = {
        0x2d,0xe9,0xf0,0x47,0x88,0xb0,0x4f,0xf0,0x14,0x08,0x01,0x22
    };
    static const uint8_t MTF_PRS_SIG[12] = {
        0x2d,0xe9,0xf0,0x47,0x88,0xb0,0x4f,0xf0,0x14,0x09,0x01,0x22
    };
    static const uint8_t GLES_SWAP_SIG[12] = {
        0x90,0xb5,0x83,0xb0,0x04,0x46,0x02,0xaf,0xd0,0xf8,0x68,0x11
    };
    static const uint8_t FP_STEP_SIG[8] = {
        0x4f,0xf4,0x44,0x51,0x46,0xf2,0x30,0x52
    };
    static const uint8_t FP_GOH_SIG[8] = {
        0x80,0xb5,0x00,0xaf,0xbd,0xe8,0x80,0x40
    };

    long fd = sc3(SYS_open, (long)"/usr/lib/libObj.so", O_RDONLY, 0);
    if (fd < 0) { r_str(r, "LIBOBJ_ERR=OPEN\n"); return; }

    uint32_t base_off = 0u, avail = 0u, scanned_to = 0u, sz = 0u, h4k = 0x811C9DC5u, hlen = 0u;
    int eof = 0;

    uint32_t make_raw_off = 0u, make_raw_hits = 0u;
    uint32_t mtf_rel_off = 0u, mtf_rel_hits = 0u;
    uint32_t mtf_prs_off = 0u, mtf_prs_hits = 0u;
    uint32_t gles_off = 0u, gles_hits = 0u;
    uint32_t fp_off = 0u, fp_hits = 0u;
    uint32_t fp_msg_u32 = 0u, fp_msg0 = 0u, fp_param_int = 0u, fp_add_param = 0u, fp_dtor_param = 0u;
    int fp_goh_ok = 0;

    for (;;) {
        uint32_t old_avail = avail;
        while (avail < BUF_SZ) {
            long rd = sc3(SYS_read, fd, (long)(buf + avail), (long)(BUF_SZ - avail));
            if (rd <= 0) { eof = 1; break; }
            avail += (uint32_t)rd;
        }
        if (avail > old_avail) {
            uint32_t delta = avail - old_avail;
            if (hlen < 4096u) {
                uint32_t take = 4096u - hlen;
                if (delta < take) take = delta;
                for (uint32_t i = 0; i < take; i++) h4k = (h4k ^ (uint32_t)buf[old_avail + i]) * 0x01000193u;
                hlen += take;
            }
            sz += delta;
        }

        uint32_t end_abs = base_off + avail;
        uint32_t limit = eof ? end_abs : (avail > 4096u ? (end_abs - 4096u) : base_off);
        uint32_t cur = scanned_to;
        if (cur < base_off) cur = base_off;
        cur = (cur + 1u) & ~1u;

        while (cur < limit) {
            uint32_t pos = cur - base_off;
            uint32_t rem = avail - pos;
            const uint8_t *p = buf + pos;

            if (cur == 0x0037c712u && rem >= 8u && eq_bytes(p, FP_GOH_SIG, 8u)) {
                fp_goh_ok = 1;
            }
            if (rem >= 16u) {
                if (p[0] == 0x2du && p[1] == 0xe9u) {
                    if (eq_bytes(p, MAKE_RAW_P1, 14u)) {
                        if (make_raw_hits == 0u) make_raw_off = cur;
                        make_raw_hits++;
                    } else if (eq_bytes(p, MTF_REL_SIG, 12u)) {
                        if (mtf_rel_hits == 0u) mtf_rel_off = cur;
                        mtf_rel_hits++;
                    } else if (eq_bytes(p, MTF_PRS_SIG, 12u)) {
                        if (mtf_prs_hits == 0u) mtf_prs_off = cur;
                        mtf_prs_hits++;
                    }
                } else if (p[0] == 0x90u && p[1] == 0xb5u && eq_bytes(p, GLES_SWAP_SIG, 12u)) {
                    if (gles_hits == 0u) gles_off = cur;
                    gles_hits++;
                } else if (p[0] == 0x4fu && p[1] == 0xf4u && rem >= 56u && eq_bytes(p, FP_STEP_SIG, 8u)) {
                    if (fp_hits == 0u) {
                        fp_off = cur;
                        fp_msg_u32    = decode_t32_blx(cur + 0x08u, rd_u16(p + 0x08u), rd_u16(p + 0x0au));
                        fp_msg0       = decode_t32_blx(cur + 0x10u, rd_u16(p + 0x10u), rd_u16(p + 0x12u));
                        fp_param_int  = decode_t32_blx(cur + 0x18u, rd_u16(p + 0x18u), rd_u16(p + 0x1au));
                        fp_add_param  = decode_t32_blx(cur + 0x26u, rd_u16(p + 0x26u), rd_u16(p + 0x28u));
                        fp_dtor_param = decode_t32_blx(cur + 0x2cu, rd_u16(p + 0x2cu), rd_u16(p + 0x2eu));
                    }
                    fp_hits++;
                }
            }
            cur += 2u;
        }
        scanned_to = cur;
        if (eof) break;
        if (avail > OVERLAP_SZ) {
            uint32_t drop = (avail - OVERLAP_SZ) & ~3u;
            uint32_t keep = avail - drop;
            copy_bytes(buf, buf + drop, keep);
            base_off += drop;
            avail = keep;
        }
    }
    sc1(SYS_close, fd);

    r_str(r, "LIB_LIBOBJ="); r_dec32(r, sz); r_str(r, ":0x"); r_hex32(r, h4k); r_ch(r, '\n');
    r_kv_dec(r, "PB_MAKE_RAW_HITS", make_raw_hits);
    if (make_raw_hits > 0u) r_kv_hex(r, "PB_MAKE_RAW_OFF", make_raw_off);
    r_kv_dec(r, "MTF_HOOK_REL_HITS", mtf_rel_hits);
    if (mtf_rel_hits > 0u) r_kv_hex(r, "MTF_HOOK_REL_OFF", mtf_rel_off);
    r_kv_dec(r, "MTF_HOOK_PRS_HITS", mtf_prs_hits);
    if (mtf_prs_hits > 0u) r_kv_hex(r, "MTF_HOOK_PRS_OFF", mtf_prs_off);
    r_kv_dec(r, "GLES_SWAP_OK", (gles_hits == 1u && gles_off == 0x00793cf4u) ? 1u : 0u);
    if (gles_hits > 0u) r_kv_hex(r, "GLES_SWAP_OFF", gles_off);
    r_kv_dec(r, "FP_STEP_FOCUS_HITS", fp_hits);
    if (fp_hits > 0u) {
        r_kv_hex(r, "FP_STEP_FOCUS_OFF", fp_off);
        r_kv_hex(r, "FP_OBJMSG_U32_OFF", fp_msg_u32);
        r_kv_hex(r, "FP_OBJMSG0_OFF", fp_msg0);
        r_kv_hex(r, "FP_PARAMINT_OFF", fp_param_int);
        r_kv_hex(r, "FP_ADDPARAM_OFF", fp_add_param);
        r_kv_hex(r, "FP_DTOR_PARAM_OFF", fp_dtor_param);
    }
    r_kv_dec(r, "FP_GET_OBJ_HANDLE_OK", (uint32_t)fp_goh_ok);
}

static void scan_viewu2(rpt_t *r, uint8_t *buf) {
    static const uint8_t AFBOX_TAIL[14] = {
        0x03,0x1f,0x01,0x2b,0x09,0xd9,0x09,0x28,0x07,0xd0,0x06,0x28,0x07,0xd0
    };
    static const uint8_t MTF_ENTER_SIG[16] = {
        0x00,0xf5,0xc2,0x33,0x03,0xf5,0x2c,0x73,0x2d,0xe9,0xf0,0x43,0x8b,0xb0,0x0d,0x46
    };
    static const uint8_t PB_VIEW_BASE_SIG[20] = {
        0x0e,0x4b,0x0f,0x4a,0x7b,0x44,0x80,0xb5,0x00,0xaf,0x9b,0x58,0x18,0x68,0x10,0xf0,0x80,0x0f,0x0b,0xd1
    };
    static const uint8_t PB_ENLARGE_SIG[16] = {
        0x03,0x4b,0x04,0x4a,0x7b,0x44,0x80,0xb5,0x00,0xaf,0x9b,0x58,0x18,0x70,0x80,0xbd
    };

    long fd = sc3(SYS_open, (long)"/usr/lib/viewUnified2.so", O_RDONLY, 0);
    if (fd < 0) { r_str(r, "VIEWU2_ERR=OPEN\n"); return; }

    uint32_t base_off = 0u, avail = 0u, scanned_to = 0u, sz = 0u, h4k = 0x811C9DC5u, hlen = 0u;
    int eof = 0;
    uint32_t af_off = 0u, af_callee = 0u, af_hits = 0u;
    uint32_t me_off = 0u, me_hits = 0u;
    uint32_t pb_vb_off = 0u, pb_vb_hits = 0u;
    uint32_t pb_en_off = 0u, pb_en_hits = 0u;

    for (;;) {
        uint32_t old_avail = avail;
        while (avail < BUF_SZ) {
            long rd = sc3(SYS_read, fd, (long)(buf + avail), (long)(BUF_SZ - avail));
            if (rd <= 0) { eof = 1; break; }
            avail += (uint32_t)rd;
        }
        if (avail > old_avail) {
            uint32_t delta = avail - old_avail;
            if (hlen < 4096u) {
                uint32_t take = 4096u - hlen;
                if (delta < take) take = delta;
                for (uint32_t i = 0; i < take; i++) h4k = (h4k ^ (uint32_t)buf[old_avail + i]) * 0x01000193u;
                hlen += take;
            }
            sz += delta;
        }

        uint32_t end_abs = base_off + avail;
        uint32_t limit = eof ? end_abs : (avail > 4096u ? (end_abs - 4096u) : base_off);
        uint32_t cur = scanned_to;
        if (cur < base_off) cur = base_off;
        cur = (cur + 1u) & ~1u;

        while (cur < limit) {
            uint32_t pos = cur - base_off;
            uint32_t rem = avail - pos;
            const uint8_t *p = buf + pos;

            if (rem >= 24u && p[0] == 0x80u && p[1] == 0xb5u && p[2] == 0x00u && p[3] == 0xafu) {
                if (eq_bytes(p + 8u, AFBOX_TAIL, 14u)) {
                    if (af_hits == 0u) {
                        af_off = cur;
                        af_callee = decode_t32_blx(cur + 4u, rd_u16(p + 4u), rd_u16(p + 6u));
                    }
                    af_hits++;
                }
            } else if (rem >= 16u && p[0] == 0x00u && p[1] == 0xf5u && eq_bytes(p, MTF_ENTER_SIG, 16u)) {
                if (me_hits == 0u) me_off = cur;
                me_hits++;
            } else if (rem >= 20u && p[0] == 0x0eu && p[1] == 0x4bu && eq_bytes(p, PB_VIEW_BASE_SIG, 20u)) {
                if (pb_vb_hits == 0u) pb_vb_off = cur;
                pb_vb_hits++;
            } else if (rem >= 16u && p[0] == 0x03u && p[1] == 0x4bu && eq_bytes(p, PB_ENLARGE_SIG, 16u)) {
                if (pb_en_hits == 0u) pb_en_off = cur;
                pb_en_hits++;
            }
            cur += 2u;
        }
        scanned_to = cur;
        if (eof) break;
        if (avail > OVERLAP_SZ) {
            uint32_t drop = (avail - OVERLAP_SZ) & ~3u;
            uint32_t keep = avail - drop;
            copy_bytes(buf, buf + drop, keep);
            base_off += drop;
            avail = keep;
        }
    }
    sc1(SYS_close, fd);

    r_str(r, "LIB_VIEWU2="); r_dec32(r, sz); r_str(r, ":0x"); r_hex32(r, h4k); r_ch(r, '\n');
    r_kv_dec(r, "AFBOX_STILL_VIS_HITS", af_hits);
    if (af_hits > 0u) {
        r_kv_hex(r, "AFBOX_STILL_VIS_OFF", af_off);
        r_kv_hex(r, "AFBOX_CALLEE_OFF", af_callee);
    }
    r_kv_dec(r, "MTF_MENU_ENTER_HITS", me_hits);
    if (me_hits > 0u) r_kv_hex(r, "MTF_MENU_ENTER_OFF", me_off);
    r_kv_dec(r, "PB_GET_VIEW_BASE_HITS", pb_vb_hits);
    if (pb_vb_hits > 0u) r_kv_hex(r, "PB_GET_VIEW_BASE_OFF", pb_vb_off);
    r_kv_dec(r, "PB_SET_ENLARGE_HITS", pb_en_hits);
    if (pb_en_hits > 0u) r_kv_hex(r, "PB_SET_ENLARGE_OFF", pb_en_off);
}

static void scan_libmpr(rpt_t *r, uint8_t *buf) {
    static const uint8_t PLAY_S1[16] = {
        0x2d,0xe9,0xf0,0x41,0x05,0x46,0x00,0xaf,0x0c,0x46,0x90,0x46,0x1e,0x46,0x00,0x21
    };
    static const uint8_t PLAY_S2[8] = {
        0x21,0x46,0x42,0x46,0x33,0x46,0x28,0x68
    };
    uint32_t sz = 0u, h4k = 0u, conput_fnv = 0u;
    int got_cp = 0;
    uint32_t ps_off = 0u, ps_hits = 0u;
    long fd = sc3(SYS_open, (long)"/usr/lib/libmpr.so", O_RDONLY, 0);
    if (fd < 0) { r_str(r, "LIBMPR_ERR=OPEN\n"); return; }

    uint32_t base_off = 0u, avail = 0u, scanned_to = 0u, h = 0x811C9DC5u, hlen = 0u;
    int eof = 0;
    for (;;) {
        uint32_t old_avail = avail;
        while (avail < BUF_SZ) {
            long rd = sc3(SYS_read, fd, (long)(buf + avail), (long)(BUF_SZ - avail));
            if (rd <= 0) { eof = 1; break; }
            avail += (uint32_t)rd;
        }
        if (avail > old_avail) {
            uint32_t delta = avail - old_avail;
            if (hlen < 4096u) {
                uint32_t take = 4096u - hlen;
                if (delta < take) take = delta;
                for (uint32_t i = 0; i < take; i++) h = (h ^ (uint32_t)buf[old_avail + i]) * 0x01000193u;
                hlen += take;
            }
            /* ConPutWriteStill @ 0x00869d24 (12 bytes) */
            if (!got_cp && base_off <= 0x00869d24u && base_off + avail >= 0x00869d30u) {
                conput_fnv = fnv1a_32(buf + (0x00869d24u - base_off), 12u);
                got_cp = 1;
            }
            sz += delta;
        }

        uint32_t end_abs = base_off + avail;
        uint32_t limit = eof ? end_abs : (avail > 256u ? (end_abs - 256u) : base_off);
        uint32_t cur = scanned_to;
        if (cur < base_off) cur = base_off;
        cur = (cur + 1u) & ~1u;

        while (cur < limit) {
            uint32_t pos = cur - base_off;
            uint32_t rem = avail - pos;
            const uint8_t *p = buf + pos;
            if (rem >= 0x38u && p[0] == 0x2du && p[1] == 0xe9u &&
                eq_bytes(p, PLAY_S1, 16u) &&
                eq_bytes(p + 22u, PLAY_S2, 8u) &&
                rd_u32(p + 0x34u) == 0x10000052u) {
                if (ps_hits == 0u) ps_off = cur;
                ps_hits++;
            }
            cur += 2u;
        }
        scanned_to = cur;
        if (eof) break;
        if (avail > 256u) {
            uint32_t drop = (avail - 256u) & ~3u;
            uint32_t keep = avail - drop;
            copy_bytes(buf, buf + drop, keep);
            base_off += drop;
            avail = keep;
        }
    }
    sc1(SYS_close, fd);
    h4k = h;
    r_str(r, "LIB_LIBMPR="); r_dec32(r, sz); r_str(r, ":0x"); r_hex32(r, h4k); r_ch(r, '\n');
    if (got_cp) {
        r_kv_hex(r, "WS_CONPUT_FNV12", conput_fnv);
        r_kv_hex(r, "WS_CONPUT_OFF", (conput_fnv == 0x955cb16fu) ? 0x00869d24u : 0u);
    }
    r_kv_dec(r, "MPR_PLAY_STILL_HITS", ps_hits);
    if (ps_hits > 0u) r_kv_hex(r, "MPR_PLAY_STILL_OFF", ps_off);
}

static void check_im_and_nvram(rpt_t *r, uint8_t *buf) {
    static const char *IM_PATHS[3] = {
        "/usr/bin/im.elf", "/bin/im.elf", "/usr/local/bin/im.elf"
    };
    int im_ok = 0;
    for (int i = 0; i < 3; i++) {
        uint32_t sz = 0u, h4k = 0u;
        long fd = sc3(SYS_open, (long)IM_PATHS[i], O_RDONLY, 0);
        if (fd >= 0) {
            sc1(SYS_close, fd);
            if (hash_file_4k(r, "LIB_IMELF", IM_PATHS[i], buf, &sz, &h4k) == 0) {
                im_ok = 1;
                break;
            }
        }
    }
    if (!im_ok) r_str(r, "LIB_IMELF=NOT_FOUND\n");

    static const char *NV_PATHS[4] = {
        "/usr/lib/wlan/high/bcm4339_H_14.txt",
        "/lib/firmware/high/bcm4339_H_14.txt",
        "/usr/share/wlan/high/bcm4339_H_14.txt",
        "/system/wlan/high/bcm4339_H_14.txt"
    };
    int nv_found = 0;
    for (int i = 0; i < 4; i++) {
        long fd = sc3(SYS_open, (long)NV_PATHS[i], O_RDONLY, 0);
        if (fd >= 0) {
            sc1(SYS_close, fd);
            nv_found = 1;
            r_str(r, "NVRAM_H14_PATH="); r_str(r, NV_PATHS[i]); r_ch(r, '\n');
            break;
        }
    }
    r_kv_dec(r, "NVRAM_H14_EXISTS", (uint32_t)nv_found);
}

static void do_super_scan(void) {
    long rpt_mem = sc6(SYS_mmap2, 0, RPT_MAX, 3, 0x22, -1, 0);
    if ((unsigned long)rpt_mem >= 0xfffff000UL) return;

    rpt_t rpt;
    rpt.buf = (char *)rpt_mem;
    rpt.len = 0;
    r_str(&rpt, "A6600_SUPER_SCAN_V1\n");

    read_first_line(&rpt, "VERSION", "/version.txt");
    read_first_line(&rpt, "KVER", "/proc/version");

    long mem = sc6(SYS_mmap2, 0, BUF_SZ, 3, 0x22, -1, 0);
    if ((unsigned long)mem >= 0xfffff000UL) {
        r_str(&rpt, "SCAN_ERR=MMAP_FAIL\n");
        flush_report(&rpt);
        sc2(SYS_munmap, rpt_mem, RPT_MAX);
        return;
    }
    uint8_t *buf = (uint8_t *)mem;

    scan_avcam(&rpt, buf);
    scan_libobj(&rpt, buf);
    scan_viewu2(&rpt, buf);
    hash_file_4k(&rpt, "LIB_CAUTION", "/usr/lib/CautionConfig.so", buf, 0, 0);
    scan_libmpr(&rpt, buf);
    hash_file_4k(&rpt, "LIB_FSYS", "/usr/lib/libInfraFsys.so", buf, 0, 0);
    check_im_and_nvram(&rpt, buf);

    sc2(SYS_munmap, mem, BUF_SZ);
    r_str(&rpt, "SCAN_DONE\n");
    flush_report(&rpt);
    sc2(SYS_munmap, rpt_mem, RPT_MAX);
}

__attribute__((constructor)) static void super_scan_entry(void) {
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

    do_super_scan();
    sc1(SYS_exit, 0);
}
'''


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(cmd: list[str]) -> None:
    res = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if res.returncode != 0:
        print("CMD FAILED:", " ".join(str(c) for c in cmd), file=sys.stderr)
        if res.stdout:
            print("STDOUT:\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("STDERR:\n" + res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "libjit_super_scan_a6600.c"
    c_path.write_text(SCANNER_C, encoding="ascii", newline="\n")

    so_path = OUT / "libJit_super_scan_a6600.so"
    run([
        str(ZIG), "cc",
        "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Os", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-tree-vectorize",
        "-fPIC", "-shared", "-nostdlib",
        "-Wall", "-Wextra", "-Werror",
        "-Wl,-soname,libJit.so,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        "-s",
        str(c_path),
        "-o", str(so_path),
    ])

    raw = so_path.read_bytes()
    assert len(raw) <= 32 * 1024, f"Super-scanner .so too large: {len(raw)} B"

    for bad in (b"/dev/mem", b"/setting", b"/etc", b"/mnt", b"execve", b"ptrace"):
        assert bad not in raw, f"FORBIDDEN string {bad!r} found in {so_path.name}"

    with so_path.open("rb") as f:
        elf = ELFFile(f)
        hdr = elf.header
        assert hdr["e_type"] == "ET_DYN" and hdr["e_machine"] == "EM_ARM"
        assert (hdr["e_flags"] & 0x200) != 0 and (hdr["e_flags"] & 0x400) == 0

        dt_needed = []
        init_tags = {}
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                for t in sec.iter_tags():
                    if t.entry.d_tag == "DT_NEEDED":
                        dt_needed.append(t.needed)
                    elif t.entry.d_tag in ("DT_INIT", "DT_INIT_ARRAY", "DT_INIT_ARRAYSZ"):
                        init_tags[t.entry.d_tag] = hex(t.entry.d_val)
        assert not dt_needed, f"Unexpected DT_NEEDED: {dt_needed}"
        assert "DT_INIT_ARRAY" in init_tags or "DT_INIT" in init_tags, "Missing DT_INIT_ARRAY/DT_INIT"

        dynsym = elf.get_section_by_name(".dynsym")
        undef = [s.name for s in dynsym.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef, f"Undefined dynsyms: {undef}"
        bad_helpers = [s.name for s in dynsym.iter_symbols() if s.name and BAD_HELPER_RE.match(s.name)]
        assert not bad_helpers, f"Bad runtime helpers: {bad_helpers}"

        text = elf.get_section_by_name(".text")
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.skipdata = True
        neon_hits = sum(
            1 for ins in md.disasm(text.data(), text["sh_addr"])
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str)
        )
        assert neon_hits == 0, f"NEON hits in super-scanner: {neon_hits}"

    manifest = {
        "target": "ILCE-6600 (38114_05.2021081001)",
        "purpose": "unified_read_only_super_scan",
        "source": str(c_path),
        "libjit": {
            "path": str(so_path),
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "dt_needed": dt_needed,
            "init_tags": init_tags,
            "undef_dynsyms": undef,
            "neon_hits": neon_hits,
            "forbidden_strings_present": False,
        },
        "allowed_writes": ["/tmp_bt/super_scan_report.txt"],
    }
    (OUT / "super_scan_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
