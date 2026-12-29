#!/usr/bin/env python3
"""Offline builder for the strictly read-only Sony ILCE-6600 Gyro + IBIS RAM-address scanner.

Builds:
  a6600_port/build/gyro_scan/libJit_scan_gyro_a6600.so
  a6600_port/build/gyro_scan/gyro_scan_manifest.json

Security contract:
  * Opens ONLY /proc/mounts, /version.txt, and /system/av-cam.bin in O_RDONLY mode.
  * Writes ONLY /tmp_bt/scan/gyro_report.txt (temporary RAM tmpfs).
  * NEVER opens /dev/mem, /setting, /etc, or /mnt.
  * NEVER calls execve, ptrace, or touches any running camera process.
  * Reuses /tmp_bt when already mounted as rw tmpfs (ILCE-6600 boot behavior).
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
STAGE = PORT / "stage" / "gyro_scan"
OUT = PORT / "build" / "gyro_scan"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

SCANNER_C = r'''/* Strictly read-only ILCE-6600 Gyro + IBIS + SteadyShot RAM-address scanner.
 *
 * Reads ONLY:
 *   /proc/mounts
 *   /version.txt
 *   /system/av-cam.bin
 *   /usr/bin/im.elf          (size + FNV-1a of first 4 KiB)
 *   /usr/lib/libmpr.so       (size + FNV-1a of first 4 KiB)
 *   /usr/lib/libInfraFsys.so (size + FNV-1a of first 4 KiB)
 * Writes ONLY:
 *   /tmp_bt/scan/gyro_report.txt
 *
 * Resolves exact shifted physical RAM addresses (for 38114_05.2021081001 or any
 * v1.10 sub-build) using literal-pool-independent Thumb-2 instruction signatures:
 *   1. GYRO_STRUCT_PA    (api_get_gyro_act_sens_rsrc: raw XYZ + 3x3 matrix)
 *   2. IBIS_AXIS_BASE_PA (get_ibis_axis_struct: stride 0x2A8, Hall_AD_0/1 ring)
 *   3. IBIS_COMMON_PA    (get_ibis_common_struct: right after get_ibis_axis_struct)
 *   4. SEQ_CTX_PA        (get_seq_ctx: SteadyShot movie state +0x788, manual flen +0x790)
 */
#include <stdint.h>

#define SCAN_DIR    "/tmp_bt/scan"
#define SCAN_REPORT SCAN_DIR "/gyro_report.txt"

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
#define SYS_mkdir   39
#define SYS_dup2    63
#define SYS_setsid  66
#define SYS_munmap  91
#define SYS_wait4   114
#define SYS_pread64 180
#define SYS_mmap2   192
#define SYS_getuid  199

#define MOUNTS_MAX  16384
#define AVCAM_VA    0x635C6000u
#define AVCAM_PA    0x035C6000u
#define VA_TO_PA    0x60000000u

#define BUF_SZ      163840u /* 160 KiB */
#define OVERLAP_SZ  4096u   /* 4 KiB: plenty for 32-byte sigs + 1 KiB Thumb literal pools */
#define GUARD_TAIL  1024u   /* Keep >=1 KiB ahead so Thumb ldr [pc, #imm] literal pools stay in-window */
#define RPT_MAX     4096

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

/* ARM EABI pread64(fd, buf, count, pad=0, off_lo, off_hi) */
static inline long sys_pread32(long fd, void *buf, uint32_t count, uint32_t off) {
    return sc6(SYS_pread64, fd, (long)buf, (long)count, 0, (long)off, 0);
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

/* 0: not mounted; 1: rw tmpfs (safe to reuse); -1: unreadable or non-tmpfs/ro. */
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

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int mem_eq(const uint8_t *a, const uint8_t *b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}
static void copy_bytes_no_libc(uint8_t *dst, const uint8_t *src, uint32_t n) {
    volatile uint8_t *d = dst;
    for (uint32_t i = 0; i < n; i++) d[i] = src[i];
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

static int32_t decode_thumb_bl_disp(uint16_t hw1, uint16_t hw2) {
    uint32_t S = (hw1 >> 10) & 1u;
    uint32_t imm10 = hw1 & 0x3FFu;
    uint32_t J1 = (hw2 >> 13) & 1u;
    uint32_t J2 = (hw2 >> 11) & 1u;
    uint32_t imm11 = hw2 & 0x7FFu;
    uint32_t I1 = (~(J1 ^ S)) & 1u;
    uint32_t I2 = (~(J2 ^ S)) & 1u;
    uint32_t u = (S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1);
    if (S) u |= 0xFE000000u;
    return (int32_t)u;
}

static void scan_lib_fp(rpt_t *r, const char *tag, const char *path, uint8_t *buf) {
    long fd = sc3(SYS_open, (long)path, O_RDONLY, 0);
    r_str(r, tag); r_ch(r, '=');
    if (fd < 0) {
        r_str(r, "OPEN_ERR\n");
        return;
    }
    uint32_t total = 0u;
    uint32_t h4k = 0x811C9DC5u;
    for (;;) {
        long n = sc3(SYS_read, fd, (long)buf, (long)BUF_SZ);
        if (n < 0) { sc1(SYS_close, fd); r_str(r, "READ_ERR\n"); return; }
        if (n == 0) break;
        for (long i = 0; i < n; i++) {
            if (total + (uint32_t)i < 4096u) {
                h4k = (h4k ^ (uint32_t)buf[i]) * 0x01000193u;
            }
        }
        total += (uint32_t)n;
    }
    sc1(SYS_close, fd);
    r_dec32(r, total);
    r_ch(r, ':');
    r_hex32(r, h4k);
    r_ch(r, '\n');
}

static void do_scan(void) {
    (void)sc2(SYS_mkdir, (long)SCAN_DIR, 0700);

    long rpt_mem = sc6(SYS_mmap2, 0, RPT_MAX, 3 /* PROT_READ|PROT_WRITE */,
                       0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if ((unsigned long)rpt_mem >= 0xfffff000UL) return;

    rpt_t rpt;
    rpt.buf = (char *)rpt_mem;
    rpt.len = 0;

    r_str(&rpt, "A6600_GYRO_SCAN_V1\n");

    /* 1. Read /version.txt */
    {
        char vbuf[64];
        long vfd = sc3(SYS_open, (long)"/version.txt", O_RDONLY, 0);
        r_str(&rpt, "VERSION=");
        if (vfd >= 0) {
            long vn = sc3(SYS_read, vfd, (long)vbuf, sizeof(vbuf) - 1);
            sc1(SYS_close, vfd);
            if (vn > 0) {
                for (long i = 0; i < vn; i++) {
                    char c = vbuf[i];
                    if (c == '\r' || c == '\n' || c == '\0') break;
                    if (c >= 0x20 && c < 0x7f) r_ch(&rpt, c);
                }
            } else {
                r_str(&rpt, "READ_ERR");
            }
        } else {
            r_str(&rpt, "OPEN_ERR");
        }
        r_ch(&rpt, '\n');
    }

    /* 2. Allocate 160 KiB streaming buffer */
    long mem = sc6(SYS_mmap2, 0, BUF_SZ, 3 /* PROT_READ|PROT_WRITE */,
                   0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if ((unsigned long)mem >= 0xfffff000UL) {
        r_str(&rpt, "SCAN_ERR=MMAP_FAIL\n");
        flush_report(&rpt);
        sc2(SYS_munmap, rpt_mem, RPT_MAX);
        return;
    }
    uint8_t *buf = (uint8_t *)mem;

    /* 3. Literal-pool-independent Thumb-2 signatures */
    static const uint8_t SIG_GYRO[32] = {
        0x93, 0xf8, 0x92, 0x40, 0x93, 0xf8, 0x91, 0x20,
        0x93, 0xf8, 0x94, 0x10, 0x42, 0xea, 0x04, 0x24,
        0x93, 0xf8, 0x93, 0x20, 0x93, 0xf8, 0x96, 0x50,
        0x42, 0xea, 0x01, 0x21, 0x93, 0xf8, 0x95, 0x20
    };
    static const uint8_t SIG_IBIS[12] = {
        0x4f, 0xf4, 0x2a, 0x72, 0x7b, 0x44, 0x02, 0xfb, 0x00, 0x30, 0x70, 0x47
    };
    static const uint8_t SIG_SEQ[14] = {
        0x01, 0x2e, 0x05, 0x46, 0x49, 0xd1, 0xd0, 0xf8, 0x70, 0x27, 0x23, 0x7a, 0x9a, 0x42
    };
    static const uint8_t GETTER_R0[6] = {
        0x01, 0x48, 0x78, 0x44, 0x70, 0x47
    };
    static const uint8_t SIG_RING_HEAD[14] = {
        0x02, 0x28, 0x88, 0xbf, 0x00, 0x20, 0x0f, 0x29,
        0x88, 0xbf, 0x00, 0x21, 0x0a, 0x22
    };
    static const uint8_t SIG_RING_TAIL[12] = {
        0x02, 0xfb, 0x01, 0x00, 0x7b, 0x44, 0x33, 0xf9, 0x10, 0x00, 0x70, 0x47
    };
    static const uint8_t SIG_MCU[10] = {
        0x04, 0x46, 0x90, 0xf8, 0x2a, 0x00, 0x94, 0xf8, 0x2b, 0x10
    };

    long afd = sc3(SYS_open, (long)"/system/av-cam.bin", O_RDONLY, 0);
    if (afd < 0) {
        r_str(&rpt, "AVCAM_OPEN_ERR\n");
    } else {
        uint32_t base_off = 0u;
        uint32_t avail = 0u;
        uint32_t scanned_to = 0u;
        uint32_t file_size = 0u;
        int eof = 0;
        int got_hdr = 0;
        int scan_err = 0;
        uint64_t fnv64 = 0xcbf29ce484222325ULL;
        uint32_t hdr_w[6] = {0, 0, 0, 0, 0, 0};

        uint32_t gyro_hits = 0u, gyro_func_off = 0u, gyro_va = 0u;
        uint32_t ibis_hits = 0u, ibis_func_off = 0u, ibis_axis_va = 0u, ibis_common_va = 0u;
        uint32_t seq_hits = 0u, seq_bl_off = 0u, seq_getter_off = 0u, seq_ctx_va = 0u;
        uint32_t ring_hits = 0u, ring_func_off = 0u, ring_va = 0u;
        uint32_t mcu_hits = 0u, mcu_bl_off = 0u, mcu_getter_off = 0u, mcu_got_va = 0u, mcu_pkt_va = 0u;

        for (;;) {
            uint32_t old_avail = avail;
            while (avail < BUF_SZ) {
                long rd = sc3(SYS_read, afd, (long)(buf + avail), (long)(BUF_SZ - avail));
                if (rd < 0) { scan_err = 1; eof = 1; break; }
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
                hdr_w[0] = rd_u32(buf + 0x00u);
                hdr_w[1] = rd_u32(buf + 0x04u);
                hdr_w[2] = rd_u32(buf + 0x08u);
                hdr_w[3] = rd_u32(buf + 0x0Cu);
                hdr_w[4] = rd_u32(buf + 0xB8u);
                hdr_w[5] = rd_u32(buf + 0xBCu);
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

                /* 1. api_get_gyro_act_sens_rsrc (32B sig at func+8) */
                if (p[0] == 0x93u && p[1] == 0xf8u && rem >= 32u && pos >= 8u && mem_eq(p, SIG_GYRO, 32u)) {
                    uint32_t foff = cur - 8u;
                    uint16_t hw_ldr = rd_u16(p - 8);
                    uint16_t hw_add = rd_u16(p - 4);
                    if ((hw_ldr & 0xFF00u) == 0x4B00u && hw_add == 0x447Bu) {
                        uint32_t lit_off = ((foff + 4u) & ~3u) + (((uint32_t)(hw_ldr & 0xFFu)) << 2);
                        if (lit_off >= base_off && (lit_off + 4u) <= end_abs) {
                            uint32_t lit = rd_u32(buf + (lit_off - base_off));
                            gyro_hits++;
                            if (gyro_hits == 1u) {
                                gyro_func_off = foff;
                                gyro_va = (AVCAM_VA + foff + 8u) + lit;
                            }
                        }
                    }
                }

                /* 2. get_ibis_axis_struct (12B sig at func+2) + get_ibis_common_struct (+0x14) */
                if (p[0] == 0x4fu && p[1] == 0xf4u && rem >= 32u && pos >= 2u && mem_eq(p, SIG_IBIS, 12u)) {
                    uint32_t foff = cur - 2u;
                    uint16_t hw_ldr = rd_u16(p - 2);
                    if ((hw_ldr & 0xFF00u) == 0x4B00u) {
                        uint32_t lit_off = ((foff + 4u) & ~3u) + (((uint32_t)(hw_ldr & 0xFFu)) << 2);
                        if (lit_off >= base_off && (lit_off + 4u) <= end_abs) {
                            uint32_t lit = rd_u32(buf + (lit_off - base_off));
                            ibis_hits++;
                            if (ibis_hits == 1u) {
                                ibis_func_off = foff;
                                ibis_axis_va = (AVCAM_VA + foff + 10u) + lit;
                                /* Check get_ibis_common_struct right after at foff+0x14 */
                                uint32_t coff = foff + 0x14u;
                                if ((coff + 12u) <= end_abs && mem_eq(buf + (coff - base_off), GETTER_R0, 6u)) {
                                    uint32_t clit_off = ((coff + 4u) & ~3u) + 4u;
                                    if ((clit_off + 4u) <= end_abs) {
                                        uint32_t clit = rd_u32(buf + (clit_off - base_off));
                                        ibis_common_va = (AVCAM_VA + coff + 6u) + clit;
                                    }
                                }
                            }
                        }
                    }
                }

                /* 3. seq_ctx caller (14B sig after BL get_seq_ctx) */
                if (p[0] == 0x01u && p[1] == 0x2eu && rem >= 14u && pos >= 4u && mem_eq(p, SIG_SEQ, 14u)) {
                    uint32_t bl_off = cur - 4u;
                    uint16_t hw1 = rd_u16(p - 4);
                    uint16_t hw2 = rd_u16(p - 2);
                    if ((hw1 & 0xF800u) == 0xF000u && (hw2 & 0xD000u) == 0xD000u) {
                        int32_t disp = decode_thumb_bl_disp(hw1, hw2);
                        int32_t tgt = (int32_t)(bl_off + 4u) + disp;
                        if (tgt >= 0) {
                            seq_hits++;
                            if (seq_hits == 1u) {
                                seq_bl_off = bl_off;
                                seq_getter_off = (uint32_t)tgt;
                            }
                        }
                    }
                }

                /* 4. Live 16x10 IBIS sensor ring buffer getter (0x6384cb5c in July 2020) */
                if (p[0] == 0x02u && p[1] == 0x28u && rem >= 32u &&
                    mem_eq(p, SIG_RING_HEAD, 14u) && mem_eq(p + 16, SIG_RING_TAIL, 12u)) {
                    uint16_t hw_ldr = rd_u16(p + 14);
                    if ((hw_ldr & 0xFF00u) == 0x4B00u) {
                        uint32_t lit_off = ((cur + 18u) & ~3u) + (((uint32_t)(hw_ldr & 0xFFu)) << 2);
                        if (lit_off >= base_off && (lit_off + 4u) <= end_abs) {
                            uint32_t lit = rd_u32(buf + (lit_off - base_off));
                            ring_hits++;
                            if (ring_hits == 1u) {
                                ring_func_off = cur;
                                ring_va = (AVCAM_VA + cur + 24u) + lit;
                            }
                        }
                    }
                }

                /* 5. Live IBIS MCU SPI/IPC packet consumer (0x63d2ace2 -> BL get_ibis_mcu_pkt) */
                if (p[0] == 0x04u && p[1] == 0x46u && rem >= 10u && pos >= 4u && mem_eq(p, SIG_MCU, 10u)) {
                    uint32_t bl_off = cur - 4u;
                    uint16_t hw1 = rd_u16(p - 4);
                    uint16_t hw2 = rd_u16(p - 2);
                    if ((hw1 & 0xF800u) == 0xF000u && (hw2 & 0xD000u) == 0xD000u) {
                        int32_t disp = decode_thumb_bl_disp(hw1, hw2);
                        int32_t tgt = (int32_t)(bl_off + 4u) + disp;
                        if (tgt >= 0) {
                            mcu_hits++;
                            if (mcu_hits == 1u) {
                                mcu_bl_off = bl_off;
                                mcu_getter_off = (uint32_t)tgt;
                            }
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
                copy_bytes_no_libc(buf, buf + drop, keep);
                base_off += drop;
                avail = keep;
            }
        }

        /* Resolve seq_ctx getter via pread64 on the still-open O_RDONLY fd */
        if (seq_hits > 0u && seq_getter_off + 12u <= file_size) {
            uint8_t gbuf[16];
            long pr = sys_pread32(afd, gbuf, 16u, seq_getter_off);
            if (pr >= 12 && mem_eq(gbuf, GETTER_R0, 6u)) {
                uint32_t slit_off = ((seq_getter_off + 4u) & ~3u) + 4u;
                uint32_t rel = slit_off - seq_getter_off;
                if (rel + 4u <= (uint32_t)pr) {
                    uint32_t slit = rd_u32(gbuf + rel);
                    seq_ctx_va = (AVCAM_VA + seq_getter_off + 6u) + slit;
                }
            }
        }

        /* Resolve IBIS MCU packet GOT slot via pread64 */
        if (mcu_hits > 0u && mcu_getter_off + 20u <= file_size) {
            uint8_t mbuf[24];
            long pr = sys_pread32(afd, mbuf, 24u, mcu_getter_off);
            if (pr >= 20) {
                uint16_t hw0 = rd_u16(mbuf + 0);
                uint16_t hw1 = rd_u16(mbuf + 2);
                uint16_t hw2 = rd_u16(mbuf + 4);
                uint16_t hw3 = rd_u16(mbuf + 6);
                if ((hw0 & 0xFF00u) == 0x4B00u && (hw1 & 0xFF00u) == 0x4A00u &&
                    hw2 == 0x447Bu && hw3 == 0x5898u) {
                    uint32_t lit0_off = ((mcu_getter_off + 4u) & ~3u) + (((uint32_t)(hw0 & 0xFFu)) << 2);
                    uint32_t lit1_off = ((mcu_getter_off + 6u) & ~3u) + (((uint32_t)(hw1 & 0xFFu)) << 2);
                    uint32_t r0 = lit0_off - mcu_getter_off;
                    uint32_t r1 = lit1_off - mcu_getter_off;
                    if (r0 + 4u <= (uint32_t)pr && r1 + 4u <= (uint32_t)pr) {
                        uint32_t got_base = (AVCAM_VA + mcu_getter_off + 8u) + rd_u32(mbuf + r0);
                        mcu_got_va = got_base + rd_u32(mbuf + r1);
                        if (mcu_got_va >= AVCAM_VA && (mcu_got_va - AVCAM_VA) + 4u <= file_size) {
                            uint8_t gval[4];
                            if (sys_pread32(afd, gval, 4u, mcu_got_va - AVCAM_VA) == 4) {
                                mcu_pkt_va = rd_u32(gval);
                            }
                        }
                    }
                }
            }
        }

        sc1(SYS_close, afd);

        if (scan_err) r_str(&rpt, "AVCAM_READ_ERR\n");
        r_str(&rpt, "AVCAM_SIZE="); r_dec32(&rpt, file_size); r_ch(&rpt, '\n');
        r_str(&rpt, "AVCAM_FNV64="); r_hex64(&rpt, fnv64); r_ch(&rpt, '\n');
        if (got_hdr) {
            r_str(&rpt, "ORIL_H0="); r_hex32(&rpt, hdr_w[0]); r_ch(&rpt, '\n');
            r_str(&rpt, "ORIL_H1="); r_hex32(&rpt, hdr_w[1]); r_ch(&rpt, '\n');
            r_str(&rpt, "ORIL_H2="); r_hex32(&rpt, hdr_w[2]); r_ch(&rpt, '\n');
            r_str(&rpt, "ORIL_H3="); r_hex32(&rpt, hdr_w[3]); r_ch(&rpt, '\n');
            r_str(&rpt, "ORIL_DATA_VA="); r_hex32(&rpt, hdr_w[4]); r_ch(&rpt, '\n');
            r_str(&rpt, "ORIL_DATA_SZ="); r_hex32(&rpt, hdr_w[5]); r_ch(&rpt, '\n');
        }

        r_str(&rpt, "GYRO_HITS="); r_dec32(&rpt, gyro_hits); r_ch(&rpt, '\n');
        if (gyro_hits > 0u) {
            r_str(&rpt, "GYRO_FUNC_OFF="); r_hex32(&rpt, gyro_func_off); r_ch(&rpt, '\n');
            r_str(&rpt, "GYRO_STRUCT_VA="); r_hex32(&rpt, gyro_va); r_ch(&rpt, '\n');
            r_str(&rpt, "GYRO_STRUCT_PA="); r_hex32(&rpt, gyro_va - VA_TO_PA); r_ch(&rpt, '\n');
        }

        r_str(&rpt, "IBIS_AXIS_HITS="); r_dec32(&rpt, ibis_hits); r_ch(&rpt, '\n');
        if (ibis_hits > 0u) {
            r_str(&rpt, "IBIS_AXIS_FUNC_OFF="); r_hex32(&rpt, ibis_func_off); r_ch(&rpt, '\n');
            r_str(&rpt, "IBIS_AXIS_BASE_VA="); r_hex32(&rpt, ibis_axis_va); r_ch(&rpt, '\n');
            r_str(&rpt, "IBIS_AXIS_BASE_PA="); r_hex32(&rpt, ibis_axis_va - VA_TO_PA); r_ch(&rpt, '\n');
            if (ibis_common_va != 0u) {
                r_str(&rpt, "IBIS_COMMON_VA="); r_hex32(&rpt, ibis_common_va); r_ch(&rpt, '\n');
                r_str(&rpt, "IBIS_COMMON_PA="); r_hex32(&rpt, ibis_common_va - VA_TO_PA); r_ch(&rpt, '\n');
            }
        }

        r_str(&rpt, "SEQ_HITS="); r_dec32(&rpt, seq_hits); r_ch(&rpt, '\n');
        if (seq_hits > 0u) {
            r_str(&rpt, "SEQ_BL_OFF="); r_hex32(&rpt, seq_bl_off); r_ch(&rpt, '\n');
            r_str(&rpt, "SEQ_GETTER_OFF="); r_hex32(&rpt, seq_getter_off); r_ch(&rpt, '\n');
            if (seq_ctx_va != 0u) {
                r_str(&rpt, "SEQ_CTX_VA="); r_hex32(&rpt, seq_ctx_va); r_ch(&rpt, '\n');
                r_str(&rpt, "SEQ_CTX_PA="); r_hex32(&rpt, seq_ctx_va - VA_TO_PA); r_ch(&rpt, '\n');
            }
        }

        r_str(&rpt, "RING_HITS="); r_dec32(&rpt, ring_hits); r_ch(&rpt, '\n');
        if (ring_hits > 0u) {
            r_str(&rpt, "RING_FUNC_OFF="); r_hex32(&rpt, ring_func_off); r_ch(&rpt, '\n');
            r_str(&rpt, "RING_16X10_VA="); r_hex32(&rpt, ring_va); r_ch(&rpt, '\n');
            r_str(&rpt, "RING_16X10_PA="); r_hex32(&rpt, ring_va - VA_TO_PA); r_ch(&rpt, '\n');
        }

        r_str(&rpt, "MCU_HITS="); r_dec32(&rpt, mcu_hits); r_ch(&rpt, '\n');
        if (mcu_hits > 0u) {
            r_str(&rpt, "MCU_BL_OFF="); r_hex32(&rpt, mcu_bl_off); r_ch(&rpt, '\n');
            r_str(&rpt, "MCU_GETTER_OFF="); r_hex32(&rpt, mcu_getter_off); r_ch(&rpt, '\n');
            if (mcu_got_va != 0u) {
                r_str(&rpt, "MCU_GOT_VA="); r_hex32(&rpt, mcu_got_va); r_ch(&rpt, '\n');
            }
            if (mcu_pkt_va != 0u) {
                r_str(&rpt, "MCU_PKT_VA="); r_hex32(&rpt, mcu_pkt_va); r_ch(&rpt, '\n');
                r_str(&rpt, "MCU_PKT_PA="); r_hex32(&rpt, mcu_pkt_va - VA_TO_PA); r_ch(&rpt, '\n');
            }
        }
    }

    /* 4. Read-only size + first-4KiB FNV-1a fingerprints for WiFiSync / MLv2 verification */
    scan_lib_fp(&rpt, "LIB_IM",   "/usr/bin/im.elf", buf);
    scan_lib_fp(&rpt, "LIB_MPR",  "/usr/lib/libmpr.so", buf);
    scan_lib_fp(&rpt, "LIB_FSYS", "/usr/lib/libInfraFsys.so", buf);

    sc2(SYS_munmap, mem, BUF_SZ);

    r_str(&rpt, "GYRO_SCAN_DONE\n");
    flush_report(&rpt);
    sc2(SYS_munmap, rpt_mem, RPT_MAX);
}

__attribute__((constructor)) static void gyro_scan_entry(void) {
    if (sc0(SYS_getuid) != 0) return;
    long child = sc0(SYS_fork);
    if (child < 0) return;
    if (child > 0) {
        while (sc4(SYS_wait4, child, 0, 0, 0) == -4 /* -EINTR */) {}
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

    do_scan();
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

    c_path = STAGE / "libjit_scan_gyro_a6600.c"
    c_path.write_text(SCANNER_C, encoding="ascii", newline="\n")

    so_path = OUT / "libJit_scan_gyro_a6600.so"
    run([
        str(ZIG), "cc",
        "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-tree-vectorize",
        "-fPIC", "-shared", "-nostdlib",
        "-Wall", "-Wextra", "-Werror",
        "-Wl,-soname,libJit.so,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        "-s",
        str(c_path),
        "-o", str(so_path),
    ])

    raw = so_path.read_bytes()
    assert len(raw) <= 32 * 1024, f"Gyro scanner .so too large: {len(raw)} B"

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
        assert "DT_INIT_ARRAY" in init_tags or "DT_INIT" in init_tags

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
        assert neon_hits == 0, f"NEON hits in gyro scanner: {neon_hits}"

    manifest = {
        "target": "ILCE-6600",
        "purpose": "read_only_gyro_ibis_seq_scan",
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
        "allowed_reads": [
            "/proc/mounts",
            "/version.txt",
            "/system/av-cam.bin",
            "/usr/bin/im.elf",
            "/usr/lib/libmpr.so",
            "/usr/lib/libInfraFsys.so",
        ],
        "allowed_writes": ["/tmp_bt/scan/gyro_report.txt"],
    }
    manifest_path = OUT / "gyro_scan_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
