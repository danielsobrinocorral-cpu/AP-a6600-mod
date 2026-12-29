#!/usr/bin/env python3
"""Offline builder for the strictly read-only Sony ILCE-6600 av-cam.bin RAM scanner.

Builds:
  a6600_port/build/avcam_scan/libJit_scan_a6600.so
  a6600_port/build/avcam_scan/scan_manifest.json

Security contract:
  * Opens ONLY /proc/mounts, /version.txt, /system/av-cam.bin, and
    /usr/sabin/dcv_psf_table_movie*.bin in O_RDONLY mode.
  * Writes ONLY /tmp_bt/scan/report.txt (temporary RAM tmpfs).
  * NEVER opens /dev/mem, /setting, /etc, or /mnt.
  * NEVER calls execve, ptrace, or touches any running camera process.
  * Reuses /tmp_bt when it is already mounted as rw tmpfs (ILCE-6600 boot behavior).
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
STAGE = PORT / "stage" / "avcam_scan"
OUT = PORT / "build" / "avcam_scan"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

SCANNER_C = r'''/* Strictly read-only ILCE-6600 av-cam.bin + DCV scanner (DT_INIT_ARRAY constructor).
 *
 * Reads ONLY:
 *   /proc/mounts
 *   /version.txt
 *   /system/av-cam.bin
 *   /usr/sabin/dcv_psf_table_movie.bin
 *   /usr/sabin/dcv_psf_table_movie_4k.bin
 *   /usr/sabin/dcv_psf_table_movie_bayer.bin
 * Writes ONLY:
 *   /tmp_bt/scan/report.txt
 *
 * Makes NO /dev/mem, execve, ptrace, mount (when rw tmpfs exists), or flash calls.
 */
#include <stdint.h>

#define SCAN_DIR    "/tmp_bt/scan"
#define SCAN_REPORT SCAN_DIR "/report.txt"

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
#define SYS_mmap2   192
#define SYS_getuid  199

#define MOUNTS_MAX  16384
#define AVCAM_PA    0x035C6000u

#define BUF_SZ      163840u /* 160 KiB */
#define OVERLAP_SZ  32768u  /* 32 KiB */
#define GUARD_TAIL  0x5000u /* 20 KiB: covers row_base + 0x49A0 + 15*0x28 (0x4BF8) */
#define RPT_MAX     8192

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
static void r_hex8(rpt_t *r, uint8_t v) {
    uint8_t hi = (v >> 4) & 0xfu, lo = v & 0xfu;
    r_ch(r, (char)(hi < 10u ? ('0' + hi) : ('a' + hi - 10u)));
    r_ch(r, (char)(lo < 10u ? ('0' + lo) : ('a' + lo - 10u)));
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

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int eq6(const uint8_t *a, const uint8_t *b) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] &&
           a[3] == b[3] && a[4] == b[4] && a[5] == b[5];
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

static void dump_avc_row(rpt_t *r, const char *label, uint32_t idx, uint32_t file_off, const uint8_t *row) {
    r_str(r, label); r_dec32(r, idx);
    r_str(r, " pa="); r_hex32(r, AVCAM_PA + file_off);
    r_str(r, " mn="); r_hex32(r, rd_u32(row + 0x1Cu));
    r_str(r, " idr="); r_hex32(r, rd_u32(row + 0x20u));
    r_str(r, " p6=");
    for (int i = 0; i < 6; i++) r_hex8(r, row[0x25u + (uint32_t)i]);
    r_str(r, " tv="); r_hex32(r, rd_u32(row + 0x38u));
    r_str(r, " ps="); r_hex32(r, rd_u32(row + 0x3Cu));
    r_str(r, " pv="); r_hex32(r, rd_u32(row + 0x40u));
    r_str(r, " cs="); r_hex32(r, rd_u32(row + 0x44u));
    r_str(r, " cv="); r_hex32(r, rd_u32(row + 0x48u));
    r_ch(r, '\n');
}

static void dump_ch_row(rpt_t *r, const char *label, uint32_t idx, uint32_t file_off, const uint8_t *p) {
    r_str(r, label); r_dec32(r, idx);
    r_str(r, " pa="); r_hex32(r, AVCAM_PA + file_off);
    r_str(r, " b=");
    for (int i = 0; i < 6; i++) r_hex8(r, p[i]);
    r_ch(r, '\n');
}

static void scan_dcv(rpt_t *r, const char *tag, const char *path, uint8_t *buf) {
    long fd = sc3(SYS_open, (long)path, O_RDONLY, 0);
    r_str(r, tag); r_ch(r, '=');
    if (fd < 0) {
        r_str(r, "OPEN_ERR\n");
        return;
    }
    uint32_t total = 0u;
    uint32_t h = 0x811C9DC5u;
    for (;;) {
        long n = sc3(SYS_read, fd, (long)buf, (long)BUF_SZ);
        if (n < 0) {
            sc1(SYS_close, fd);
            r_str(r, "READ_ERR\n");
            return;
        }
        if (n == 0) break;
        total += (uint32_t)n;
        for (long i = 0; i < n; i++) h = (h ^ (uint32_t)buf[i]) * 0x01000193u;
    }
    sc1(SYS_close, fd);
    r_dec32(r, total);
    r_ch(r, ':');
    r_hex32(r, h);
    r_ch(r, '\n');
}

static void do_scan(void) {
    if (sc2(SYS_mkdir, (long)SCAN_DIR, 0700) != 0) {
        /* May already exist (-EEXIST); continue and try writing report. */
    }

    long rpt_mem = sc6(SYS_mmap2, 0, RPT_MAX, 3 /* PROT_READ|PROT_WRITE */,
                       0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if ((unsigned long)rpt_mem >= 0xfffff000UL) return;

    rpt_t rpt;
    rpt.buf = (char *)rpt_mem;
    rpt.len = 0;

    r_str(&rpt, "A6600_AVCAM_SCAN_V1\n");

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

    /* 3. Stream-scan /system/av-cam.bin (O_RDONLY) */
    static const uint8_t PROF_4K_STK[6] = {0x64u, 0x33u, 0x01u, 0x00u, 0x05u, 0x07u};
    static const uint8_t CH_STK[6]      = {0x00u, 0x01u, 0x01u, 0x03u, 0x05u, 0x07u};
    static const uint32_t K4_MN[6]  = {0x000F0003u, 0x000C0003u, 0x000F0003u, 0x000C0003u, 0x000C0003u, 0x000C0003u};
    static const uint32_t K4_IDR[6] = {0x0800001Eu, 0x08000018u, 0x0800001Eu, 0x08000018u, 0x08000018u, 0x08000018u};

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
        uint64_t fnv64 = 0xcbf29ce484222325ULL;
        uint32_t hdr_w[6] = {0, 0, 0, 0, 0, 0};

        uint32_t row_hits[8];
        uint32_t n_row_hits = 0u;
        uint32_t ch_hits[16];
        uint32_t n_ch_hits = 0u;
        uint32_t ch_match_rel = 0u;

        /* Temporary capture of first row_base hit details */
        int captured_rows = 0;
        uint32_t cap_row_off = 0u;
        uint8_t cap_k4_rows[6 * 0x64u];
        uint8_t cap_hd_rows[5 * 0x64u];
        int cap_has_ch = 0;
        uint8_t cap_ch_k4[6 * 6];
        uint8_t cap_ch_hd[5 * 6];

        /* Avoid compiler memset by filling small arrays explicitly if needed; flags guard reads. */
        int scan_err = 0;
        for (;;) {
            uint32_t old_avail = avail;
            while (avail < BUF_SZ) {
                long rd = sc3(SYS_read, afd, (long)(buf + avail), (long)(BUF_SZ - avail));
                if (rd < 0) { scan_err = 1; eof = 1; break; }
                if (rd == 0) { eof = 1; break; }
                avail += (uint32_t)rd;
            }
            if (avail > old_avail) {
                uint32_t delta = avail - old_avail;
                file_size += delta;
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
            cur = (cur + 3u) & ~3u;

            while (cur < limit) {
                uint32_t pos = cur - base_off;
                uint32_t rem = avail - pos;

                /* A. AVC row table check (6 4K rows stride 0x64) */
                if (rem >= 15u * 0x64u) {
                    const uint8_t *p = buf + pos;
                    if (rd_u32(p + 0x38u) == 0x00172068u &&
                        rd_u32(p + 0x40u) == 0x00002FAEu &&
                        rd_u32(p + 0x48u) == 0x00031974u) {
                        int ok = 1;
                        for (uint32_t k = 0; k < 6u; k++) {
                            const uint8_t *rk = p + k * 0x64u;
                            if (!eq6(rk + 0x25u, PROF_4K_STK) ||
                                rd_u32(rk + 0x1Cu) != K4_MN[k] ||
                                rd_u32(rk + 0x20u) != K4_IDR[k]) {
                                ok = 0;
                                break;
                            }
                        }
                        if (ok) {
                            if (n_row_hits < 8u) row_hits[n_row_hits] = cur;
                            n_row_hits++;
                            if (!captured_rows) {
                                captured_rows = 1;
                                cap_row_off = cur;
                                copy_bytes_no_libc(cap_k4_rows, p, 6u * 0x64u);
                                copy_bytes_no_libc(cap_hd_rows, p + 10u * 0x64u, 5u * 0x64u);
                                if (rem >= 0x49A0u + 15u * 0x28u) {
                                    const uint8_t *cp = p + 0x49A0u;
                                    cap_has_ch = 1;
                                    for (uint32_t k = 0; k < 6u; k++)
                                        copy_bytes_no_libc(cap_ch_k4 + k * 6u, cp + k * 0x28u, 6u);
                                    for (uint32_t k = 0; k < 5u; k++)
                                        copy_bytes_no_libc(cap_ch_hd + k * 6u, cp + (10u + k) * 0x28u, 6u);
                                    int ch_ok = 1;
                                    for (uint32_t k = 0; k < 6u; k++)
                                        if (!eq6(cap_ch_k4 + k * 6u, CH_STK)) ch_ok = 0;
                                    for (uint32_t k = 0; k < 5u; k++)
                                        if (!eq6(cap_ch_hd + k * 6u, CH_STK)) ch_ok = 0;
                                    ch_match_rel = ch_ok ? 1u : 0u;
                                }
                            }
                        }
                    }
                }

                /* B. create_ch table check (6 4K rows + gap + 5 HD rows, stride 0x28) */
                if (rem >= 15u * 0x28u) {
                    const uint8_t *p = buf + pos;
                    if (eq6(p, CH_STK)) {
                        int ok = 1;
                        for (uint32_t k = 1; k < 6u; k++) {
                            if (!eq6(p + k * 0x28u, CH_STK)) { ok = 0; break; }
                        }
                        if (ok) {
                            for (uint32_t k = 0; k < 5u; k++) {
                                if (!eq6(p + (10u + k) * 0x28u, CH_STK)) { ok = 0; break; }
                            }
                        }
                        if (ok) {
                            if (n_ch_hits < 16u) ch_hits[n_ch_hits] = cur;
                            n_ch_hits++;
                        }
                    }
                }

                cur += 4u;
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
        r_str(&rpt, "ROW_BASE_HITS="); r_dec32(&rpt, n_row_hits); r_ch(&rpt, '\n');
        for (uint32_t i = 0; i < n_row_hits && i < 8u; i++) {
            r_str(&rpt, "ROW_HIT"); r_dec32(&rpt, i); r_ch(&rpt, '=');
            r_hex32(&rpt, AVCAM_PA + row_hits[i]);
            r_str(&rpt, " off="); r_hex32(&rpt, row_hits[i]); r_ch(&rpt, '\n');
        }
        if (captured_rows) {
            r_str(&rpt, "ROW_BASE_PA="); r_hex32(&rpt, AVCAM_PA + cap_row_off); r_ch(&rpt, '\n');
            r_str(&rpt, "CH_4K_AT_REL_OK="); r_dec32(&rpt, ch_match_rel); r_ch(&rpt, '\n');
            if (cap_has_ch) {
                r_str(&rpt, "CH_4K_BASE_PA="); r_hex32(&rpt, AVCAM_PA + cap_row_off + 0x49A0u); r_ch(&rpt, '\n');
                r_str(&rpt, "CH_HD_BASE_PA="); r_hex32(&rpt, AVCAM_PA + cap_row_off + 0x49A0u + 0x190u); r_ch(&rpt, '\n');
            }
            for (uint32_t k = 0; k < 6u; k++)
                dump_avc_row(&rpt, "K4_", k, cap_row_off + k * 0x64u, cap_k4_rows + k * 0x64u);
            for (uint32_t k = 0; k < 5u; k++)
                dump_avc_row(&rpt, "HD_", 10u + k, cap_row_off + (10u + k) * 0x64u, cap_hd_rows + k * 0x64u);
            if (cap_has_ch) {
                for (uint32_t k = 0; k < 6u; k++)
                    dump_ch_row(&rpt, "CHK4_", k, cap_row_off + 0x49A0u + k * 0x28u, cap_ch_k4 + k * 6u);
                for (uint32_t k = 0; k < 5u; k++)
                    dump_ch_row(&rpt, "CHHD_", 10u + k, cap_row_off + 0x49A0u + (10u + k) * 0x28u, cap_ch_hd + k * 6u);
            }
        }
        r_str(&rpt, "CH_HITS="); r_dec32(&rpt, n_ch_hits); r_ch(&rpt, '\n');
        for (uint32_t i = 0; i < n_ch_hits && i < 16u; i++) {
            r_str(&rpt, "CH_HIT"); r_dec32(&rpt, i); r_ch(&rpt, '=');
            r_hex32(&rpt, AVCAM_PA + ch_hits[i]); r_ch(&rpt, '\n');
        }
    }

    /* 4. Read-only FNV-1a hashes of the 3 DCV tables */
    scan_dcv(&rpt, "DCV0", "/usr/sabin/dcv_psf_table_movie.bin", buf);
    scan_dcv(&rpt, "DCV1", "/usr/sabin/dcv_psf_table_movie_4k.bin", buf);
    scan_dcv(&rpt, "DCV2", "/usr/sabin/dcv_psf_table_movie_bayer.bin", buf);

    sc2(SYS_munmap, mem, BUF_SZ);

    r_str(&rpt, "SCAN_DONE\n");
    flush_report(&rpt);
    sc2(SYS_munmap, rpt_mem, RPT_MAX);
}

__attribute__((constructor)) static void avcam_scan_entry(void) {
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

    c_path = STAGE / "libjit_scan_a6600.c"
    c_path.write_text(SCANNER_C, encoding="ascii", newline="\n")

    so_path = OUT / "libJit_scan_a6600.so"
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
    assert len(raw) <= 32 * 1024, f"Scanner .so too large: {len(raw)} B"

    # Strict forbidden-string audit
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
        assert neon_hits == 0, f"NEON hits in scanner: {neon_hits}"

    manifest = {
        "target": "ILCE-6600",
        "purpose": "read_only_avcam_and_dcv_scan",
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
            "/usr/sabin/dcv_psf_table_movie.bin",
            "/usr/sabin/dcv_psf_table_movie_4k.bin",
            "/usr/sabin/dcv_psf_table_movie_bayer.bin",
        ],
        "allowed_writes": ["/tmp_bt/scan/report.txt"],
    }
    manifest_path = OUT / "scan_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
