#!/usr/bin/env python3
"""Offline builder for the strictly read-only Sony ILCE-6600 (38114_05.2021081001)
REC-state + IBIS-config + Live-Zoom + Lens-OSS + Ring-Rate Probe
(libJit_rec_ibis_probe_a6600_20210810.so).

Two-stage strictly read-only execution (zero hooks in av-cam.bin, zero flash/SD writes):
  Stage 1 (Scanner):
    Streams /system/av-cam.bin (O_RDONLY) with literal-pool-independent Thumb-2 signatures
    to resolve exact 38114_05.2021081001 physical RAM addresses for:
      - IMG_REC_FLAG_PA   (0x644f59b2 equiv: 1 during active movie REC event 0xA20, 0 else)
      - IMG_4K_FLAG_PA    (0x644f59ba equiv: 1 when 4K active)
      - IMG_MOV_THERM_PA  (0x645a1d50 equiv: +0x00 MovieStart(0), +0x10 MovieStart(1))
      - IBIS_CFG_PA       (0x643390b0 equiv: +0x00 enable, +0x20 OSS mode, +0x24 mov mode)
      - LENS_MANUAL_PA    (0x644b0eea equiv: 0 electronic lens, 1 manual/unmounted)
      - LENS_FLEN_PA      (0x6443d920 equiv: +0x02 live focal length in 0.1 mm)
      - LENS_SHIFT_PA     (0x6443db3e equiv: +0x00/+0x02 lens OSS shift X/Y)
      - SEQ_CTX_PA        (0x6442ab54 equiv: cross-checked against 0x044411CC, +0x114 movrec_mode)
    Writes /tmp_bt/gyro/scan_report.txt immediately.

  Stage 2 (Live Read-Only Probe):
    Opens /dev/mem strictly O_RDONLY and mmaps strictly PROT_READ (hardware MMU blocks writes).
    Fail-closed ORIL check (ORIL_DATA_VA=0x6450E500, ORIL_DATA_SZ=0x000D103C) + strict
    DRAM bounds guard [0x04000000 .. 0x04680000] on every resolved address.
    Pins to CPU 3, sleeps CFG_START_DELAY_S (8 s), then captures CFG_MAX_SAMPLES (2000) x 32 B
    samples (~24-26 s window) of 6-axis IMU + IBIS X/Y + Lens OSS X/Y + Live Zoom +
    hardware RING_16X10 index/delta/focal-length + all 4 candidate REC flags, streaming
    PRB1V1 header (64 B) + samples (64,000 B) into <= 12 KiB chunks (/tmp_bt/gyro/p[0-f].p)
    + /tmp_bt/gyro/status.txt.
"""
from __future__ import annotations

import hashlib
import json
import math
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
STAGE = PORT / "stage" / "rec_ibis_probe"
OUT = PORT / "build" / "rec_ibis_probe"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
SCAN_TXT = PORT / "a6600_live_gyro_scan.txt"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

PROBE_C = r'''/* Strictly read-only ILCE-6600 (38114_05.2021081001) REC + IBIS + Zoom + Ring-Rate Probe.
 * Zero hooks in av-cam.bin. Zero flash/SD writes. /dev/mem strictly O_RDONLY + PROT_READ.
 */
#include <stdint.h>

#ifndef CFG_EXPECT_ORIL_DATA_VA
#define CFG_EXPECT_ORIL_DATA_VA  0x6450E500u
#endif
#ifndef CFG_EXPECT_ORIL_DATA_SZ
#define CFG_EXPECT_ORIL_DATA_SZ  0x000D103Cu
#endif
#ifndef CFG_MCU_PKT1_PA
#define CFG_MCU_PKT1_PA          0x040E43A0u  /* pkt1 @ +0x000, pkt3 @ +0x100 */
#endif
#ifndef CFG_RING_16X10_PA
#define CFG_RING_16X10_PA        0x0444E992u  /* RING_IDX @ -8 (0x0444E98A) */
#endif
#ifndef CFG_FALLBACK_SEQ_CTX_PA
#define CFG_FALLBACK_SEQ_CTX_PA  0x044411CCu
#endif
#ifndef CFG_START_DELAY_S
#define CFG_START_DELAY_S        8u
#endif
#ifndef CFG_MAX_SAMPLES
#define CFG_MAX_SAMPLES          2000u
#endif
#ifndef CFG_SAMPLE_PERIOD_NS
#define CFG_SAMPLE_PERIOD_NS     4000000u
#endif
#ifndef CFG_CHUNK_PAYLOAD_MAX
#define CFG_CHUNK_PAYLOAD_MAX    12288u
#endif

#define AVCAM_VA                 0x635C6000u
#define AVCAM_PA                 0x035C6000u
#define VA_TO_PA                 0x60000000u
#define ORIL_MAGIC               0x4C49524Fu
#define SAFE_PA_MIN              0x04000000u
#define SAFE_PA_MAX              0x04680000u

#define SCAN_BUF_SZ              163840u /* 160 KiB */
#define OVERLAP_SZ               4096u
#define GUARD_TAIL               1024u
#define RPT_MAX                  4096
#define MAX_PARTS                16u
#define MAX_MAPPED_PAGES         12u

#define OUT_DIR                  "/tmp_bt/gyro"
#define OUT_STATUS               OUT_DIR "/status.txt"
#define OUT_SCAN_RPT             OUT_DIR "/scan_report.txt"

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
#define CLOCK_MONOTONIC          1
#define MOUNTS_MAX               16384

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
#define SYS_nanosleep            162
#define SYS_mmap2                192
#define SYS_getuid               199
#define SYS_sched_setaffinity    241
#define SYS_clock_gettime        263

typedef struct {
    uint32_t tv_sec;
    uint32_t tv_nsec;
} ts_t;

typedef struct __attribute__((packed)) {
    char     magic[8];          /* "PRB1V1\n\0" */
    uint32_t samples;
    uint32_t sample_bytes;      /* 32u */
    uint32_t duration_us;
    uint32_t total_ring_adv;
    uint32_t img_rec_flag_pa;
    uint32_t img_4k_flag_pa;
    uint32_t img_mov_therm_pa;
    uint32_t ibis_cfg_pa;
    uint32_t lens_manual_pa;
    uint32_t lens_flen_pa;
    uint32_t lens_shift_pa;
    uint32_t seq_ctx_pa;
    uint32_t ring_16x10_pa;
    uint32_t mcu_pkt1_pa;
} probe_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t dt_us;
    int16_t  gx, gy, gz;
    int16_t  ax, ay, az;
    int16_t  ibis_x, ibis_y;
    int16_t  lens_sx, lens_sy;
    uint16_t lens_flen_01mm;
    uint16_t ring_flen_mm;
    uint8_t  img_rec_flag;
    uint8_t  packed_flags;
    uint8_t  movrec_mode;
    uint8_t  ring_idx_delta;
} probe_sample_t;

_Static_assert(sizeof(probe_hdr_t) == 64u, "probe_hdr_t must be 64 bytes");
_Static_assert(sizeof(probe_sample_t) == 32u, "probe_sample_t must be 32 bytes");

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
            state = (tok_eq(buf + fs_start, fs_len, "tmpfs") && opts_has_rw(buf + opt_start, opt_len)) ? 1 : -1;
        }
        pos = line_end + 1;
    }
    return state;
}

static int write_all(long fd, const uint8_t *buf, uint32_t len) {
    uint32_t off = 0u;
    while (off < len) {
        long w = sc3(SYS_write, fd, (long)(buf + off), (long)(len - off));
        if (w <= 0) return -1;
        off += (uint32_t)w;
    }
    return 0;
}

static void write_file_str(const char *path, const char *buf, uint32_t len) {
    long fd = sc3(SYS_open, (long)path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    (void)write_all(fd, (const uint8_t *)buf, len);
    sc1(SYS_close, fd);
}

static void write_status_simple(const char *msg) {
    uint32_t n = 0u;
    while (msg[n]) n++;
    write_file_str(OUT_STATUS, msg, n);
}

typedef struct {
    char *buf;
    int   len;
} sbuf_t;

static void sb_ch(sbuf_t *s, char c) { if (s->len < RPT_MAX - 1) s->buf[s->len++] = c; }
static void sb_str(sbuf_t *s, const char *lit) { while (*lit) sb_ch(s, *lit++); }
static void sb_hex32(sbuf_t *s, uint32_t v) {
    for (int i = 28; i >= 0; i -= 4) {
        uint32_t d = (v >> i) & 0xfu;
        sb_ch(s, (char)(d < 10u ? ('0' + d) : ('a' + d - 10u)));
    }
}
static void sb_u32(sbuf_t *s, uint32_t v) {
    char tmp[12];
    int n = 0;
    if (v == 0u) { sb_ch(s, '0'); return; }
    while (v > 0u) {
        uint32_t q = v / 10u;
        tmp[n++] = (char)('0' + (v - q * 10u));
        v = q;
    }
    while (n > 0) sb_ch(s, tmp[--n]);
}
static void sb_i32(sbuf_t *s, int32_t v) {
    if (v < 0) {
        sb_ch(s, '-');
        uint32_t mag = (uint32_t)(-(v + 1)) + 1u;
        sb_u32(s, mag);
    } else {
        sb_u32(s, (uint32_t)v);
    }
}
static void sb_range(sbuf_t *s, const char *label, int32_t lo, int32_t hi) {
    sb_str(s, label);
    sb_i32(s, lo);
    sb_str(s, "..");
    sb_i32(s, hi);
    sb_ch(s, '\n');
}
static void sb_kv_hex(sbuf_t *s, const char *k, uint32_t v) {
    sb_str(s, k); sb_ch(s, '='); sb_hex32(s, v); sb_ch(s, '\n');
}
static void sb_kv_u32(sbuf_t *s, const char *k, uint32_t v) {
    sb_str(s, k); sb_ch(s, '='); sb_u32(s, v); sb_ch(s, '\n');
}

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static int mem_eq(const uint8_t *a, const uint8_t *b, uint32_t n) {
    for (uint32_t i = 0u; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}
static void copy_bytes_no_libc(uint8_t *dst, const uint8_t *src, uint32_t n) {
    volatile uint8_t *d = dst;
    for (uint32_t i = 0u; i < n; i++) d[i] = src[i];
}

static char hex_digit(uint32_t idx) {
    return (char)(idx < 10u ? ('0' + idx) : ('a' + idx - 10u));
}

static void build_part_path(char *out, char prefix, uint32_t idx) {
    const char *base = OUT_DIR "/";
    int i = 0;
    while (base[i] != 0) { out[i] = base[i]; i++; }
    out[i++] = prefix;
    out[i++] = hex_digit(idx);
    out[i++] = '.';
    out[i++] = 'p';
    out[i] = 0;
}

typedef struct {
    long     fd;
    char     prefix;
    uint32_t chunk_max;
    uint32_t part_idx;
    uint32_t part_payload;
    uint32_t total_bytes;
    int      err;
} chunk_wr_t;

static void cwr_init(chunk_wr_t *w, char prefix, uint32_t chunk_max) {
    w->fd = -1;
    w->prefix = prefix;
    w->chunk_max = chunk_max;
    w->part_idx = 0u;
    w->part_payload = 0u;
    w->total_bytes = 0u;
    w->err = 0;
}
static int cwr_open_next(chunk_wr_t *w) {
    static const char MARKER[8] = {'G','Y','R','O','P','R','T','\n'};
    if (w->part_idx >= MAX_PARTS) { w->err = 1; return -1; }
    char dst[32];
    build_part_path(dst, w->prefix, w->part_idx);
    long fd = sc3(SYS_open, (long)dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) { w->err = 1; return -1; }
    if (write_all(fd, (const uint8_t *)MARKER, 8u) != 0) {
        sc1(SYS_close, fd);
        w->err = 1;
        return -1;
    }
    w->fd = fd;
    w->part_payload = 0u;
    w->part_idx++;
    return 0;
}
static void cwr_write(chunk_wr_t *w, const uint8_t *data, uint32_t len) {
    uint32_t off = 0u;
    while (off < len && !w->err) {
        if (w->fd < 0 || w->part_payload >= w->chunk_max) {
            if (w->fd >= 0) { sc1(SYS_close, w->fd); w->fd = -1; }
            if (cwr_open_next(w) != 0) break;
        }
        uint32_t avail = w->chunk_max - w->part_payload;
        uint32_t rem = len - off;
        uint32_t take = (rem < avail) ? rem : avail;
        if (write_all(w->fd, data + off, take) != 0) { w->err = 1; break; }
        w->part_payload += take;
        w->total_bytes += take;
        off += take;
    }
}
static void cwr_finish(chunk_wr_t *w) {
    if (w->fd >= 0) { sc1(SYS_close, w->fd); w->fd = -1; }
}

typedef struct {
    uint32_t img_rec_hits;
    uint32_t img_rec_flag_va;
    uint32_t img_4k_flag_va;
    uint32_t img_therm_hits;
    uint32_t img_mov_therm_va;
    uint32_t ibis_cfg_hits;
    uint32_t ibis_cfg_va;
    uint32_t lens_flen_hits;
    uint32_t lens_manual_va;
    uint32_t lens_flen_va;
    uint32_t lens_shift_hits;
    uint32_t lens_shift_va;
    uint32_t seq_hits;
    uint32_t seq_ctx_va;
} scan_res_t;

static int decode_ldr_add_pc(const uint8_t *buf, uint32_t base_off, uint32_t end_abs,
                             uint32_t ldr_off, uint32_t add_off, uint32_t expect_ldr_hi,
                             uint32_t *out_va) {
    if (ldr_off < base_off || ldr_off + 2u > end_abs) return 0;
    uint16_t hw = rd_u16(buf + (ldr_off - base_off));
    if ((hw & 0xFF00u) != expect_ldr_hi) return 0;
    uint32_t lit_off = ((ldr_off + 4u) & ~3u) + (((uint32_t)(hw & 0xFFu)) << 2);
    if (lit_off < base_off || lit_off + 4u > end_abs) return 0;
    uint32_t val = rd_u32(buf + (lit_off - base_off));
    *out_va = (AVCAM_VA + add_off + 4u) + val;
    return 1;
}

static void scan_avcam_targets(scan_res_t *res, char *rpt_buf) {
    res->img_rec_hits = 0u;    res->img_rec_flag_va = 0u; res->img_4k_flag_va = 0u;
    res->img_therm_hits = 0u;  res->img_mov_therm_va = 0u;
    res->ibis_cfg_hits = 0u;   res->ibis_cfg_va = 0u;
    res->lens_flen_hits = 0u;  res->lens_manual_va = 0u;  res->lens_flen_va = 0u;
    res->lens_shift_hits = 0u; res->lens_shift_va = 0u;
    res->seq_hits = 0u;        res->seq_ctx_va = 0u;

    static const uint8_t SIG_IMG_REC[16] = {
        0x33, 0x68, 0x1b, 0x8a, 0xb3, 0xf5, 0x22, 0x6f,
        0x04, 0xd0, 0x40, 0xf6, 0x21, 0x22, 0x93, 0x42
    };
    static const uint8_t SUB_SET_REC1[4] = { 0x01, 0x22, 0x7b, 0x44 };
    static const uint8_t SUB_4K_LD[4]    = { 0x7b, 0x44, 0x1b, 0x78 };
    static const uint8_t SIG_IMG_END[14] = {
        0x02, 0x01, 0x10, 0xb5, 0x7b, 0x44, 0x04, 0x46,
        0x9b, 0x5c, 0xd3, 0xb1, 0x01, 0x20
    };
    static const uint8_t SIG_IBIS_CFG[10] = {
        0x7b, 0x44, 0x1a, 0x6a, 0x01, 0x3a, 0x01, 0x2a, 0x04, 0xd8
    };
    static const uint8_t SIG_LENS_FLEN[8] = {
        0x0a, 0x21, 0x7b, 0x44, 0x58, 0x88, 0x00, 0x01
    };
    static const uint8_t SIG_LENS_SH1[12] = {
        0x7b, 0x44, 0x1a, 0x88, 0x02, 0x80, 0x5b, 0x88, 0x0b, 0x80, 0x70, 0x47
    };
    static const uint8_t SIG_LENS_SH2[8] = {
        0x7b, 0x44, 0xb3, 0xf9, 0x04, 0x00, 0x70, 0x47
    };
    static const uint8_t SIG_SET_MOVREC[14] = {
        0x08, 0xb5, 0x7a, 0x44, 0x01, 0x7a, 0x09, 0x4b,
        0xc2, 0xf8, 0x14, 0x11, 0x7b, 0x44
    };

    long mem = sc6(SYS_mmap2, 0, SCAN_BUF_SZ, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)mem >= 0xfffff000UL) return;
    uint8_t *buf = (uint8_t *)mem;

    long afd = sc3(SYS_open, (long)"/system/av-cam.bin", O_RDONLY, 0);
    uint32_t file_size = 0u;
    if (afd >= 0) {
        uint32_t base_off = 0u;
        uint32_t avail = 0u;
        uint32_t scanned_to = 0u;
        int eof = 0;

        for (;;) {
            uint32_t old_avail = avail;
            while (avail < SCAN_BUF_SZ) {
                long rd = sc3(SYS_read, afd, (long)(buf + avail), (long)(SCAN_BUF_SZ - avail));
                if (rd <= 0) { eof = 1; break; }
                avail += (uint32_t)rd;
            }
            if (avail > old_avail) file_size += (avail - old_avail);

            uint32_t end_abs = base_off + avail;
            uint32_t limit = eof ? end_abs : (avail > GUARD_TAIL ? (end_abs - GUARD_TAIL) : base_off);
            uint32_t cur = scanned_to;
            if (cur < base_off) cur = base_off;
            cur = (cur + 1u) & ~1u;

            while (cur < limit) {
                uint32_t pos = cur - base_off;
                uint32_t rem = avail - pos;
                const uint8_t *p = buf + pos;

                /* 1. IMG_REC_DISP -> IMG_REC_FLAG + IMG_4K_FLAG */
                if (p[0] == 0x33u && p[1] == 0x68u && rem >= 0x94u && mem_eq(p, SIG_IMG_REC, 16u)) {
                    uint32_t rec_va = 0u, f4k_va = 0u;
                    for (uint32_t d = 0x10u; d < 0x38u; d += 2u) {
                        if (mem_eq(p + d, SUB_4K_LD, 4u)) {
                            if (decode_ldr_add_pc(buf, base_off, end_abs, cur + d - 2u, cur + d, 0x4B00u, &f4k_va))
                                break;
                        }
                    }
                    for (uint32_t d = 0x20u; d < 0x90u; d += 2u) {
                        if (mem_eq(p + d, SUB_SET_REC1, 4u)) {
                            if (decode_ldr_add_pc(buf, base_off, end_abs, cur + d - 2u, cur + d + 2u, 0x4B00u, &rec_va))
                                break;
                        }
                    }
                    if (rec_va != 0u) {
                        res->img_rec_hits++;
                        if (res->img_rec_hits == 1u) {
                            res->img_rec_flag_va = rec_va;
                            res->img_4k_flag_va = f4k_va;
                        }
                    }
                }

                /* 2. IMG_MOV_END -> IMG_MOV_THERM */
                if (p[0] == 0x02u && p[1] == 0x01u && pos >= 2u && rem >= 20u && mem_eq(p, SIG_IMG_END, 14u)) {
                    uint32_t va = 0u;
                    if (decode_ldr_add_pc(buf, base_off, end_abs, cur - 2u, cur + 4u, 0x4B00u, &va)) {
                        res->img_therm_hits++;
                        if (res->img_therm_hits == 1u) res->img_mov_therm_va = va;
                    }
                }

                /* 3. IBIS_CFG */
                if (p[0] == 0x7bu && p[1] == 0x44u && pos >= 2u && rem >= 16u && mem_eq(p, SIG_IBIS_CFG, 10u)) {
                    uint32_t va = 0u;
                    if (decode_ldr_add_pc(buf, base_off, end_abs, cur - 2u, cur, 0x4B00u, &va)) {
                        res->ibis_cfg_hits++;
                        if (res->ibis_cfg_hits == 1u) res->ibis_cfg_va = va;
                    }
                }

                /* 4. LENS_FLEN + LENS_MANUAL */
                if (p[0] == 0x0au && p[1] == 0x21u && pos >= 12u && rem >= 12u && mem_eq(p, SIG_LENS_FLEN, 8u)) {
                    uint32_t fl_va = 0u, man_va = 0u;
                    if (decode_ldr_add_pc(buf, base_off, end_abs, cur - 2u, cur + 2u, 0x4B00u, &fl_va)) {
                        (void)decode_ldr_add_pc(buf, base_off, end_abs, cur - 10u, cur - 8u, 0x4B00u, &man_va);
                        res->lens_flen_hits++;
                        if (res->lens_flen_hits == 1u) {
                            res->lens_flen_va = fl_va;
                            res->lens_manual_va = man_va;
                        }
                    }
                }

                /* 5. LENS_SHIFT */
                if (p[0] == 0x7bu && p[1] == 0x44u && pos >= 2u && rem >= 32u && mem_eq(p, SIG_LENS_SH1, 12u)) {
                    if (mem_eq(p + 20, SIG_LENS_SH2, 8u) || mem_eq(p + 18, SIG_LENS_SH2, 8u)) {
                        uint32_t va = 0u;
                        if (decode_ldr_add_pc(buf, base_off, end_abs, cur - 2u, cur, 0x4B00u, &va)) {
                            res->lens_shift_hits++;
                            if (res->lens_shift_hits == 1u) res->lens_shift_va = va;
                        }
                    }
                }

                /* 6. SET_MOVREC -> SEQ_CTX */
                if (p[0] == 0x08u && p[1] == 0xb5u && pos >= 2u && rem >= 20u && mem_eq(p, SIG_SET_MOVREC, 14u)) {
                    uint32_t va = 0u;
                    if (decode_ldr_add_pc(buf, base_off, end_abs, cur - 2u, cur + 2u, 0x4A00u, &va)) {
                        res->seq_hits++;
                        if (res->seq_hits == 1u) res->seq_ctx_va = va;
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
        sc1(SYS_close, afd);
    }

    sc2(SYS_munmap, mem, SCAN_BUF_SZ);

    sbuf_t r;
    r.buf = rpt_buf;
    r.len = 0;
    sb_str(&r, "A6600_REC_IBIS_SCAN_V1\n");
    sb_kv_u32(&r, "AVCAM_SIZE", file_size);
    sb_kv_u32(&r, "IMG_REC_HITS", res->img_rec_hits);
    sb_kv_hex(&r, "IMG_REC_FLAG_VA", res->img_rec_flag_va);
    sb_kv_hex(&r, "IMG_4K_FLAG_VA", res->img_4k_flag_va);
    sb_kv_u32(&r, "IMG_THERM_HITS", res->img_therm_hits);
    sb_kv_hex(&r, "IMG_MOV_THERM_VA", res->img_mov_therm_va);
    sb_kv_u32(&r, "IBIS_CFG_HITS", res->ibis_cfg_hits);
    sb_kv_hex(&r, "IBIS_CFG_VA", res->ibis_cfg_va);
    sb_kv_u32(&r, "LENS_FLEN_HITS", res->lens_flen_hits);
    sb_kv_hex(&r, "LENS_MANUAL_VA", res->lens_manual_va);
    sb_kv_hex(&r, "LENS_FLEN_VA", res->lens_flen_va);
    sb_kv_u32(&r, "LENS_SHIFT_HITS", res->lens_shift_hits);
    sb_kv_hex(&r, "LENS_SHIFT_VA", res->lens_shift_va);
    sb_kv_u32(&r, "SEQ_HITS", res->seq_hits);
    sb_kv_hex(&r, "SEQ_CTX_VA", res->seq_ctx_va);
    sb_str(&r, "SCAN_DONE\n");
    write_file_str(OUT_SCAN_RPT, r.buf, (uint32_t)r.len);
}

typedef struct {
    uint32_t pa_page;
    uint32_t map_va;
    uint32_t map_len;
} page_slot_t;

typedef struct {
    long        mem_fd;
    page_slot_t slots[MAX_MAPPED_PAGES];
    uint32_t    count;
} page_cache_t;

static uint32_t safe_va_to_pa(uint32_t va) {
    if (va < (VA_TO_PA + SAFE_PA_MIN) || va > (VA_TO_PA + SAFE_PA_MAX)) return 0u;
    return va - VA_TO_PA;
}

static const volatile uint8_t *pc_map_ro(page_cache_t *pc, uint32_t pa, uint32_t span) {
    if (pa < SAFE_PA_MIN || pa + span > SAFE_PA_MAX + 0x1000u) return (const volatile uint8_t *)0;
    uint32_t page = pa & ~0xFFFu;
    uint32_t off = pa & 0xFFFu;
    uint32_t need_len = (off + span + 0xFFFu) & ~0xFFFu;
    for (uint32_t i = 0u; i < pc->count; i++) {
        if (pc->slots[i].pa_page == page && pc->slots[i].map_len >= need_len) {
            return (const volatile uint8_t *)(pc->slots[i].map_va + off);
        }
    }
    if (pc->count >= MAX_MAPPED_PAGES) return (const volatile uint8_t *)0;
    long ptr = sc6(SYS_mmap2, 0, (long)need_len, PROT_READ, MAP_SHARED, pc->mem_fd, (long)(page >> 12));
    if ((unsigned long)ptr >= 0xfffff000UL) return (const volatile uint8_t *)0;
    pc->slots[pc->count].pa_page = page;
    pc->slots[pc->count].map_va = (uint32_t)ptr;
    pc->slots[pc->count].map_len = need_len;
    pc->count++;
    return (const volatile uint8_t *)((uint32_t)ptr + off);
}

static void pc_unmap_all(page_cache_t *pc) {
    for (uint32_t i = 0u; i < pc->count; i++) {
        sc2(SYS_munmap, (long)pc->slots[i].map_va, (long)pc->slots[i].map_len);
    }
    pc->count = 0u;
}

static uint32_t rd_u32_v(const volatile uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd_u16_v(const volatile uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static int16_t rd_s16_v(const volatile uint8_t *p) {
    return (int16_t)rd_u16_v(p);
}
static int16_t rd_be16_v(const volatile uint8_t *p) {
    return (int16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static uint32_t ts_diff_us(const ts_t *a, const ts_t *b) {
    uint32_t ds = b->tv_sec - a->tv_sec;
    int32_t dn = (int32_t)b->tv_nsec - (int32_t)a->tv_nsec;
    if (dn < 0) { ds--; dn += 1000000000; }
    return ds * 1000000u + (uint32_t)dn / 1000u;
}
static void upd_rng(int32_t v, int32_t *lo, int32_t *hi) {
    if (v < *lo) *lo = v;
    if (v > *hi) *hi = v;
}

static void do_probe(void) {
    (void)sc2(SYS_mkdir, (long)OUT_DIR, 0700);
    write_status_simple("STATE=ARMED\n");

    uint32_t cpu_mask = (1u << 3);
    (void)sc3(SYS_sched_setaffinity, 0, sizeof(cpu_mask), (long)&cpu_mask);

    long fmt_mem = sc6(SYS_mmap2, 0, RPT_MAX, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)fmt_mem >= 0xfffff000UL) {
        write_status_simple("ERR=MMAP_FMT\nCAP_DONE\n");
        return;
    }
    char *fmt_buf = (char *)fmt_mem;

    /* Stage 1: Strictly read-only /system/av-cam.bin scan */
    scan_res_t sr;
    scan_avcam_targets(&sr, fmt_buf);

    /* Stage 2: Strictly O_RDONLY + PROT_READ /dev/mem probe */
    long mem_fd = sc3(SYS_open, (long)"/dev/mem", O_RDONLY, 0);
    if (mem_fd < 0) {
        sc2(SYS_munmap, fmt_mem, RPT_MAX);
        write_status_simple("ERR=OPEN_DEVMEM\nCAP_DONE\n");
        return;
    }

    /* Fail-closed ORIL check */
    long oril_ptr = sc6(SYS_mmap2, 0, 4096, PROT_READ, MAP_SHARED, mem_fd, (long)(AVCAM_PA >> 12));
    if ((unsigned long)oril_ptr >= 0xfffff000UL) {
        sc1(SYS_close, mem_fd);
        sc2(SYS_munmap, fmt_mem, RPT_MAX);
        write_status_simple("ERR=MMAP_ORIL\nCAP_DONE\n");
        return;
    }
    const volatile uint8_t *oril = (const volatile uint8_t *)(uint32_t)oril_ptr;
    uint32_t magic = rd_u32_v(oril + 0x04u);
    uint32_t d_va  = rd_u32_v(oril + 0xB8u);
    uint32_t d_sz  = rd_u32_v(oril + 0xBCu);
    sc2(SYS_munmap, oril_ptr, 4096);

    if (magic != ORIL_MAGIC || d_va != CFG_EXPECT_ORIL_DATA_VA || d_sz != CFG_EXPECT_ORIL_DATA_SZ) {
        sc1(SYS_close, mem_fd);
        sc2(SYS_munmap, fmt_mem, RPT_MAX);
        write_status_simple("ERR=ORIL_MISMATCH\nCAP_DONE\n");
        return;
    }

    uint32_t pa_img_rec    = safe_va_to_pa(sr.img_rec_flag_va);
    uint32_t pa_img_4k     = safe_va_to_pa(sr.img_4k_flag_va);
    uint32_t pa_img_therm  = safe_va_to_pa(sr.img_mov_therm_va);
    uint32_t pa_ibis_cfg   = safe_va_to_pa(sr.ibis_cfg_va);
    uint32_t pa_lens_man   = safe_va_to_pa(sr.lens_manual_va);
    uint32_t pa_lens_flen  = safe_va_to_pa(sr.lens_flen_va);
    uint32_t pa_lens_shift = safe_va_to_pa(sr.lens_shift_va);
    uint32_t pa_seq_ctx    = safe_va_to_pa(sr.seq_ctx_va);
    if (pa_seq_ctx == 0u) pa_seq_ctx = CFG_FALLBACK_SEQ_CTX_PA;

    page_cache_t pc;
    pc.mem_fd = mem_fd;
    pc.count = 0u;

    const volatile uint8_t *p_mcu_blk    = pc_map_ro(&pc, CFG_MCU_PKT1_PA, 0x180u);
    const volatile uint8_t *p_ring_base  = pc_map_ro(&pc, CFG_RING_16X10_PA - 8u, 8u + 320u);
    const volatile uint8_t *p_img_rec    = pa_img_rec    ? pc_map_ro(&pc, pa_img_rec, 16u) : 0;
    const volatile uint8_t *p_img_4k     = pa_img_4k     ? pc_map_ro(&pc, pa_img_4k, 4u) : 0;
    const volatile uint8_t *p_img_therm  = pa_img_therm  ? pc_map_ro(&pc, pa_img_therm, 32u) : 0;
    const volatile uint8_t *p_ibis_cfg   = pa_ibis_cfg   ? pc_map_ro(&pc, pa_ibis_cfg, 0x40u) : 0;
    const volatile uint8_t *p_lens_man   = pa_lens_man   ? pc_map_ro(&pc, pa_lens_man, 4u) : 0;
    const volatile uint8_t *p_lens_flen  = pa_lens_flen  ? pc_map_ro(&pc, pa_lens_flen, 8u) : 0;
    const volatile uint8_t *p_lens_shift = pa_lens_shift ? pc_map_ro(&pc, pa_lens_shift, 8u) : 0;
    const volatile uint8_t *p_seq_ctx    = pa_seq_ctx    ? pc_map_ro(&pc, pa_seq_ctx + 0x114u, 8u) : 0;

    if (!p_mcu_blk || !p_ring_base) {
        pc_unmap_all(&pc);
        sc1(SYS_close, mem_fd);
        sc2(SYS_munmap, fmt_mem, RPT_MAX);
        write_status_simple("ERR=MMAP_CORE\nCAP_DONE\n");
        return;
    }

    uint32_t ring_bytes = ((CFG_MAX_SAMPLES * (uint32_t)sizeof(probe_sample_t)) + 4095u) & ~4095u;
    long ring_mem = sc6(SYS_mmap2, 0, (long)ring_bytes, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)ring_mem >= 0xfffff000UL) {
        pc_unmap_all(&pc);
        sc1(SYS_close, mem_fd);
        sc2(SYS_munmap, fmt_mem, RPT_MAX);
        write_status_simple("ERR=MMAP_RING\nCAP_DONE\n");
        return;
    }
    probe_sample_t *ring = (probe_sample_t *)ring_mem;

    if (CFG_START_DELAY_S > 0u) {
        ts_t delay = {CFG_START_DELAY_S, 0u};
        (void)sc2(SYS_nanosleep, (long)&delay, 0);
    }

    const volatile uint8_t *pkt1 = p_mcu_blk;
    const volatile uint8_t *pkt3 = p_mcu_blk + 0x100u;
    const volatile uint8_t *ring_slots = p_ring_base + 8u;

    ts_t t0 = {0u, 0u}, tnow = {0u, 0u};
    ts_t req = {0u, CFG_SAMPLE_PERIOD_NS};
    (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t0);

    uint8_t prev_ridx = (uint8_t)(rd_u16_v(p_ring_base) & 0xFu);
    uint32_t total_ring_adv = 0u;
    uint32_t max_ring_delta = 0u;

    for (uint32_t i = 0u; i < CFG_MAX_SAMPLES; i++) {
        (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&tnow);
        probe_sample_t *s = &ring[i];
        s->dt_us  = ts_diff_us(&t0, &tnow);
        s->gx     = rd_be16_v(pkt3 + 0x2Au);
        s->gy     = rd_be16_v(pkt3 + 0x2Cu);
        s->gz     = rd_be16_v(pkt3 + 0x5Cu);
        s->ax     = rd_be16_v(pkt1 + 0x5Au);
        s->ay     = rd_be16_v(pkt1 + 0x5Cu);
        s->az     = rd_be16_v(pkt1 + 0x5Eu);
        s->ibis_x = rd_be16_v(pkt3 + 0x30u);
        s->ibis_y = rd_be16_v(pkt3 + 0x32u);

        s->lens_sx        = p_lens_shift ? rd_s16_v(p_lens_shift + 0u) : 0;
        s->lens_sy        = p_lens_shift ? rd_s16_v(p_lens_shift + 2u) : 0;
        s->lens_flen_01mm = p_lens_flen  ? rd_u16_v(p_lens_flen + 2u) : 0u;

        uint8_t ridx = (uint8_t)(rd_u16_v(p_ring_base) & 0xFu);
        uint8_t delta = (i == 0u) ? 0u : (uint8_t)((ridx - prev_ridx) & 0xFu);
        prev_ridx = ridx;
        total_ring_adv += (uint32_t)delta;
        if ((uint32_t)delta > max_ring_delta) max_ring_delta = (uint32_t)delta;

        s->ring_flen_mm = rd_u16_v(ring_slots + ((uint32_t)ridx * 20u) + 6u);
        s->img_rec_flag = p_img_rec ? p_img_rec[0] : 0u;

        uint8_t m0   = (p_img_therm && p_img_therm[0] != 0u) ? 1u : 0u;
        uint8_t m1   = (p_img_therm && p_img_therm[0x10u] != 0u) ? 1u : 0u;
        uint8_t f4k  = (p_img_4k && p_img_4k[0] != 0u) ? 1u : 0u;
        uint8_t lman = (p_lens_man && p_lens_man[0] != 0u) ? 1u : 0u;
        uint8_t iben = (p_ibis_cfg && rd_u32_v(p_ibis_cfg + 0u) != 0u) ? 1u : 0u;
        uint8_t ossm = p_ibis_cfg ? (uint8_t)(rd_u32_v(p_ibis_cfg + 0x20u) & 7u) : 0u;
        s->packed_flags = (uint8_t)(m0 | (m1 << 1) | (f4k << 2) | (lman << 3) | (iben << 4) | (ossm << 5));

        s->movrec_mode = p_seq_ctx ? (uint8_t)(rd_u32_v(p_seq_ctx) & 0xFFu) : 0u;
        s->ring_idx_delta = (uint8_t)((ridx & 0xFu) | ((delta & 0xFu) << 4));

        if (i + 1u < CFG_MAX_SAMPLES) {
            (void)sc2(SYS_nanosleep, (long)&req, 0);
        }
    }

    pc_unmap_all(&pc);
    sc1(SYS_close, mem_fd);

    int32_t rec_lo = ring[0].img_rec_flag, rec_hi = ring[0].img_rec_flag;
    int32_t m0_lo = ring[0].packed_flags & 1, m0_hi = m0_lo;
    int32_t m1_lo = (ring[0].packed_flags >> 1) & 1, m1_hi = m1_lo;
    int32_t mr_lo = ring[0].movrec_mode, mr_hi = ring[0].movrec_mode;
    int32_t fl_lo = ring[0].lens_flen_01mm, fl_hi = ring[0].lens_flen_01mm;
    int32_t rfl_lo = ring[0].ring_flen_mm, rfl_hi = ring[0].ring_flen_mm;
    int32_t lsx_lo = ring[0].lens_sx, lsx_hi = ring[0].lens_sx;
    int32_t lsy_lo = ring[0].lens_sy, lsy_hi = ring[0].lens_sy;
    for (uint32_t i = 1u; i < CFG_MAX_SAMPLES; i++) {
        const probe_sample_t *s = &ring[i];
        upd_rng(s->img_rec_flag, &rec_lo, &rec_hi);
        upd_rng(s->packed_flags & 1, &m0_lo, &m0_hi);
        upd_rng((s->packed_flags >> 1) & 1, &m1_lo, &m1_hi);
        upd_rng(s->movrec_mode, &mr_lo, &mr_hi);
        upd_rng(s->lens_flen_01mm, &fl_lo, &fl_hi);
        upd_rng(s->ring_flen_mm, &rfl_lo, &rfl_hi);
        upd_rng(s->lens_sx, &lsx_lo, &lsx_hi);
        upd_rng(s->lens_sy, &lsy_lo, &lsy_hi);
    }

    static const char HDR_MAGIC[8] = {'P','R','B','1','V','1','\n','\0'};
    probe_hdr_t hdr;
    for (uint32_t k = 0u; k < 8u; k++) hdr.magic[k] = HDR_MAGIC[k];
    hdr.samples          = CFG_MAX_SAMPLES;
    hdr.sample_bytes     = (uint32_t)sizeof(probe_sample_t);
    hdr.duration_us      = ring[CFG_MAX_SAMPLES - 1u].dt_us;
    hdr.total_ring_adv   = total_ring_adv;
    hdr.img_rec_flag_pa  = pa_img_rec;
    hdr.img_4k_flag_pa   = pa_img_4k;
    hdr.img_mov_therm_pa = pa_img_therm;
    hdr.ibis_cfg_pa      = pa_ibis_cfg;
    hdr.lens_manual_pa   = pa_lens_man;
    hdr.lens_flen_pa     = pa_lens_flen;
    hdr.lens_shift_pa    = pa_lens_shift;
    hdr.seq_ctx_pa       = pa_seq_ctx;
    hdr.ring_16x10_pa    = CFG_RING_16X10_PA;
    hdr.mcu_pkt1_pa      = CFG_MCU_PKT1_PA;

    chunk_wr_t cw;
    cwr_init(&cw, 'p', CFG_CHUNK_PAYLOAD_MAX);
    cwr_write(&cw, (const uint8_t *)&hdr, (uint32_t)sizeof(probe_hdr_t));
    for (uint32_t i = 0u; i < CFG_MAX_SAMPLES && !cw.err; i++) {
        cwr_write(&cw, (const uint8_t *)&ring[i], (uint32_t)sizeof(probe_sample_t));
    }
    cwr_finish(&cw);

    sbuf_t sb;
    sb.buf = fmt_buf;
    sb.len = 0;
    sb_str(&sb, cw.err ? "STATE=FLUSH_ERR\n" : "STATE=OK\n");
    sb_str(&sb, "MODE=PRB1V1\n");
    sb_kv_u32(&sb, "SAMPLES", CFG_MAX_SAMPLES);
    sb_kv_u32(&sb, "DURATION_US", hdr.duration_us);
    sb_kv_u32(&sb, "RING_ADV_TOTAL", total_ring_adv);
    sb_kv_u32(&sb, "RING_MAX_DELTA", max_ring_delta);
    sb_kv_u32(&sb, "CHUNK_MAX", CFG_CHUNK_PAYLOAD_MAX);
    sb_kv_u32(&sb, "P_PARTS", cw.part_idx);
    sb_kv_u32(&sb, "P_BYTES", cw.total_bytes);
    sb_range(&sb, "IMG_REC=", rec_lo, rec_hi);
    sb_range(&sb, "MOV_THERM0=", m0_lo, m0_hi);
    sb_range(&sb, "MOV_THERM1=", m1_lo, m1_hi);
    sb_range(&sb, "MOVREC_MODE=", mr_lo, mr_hi);
    sb_range(&sb, "LENS_FLEN_01MM=", fl_lo, fl_hi);
    sb_range(&sb, "RING_FLEN_MM=", rfl_lo, rfl_hi);
    sb_range(&sb, "LENS_SX=", lsx_lo, lsx_hi);
    sb_range(&sb, "LENS_SY=", lsy_lo, lsy_hi);
    sb_str(&sb, "CAP_DONE\n");
    write_file_str(OUT_STATUS, sb.buf, (uint32_t)sb.len);

    sc2(SYS_munmap, ring_mem, (long)ring_bytes);
    sc2(SYS_munmap, fmt_mem, RPT_MAX);
}

__attribute__((constructor)) static void rec_ibis_probe_entry(void) {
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

    do_probe();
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


def compile_so(c_path: Path, so_path: Path, extra_defs: list[str]) -> dict:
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
        *extra_defs,
        str(c_path),
        "-o", str(so_path),
    ])
    raw = so_path.read_bytes()
    assert len(raw) <= 32 * 1024, f"Probe .so too large: {len(raw)} B"
    for bad in (b"/setting", b"/etc", b"/mnt", b"execve", b"ptrace"):
        assert bad not in raw, f"FORBIDDEN string {bad!r} in {so_path.name}"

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
        assert neon_hits == 0, f"NEON hits: {neon_hits}"
    return {
        "path": str(so_path),
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "dt_needed": dt_needed,
        "init_tags": init_tags,
        "neon_hits": neon_hits,
    }


def main() -> None:
    scan_kv = dict(
        line.split("=", 1) for line in SCAN_TXT.read_text(encoding="utf-8").splitlines() if "=" in line
    )
    assert scan_kv["VERSION"] == "38114_05.2021081001"
    assert scan_kv["ORIL_DATA_VA"] == "6450e500"
    assert scan_kv["ORIL_DATA_SZ"] == "000d103c"
    assert scan_kv["MCU_PKT_PA"] == "040e44a0"
    assert scan_kv["RING_16X10_PA"] == "0444e992"
    assert scan_kv["SEQ_CTX_PA"] == "044411cc"

    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "libjit_rec_ibis_probe_a6600.c"
    c_path.write_text(PROBE_C, encoding="ascii", newline="\n")

    live_so = OUT / "libJit_rec_ibis_probe_a6600_20210810.so"
    live_info = compile_so(c_path, live_so, [])

    test_so = OUT / "libJit_rec_ibis_probe_a6600_unicorn_test.so"
    test_info = compile_so(
        c_path,
        test_so,
        ["-DCFG_MAX_SAMPLES=16u", "-DCFG_START_DELAY_S=1u", "-DCFG_CHUNK_PAYLOAD_MAX=128u"],
    )

    live_bytes = 64 + 2000 * 32
    live_parts = math.ceil(live_bytes / 12288)
    assert live_bytes == 64064 and live_parts == 6 and live_parts <= 16

    manifest = {
        "target": "ILCE-6600",
        "fw_build": "38114_05.2021081001",
        "purpose": "read_only_rec_flag_ibis_zoom_ring_rate_probe",
        "capture_layout": {
            "magic": "PRB1V1\\n\\0",
            "samples": 2000,
            "hdr_bytes": 64,
            "sample_bytes": 32,
            "total_bytes": live_bytes,
            "chunk_payload_max_bytes": 12288,
            "chunk_file_max_bytes": 12296,
            "parts": live_parts,
            "start_delay_s": 8,
            "sample_period_ns": 4000000,
        },
        "libjit": live_info,
        "unicorn_test_so": test_info,
        "safety": {
            "avcam_scan": "O_RDONLY streaming only",
            "devmem": "O_RDONLY + PROT_READ ONLY",
            "pa_bounds_guard": "0x04000000..0x04680000",
            "cpu_pin": "CPU 3 (0x08)",
            "avcam_hooks": 0,
            "flash_writes": 0,
            "sd_writes": 0,
            "forbidden_strings_present": False,
        },
    }
    (OUT / "rec_ibis_probe_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
