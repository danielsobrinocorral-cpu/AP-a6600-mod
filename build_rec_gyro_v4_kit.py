#!/usr/bin/env python3
"""Offline builder for the strictly read-only Sony ILCE-6600 (38114_05.2021081001)
Multi-Clip Zero-Gap Hardware-Ring 6-Axis IMU + IBIS + Live Zoom Logger (v4).

Builds:
  a6600_port/build/rec_gyro_v4/libJit_rec_gyro_v4_a6600_20210810.so
  a6600_port/build/rec_gyro_v4/libJit_rec_gyro_v4_a6600_unicorn_test.so
  a6600_port/build/rec_gyro_v4/rec_gyro_v4_manifest.json

Storage Safety Architecture (Why RAM-tmpfs instead of direct Linux SD mount):
  ILCE-6600 (CXD90045) is an RO-SD body where Sony's RTOS owns FAT/exFAT writes on
  /dev/mmca1. Write-mounting /dev/mmca1 from Linux while the camera runs risks
  corrupting the user's SD card. Therefore v4 stays 100% RAM-only inside /tmp_bt/gyro/
  (2 MiB budget = ~25 minutes of 50 Hz 6DoF + IBIS + zoom across up to 64 clips),
  never touches /dev/mmca1, /mnt, /setting, or /etc, and exports a clean per-clip
  index (idx.txt) + FNV-1a verified chunks (cXX_YY.p, <= 12 KiB each).
  Once Sony's RTOS libInfraFsys.so write contract is audited on 38114_05.2021081001,
  a future v5 backend can replace cwr_* to write /GYROLOG/ sidecars through RTOS Fsys.

All physical RAM addresses live-verified on 38114_05.2021081001 (scan + probe Run 1 + v3):
  ORIL_DATA_VA    = 0x6450E500, ORIL_DATA_SZ = 0x000D103C (fail-closed check)
  IMG_REC_FLAG_PA = 0x0450C492 (0 in standby, 1 during active movie recording)
  RING_IDX_PA     = 0x0444E98A (0..15, hardware-clocked 50.00 Hz in 25p, 16-slot = 320 ms buffer)
  RING_16X10_PA   = 0x0444E992 (16 x 20 B LE16 slots: +0/+2/+4 gx/gy/gz, +6 flen_mm)
  MCU_PKT1_PA     = 0x040E43A0 (+0x5A/+0x5C/+0x5E BE16 3-axis +-2g accel; +0x100 = pkt3)
  MCU_PKT3_PA     = 0x040E44A0 (+0x30/+0x32 IBIS X/Y, +0x56/+0x58 Hall L/R)
  LENS_FLEN_PA    = 0x04453F98 (+0x02 LE16 live zoom focal length in 0.1 mm)
  LENS_MANUAL_PA  = 0x044C7988 (0 electronic lens, 1 manual/unmounted)
  IBIS_CFG_PA     = 0x0434F454 (+0x00 IBIS enable, +0x20 OSS mode)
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
STAGE = PORT / "stage" / "rec_gyro_v4"
OUT = PORT / "build" / "rec_gyro_v4"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
PROBE_SCAN_TXT = PORT / "rec_ibis_probe_run1" / "scan_report.txt"
GYRO_SCAN_TXT = PORT / "a6600_live_gyro_scan.txt"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

REC4_C = r'''/* Strictly read-only ILCE-6600 (38114_05.2021081001) Multi-Clip Zero-Gap IMU Logger (v4).
 * Zero hooks in av-cam.bin. Zero flash/SD writes. /dev/mem strictly O_RDONLY + PROT_READ.
 * Stays alive across multiple REC START/STOP cycles (up to 64 clips / 2 MiB in /tmp_bt/gyro/).
 */
#include <stdint.h>

#ifndef CFG_EXPECT_ORIL_DATA_VA
#define CFG_EXPECT_ORIL_DATA_VA   0x6450E500u
#endif
#ifndef CFG_EXPECT_ORIL_DATA_SZ
#define CFG_EXPECT_ORIL_DATA_SZ   0x000D103Cu
#endif
#ifndef CFG_MCU_PKT1_PA
#define CFG_MCU_PKT1_PA           0x040E43A0u  /* pkt1 @ +0x000, pkt3 @ +0x100 */
#endif
#ifndef CFG_RING_16X10_PA
#define CFG_RING_16X10_PA         0x0444E992u  /* RING_IDX @ -8 (0x0444E98A) */
#endif
#ifndef CFG_IMG_REC_FLAG_PA
#define CFG_IMG_REC_FLAG_PA       0x0450C492u
#endif
#ifndef CFG_IBIS_CFG_PA
#define CFG_IBIS_CFG_PA           0x0434F454u
#endif
#ifndef CFG_LENS_MANUAL_PA
#define CFG_LENS_MANUAL_PA        0x044C7988u
#endif
#ifndef CFG_LENS_FLEN_PA
#define CFG_LENS_FLEN_PA          0x04453F98u
#endif
#ifndef CFG_IDLE_TIMEOUT_S
#define CFG_IDLE_TIMEOUT_S        1800u        /* 30 min idle between clips before clean exit */
#endif
#ifndef CFG_MAX_CLIPS
#define CFG_MAX_CLIPS             64u
#endif
#ifndef CFG_MAX_CLIP_SAMPLES
#define CFG_MAX_CLIP_SAMPLES      9000u        /* 3 min @ 50 Hz = 252 KiB heap per clip */
#endif
#ifndef CFG_MAX_SESSION_BYTES
#define CFG_MAX_SESSION_BYTES     2097152u     /* 2 MiB in /tmp_bt/gyro/ (~25 min @ 50 Hz) */
#endif
#ifndef CFG_MAX_PARTS_PER_CLIP
#define CFG_MAX_PARTS_PER_CLIP    64u
#endif
#ifndef CFG_POLL_PERIOD_NS
#define CFG_POLL_PERIOD_NS        5000000u     /* 5 ms poll (~80-100 Hz on 100 Hz kernel tick) */
#endif
#ifndef CFG_CHUNK_PAYLOAD_MAX
#define CFG_CHUNK_PAYLOAD_MAX     12288u
#endif

#define AVCAM_PA                  0x035C6000u
#define ORIL_MAGIC                0x4C49524Fu
#define MAX_MAPPED_PAGES          8u
#define FMT_BUF_SZ                4096
#define IDX_BUF_SZ                12288

#define OUT_DIR                   "/tmp_bt/gyro"
#define OUT_STATUS                OUT_DIR "/status.txt"
#define OUT_IDX                   OUT_DIR "/idx.txt"
#define STOP_FLAG_PATH            OUT_DIR "/stop.flag"

#define O_RDONLY                  00000000
#define O_WRONLY                  00000001
#define O_CREAT                   00000100
#define O_TRUNC                   00001000
#define O_NOFOLLOW                00400000
#define MS_NOSUID                 2
#define MS_NODEV                  4
#define PROT_READ                 1
#define PROT_WRITE                2
#define MAP_SHARED                0x01
#define MAP_PRIVATE               0x02
#define MAP_ANONYMOUS             0x20
#define CLOCK_MONOTONIC           1
#define MOUNTS_MAX                16384

#define SYS_exit                  1
#define SYS_fork                  2
#define SYS_read                  3
#define SYS_write                 4
#define SYS_open                  5
#define SYS_close                 6
#define SYS_mount                 21
#define SYS_mkdir                 39
#define SYS_dup2                  63
#define SYS_setsid                66
#define SYS_munmap                91
#define SYS_wait4                 114
#define SYS_nanosleep             162
#define SYS_mmap2                 192
#define SYS_getuid                199
#define SYS_sched_setaffinity     241
#define SYS_clock_gettime         263

#define STOP_REC_STOP             1u
#define STOP_BUF_FULL             2u
#define STOP_FLAG                 3u
#define STOP_BUDGET_FULL          4u
#define STOP_IDLE_TIMEOUT         5u

typedef struct {
    uint32_t tv_sec;
    uint32_t tv_nsec;
} ts_t;

typedef struct __attribute__((packed)) {
    char     magic[8];          /* "REC4V1\n\0" */
    uint32_t samples;
    uint32_t sample_bytes;      /* 28u */
    uint32_t duration_us;
    uint32_t wait_rec_us;
    uint32_t session_t0_ms;     /* ms since logger armed */
    uint32_t ring_overflows;
    uint32_t poll_wakeups;
    uint32_t flen_min_01mm;
    uint32_t flen_max_01mm;
    /* bit 0: ibis_en, bits 1..3: ibis_oss_mode, bit 4: lens_manual,
     * bits 8..15: stop_reason, bits 16..23: clip_idx */
    uint32_t flags;
    int16_t  pre_gx;
    int16_t  pre_gy;
    int16_t  pre_gz;
    uint16_t pre_valid;
    uint32_t session_bytes_before;
    uint32_t payload_fnv32;     /* FNV-1a 32-bit over raw sample array */
} rec4_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t dt_us;
    int16_t  gx, gy, gz;
    int16_t  ax, ay, az;
    int16_t  ibis_x, ibis_y;
    int16_t  hall_l, hall_r;
    uint16_t flen_01mm;
    uint16_t meta;              /* bits 0..3: slot, 4..7: delta, bit 8: interpolated */
} rec4_sample_t;

_Static_assert(sizeof(rec4_hdr_t) == 64u, "rec4_hdr_t must be 64 bytes");
_Static_assert(sizeof(rec4_sample_t) == 28u, "rec4_sample_t must be 28 bytes");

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

static int stop_flag_present(void) {
    long fd = sc3(SYS_open, (long)STOP_FLAG_PATH, O_RDONLY | O_NOFOLLOW, 0);
    if (fd >= 0) {
        sc1(SYS_close, fd);
        return 1;
    }
    return 0;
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

static uint32_t udiv_small(uint32_t num, uint32_t den) {
    uint32_t q = 0u;
    uint32_t r = 0u;
    for (int i = 31; i >= 0; i--) {
        r = (r << 1) | ((num >> i) & 1u);
        if (r >= den) {
            r -= den;
            q |= (1u << i);
        }
    }
    return q;
}
static int32_t sdiv_small(int32_t num, uint32_t den) {
    if (num < 0) {
        uint32_t mag = (uint32_t)(-(num + 1)) + 1u;
        return -(int32_t)udiv_small(mag, den);
    }
    return (int32_t)udiv_small((uint32_t)num, den);
}

static uint32_t fnv1a_32(const uint8_t *data, uint32_t len) {
    uint32_t h = 2166136261u;
    for (uint32_t i = 0u; i < len; i++) {
        h ^= (uint32_t)data[i];
        h *= 16777619u;
    }
    return h;
}

typedef struct {
    char *buf;
    int   len;
    int   cap;
} sbuf_t;

static void sb_ch(sbuf_t *s, char c) { if (s->len < s->cap - 1) s->buf[s->len++] = c; }
static void sb_str(sbuf_t *s, const char *lit) { while (*lit) sb_ch(s, *lit++); }
static char hex_digit(uint32_t idx) {
    uint32_t v = idx & 0xFu;
    return (char)(v < 10u ? ('0' + v) : ('a' + v - 10u));
}
static void sb_hex32(sbuf_t *s, uint32_t v) {
    for (int i = 7; i >= 0; i--) {
        sb_ch(s, hex_digit(v >> (i * 4)));
    }
}
static void sb_u32(sbuf_t *s, uint32_t v) {
    char tmp[12];
    int n = 0;
    if (v == 0u) { sb_ch(s, '0'); return; }
    while (v > 0u) {
        uint32_t q = udiv_small(v, 10u);
        tmp[n++] = (char)('0' + (v - q * 10u));
        v = q;
    }
    while (n > 0) sb_ch(s, tmp[--n]);
}
static void sb_kv_u32(sbuf_t *s, const char *k, uint32_t v) {
    sb_str(s, k); sb_ch(s, '='); sb_u32(s, v); sb_ch(s, '\n');
}
static void sb_sp_kv_u32(sbuf_t *s, const char *k, uint32_t v) {
    sb_ch(s, ' '); sb_str(s, k); sb_ch(s, '='); sb_u32(s, v);
}

static void build_clip_part_path(char *out, uint32_t clip_idx, uint32_t part_idx) {
    const char *base = OUT_DIR "/";
    int i = 0;
    while (base[i] != 0) { out[i] = base[i]; i++; }
    out[i++] = 'c';
    out[i++] = hex_digit(clip_idx >> 4);
    out[i++] = hex_digit(clip_idx);
    out[i++] = '_';
    out[i++] = hex_digit(part_idx >> 4);
    out[i++] = hex_digit(part_idx);
    out[i++] = '.';
    out[i++] = 'p';
    out[i] = 0;
}

typedef struct {
    long     fd;
    uint32_t clip_idx;
    uint32_t chunk_max;
    uint32_t part_idx;
    uint32_t part_payload;
    uint32_t total_bytes;
    int      err;
} clip_wr_t;

static void cwr_init(clip_wr_t *w, uint32_t clip_idx, uint32_t chunk_max) {
    w->fd = -1;
    w->clip_idx = clip_idx;
    w->chunk_max = chunk_max;
    w->part_idx = 0u;
    w->part_payload = 0u;
    w->total_bytes = 0u;
    w->err = 0;
}
static int cwr_open_next(clip_wr_t *w) {
    static const char MARKER[8] = {'G','Y','R','O','P','R','T','\n'};
    if (w->part_idx >= CFG_MAX_PARTS_PER_CLIP) { w->err = 1; return -1; }
    char dst[32];
    build_clip_part_path(dst, w->clip_idx, w->part_idx);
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
static void cwr_write(clip_wr_t *w, const uint8_t *data, uint32_t len) {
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
static void cwr_finish(clip_wr_t *w) {
    if (w->fd >= 0) { sc1(SYS_close, w->fd); w->fd = -1; }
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

static const volatile uint8_t *pc_map_ro(page_cache_t *pc, uint32_t pa, uint32_t span) {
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
static uint32_t ts_diff_ms(const ts_t *a, const ts_t *b) {
    uint32_t ds = b->tv_sec - a->tv_sec;
    int32_t dn = (int32_t)b->tv_nsec - (int32_t)a->tv_nsec;
    if (dn < 0) { ds--; dn += 1000000000; }
    return ds * 1000u + (uint32_t)dn / 1000000u;
}

static uint16_t read_flen_01mm(const volatile uint8_t *p_lens_flen, const volatile uint8_t *slot_p) {
    uint16_t fl = rd_u16_v(p_lens_flen + 2u);
    if (fl != 0u) return fl;
    return (uint16_t)(rd_u16_v(slot_p + 6u) * 10u);
}

static void fill_sample(rec4_sample_t *s, uint32_t dt_us,
                        const volatile uint8_t *slot_p,
                        const volatile uint8_t *pkt1,
                        const volatile uint8_t *pkt3,
                        const volatile uint8_t *p_lens_flen,
                        uint16_t meta) {
    s->dt_us     = dt_us;
    s->gx        = rd_s16_v(slot_p + 0u);
    s->gy        = rd_s16_v(slot_p + 2u);
    s->gz        = rd_s16_v(slot_p + 4u);
    s->ax        = rd_be16_v(pkt1 + 0x5Au);
    s->ay        = rd_be16_v(pkt1 + 0x5Cu);
    s->az        = rd_be16_v(pkt1 + 0x5Eu);
    s->ibis_x    = rd_be16_v(pkt3 + 0x30u);
    s->ibis_y    = rd_be16_v(pkt3 + 0x32u);
    s->hall_l    = rd_be16_v(pkt3 + 0x56u);
    s->hall_r    = rd_be16_v(pkt3 + 0x58u);
    s->flen_01mm = read_flen_01mm(p_lens_flen, slot_p);
    s->meta      = meta;
}

static void write_live_status(char *fmt_buf, const char *state_str,
                              uint32_t clips, uint32_t total_bytes,
                              uint32_t total_samples, uint32_t exit_reason,
                              int cap_done) {
    sbuf_t sb;
    sb.buf = fmt_buf;
    sb.len = 0;
    sb.cap = FMT_BUF_SZ;
    sb_str(&sb, "STATE="); sb_str(&sb, state_str); sb_ch(&sb, '\n');
    sb_str(&sb, "MODE=REC4V1\n");
    sb_kv_u32(&sb, "CLIPS", clips);
    sb_kv_u32(&sb, "TOTAL_BYTES", total_bytes);
    sb_kv_u32(&sb, "TOTAL_SAMPLES", total_samples);
    sb_kv_u32(&sb, "BUDGET_BYTES", CFG_MAX_SESSION_BYTES);
    sb_kv_u32(&sb, "MAX_CLIPS", CFG_MAX_CLIPS);
    sb_kv_u32(&sb, "CHUNK_MAX", CFG_CHUNK_PAYLOAD_MAX);
    sb_kv_u32(&sb, "EXIT_REASON", exit_reason);
    if (cap_done) sb_str(&sb, "CAP_DONE\n");
    write_file_str(OUT_STATUS, sb.buf, (uint32_t)sb.len);
}

static void do_session(void) {
    (void)sc2(SYS_mkdir, (long)OUT_DIR, 0700);
    write_status_simple("STATE=ARMED\nMODE=REC4V1\n");

    uint32_t cpu_mask = (1u << 3);
    (void)sc3(SYS_sched_setaffinity, 0, sizeof(cpu_mask), (long)&cpu_mask);

    long mem_fd = sc3(SYS_open, (long)"/dev/mem", O_RDONLY, 0);
    if (mem_fd < 0) { write_status_simple("ERR=OPEN_DEVMEM\nCAP_DONE\n"); return; }

    /* Fail-closed ORIL check */
    long oril_ptr = sc6(SYS_mmap2, 0, 4096, PROT_READ, MAP_SHARED, mem_fd, (long)(AVCAM_PA >> 12));
    if ((unsigned long)oril_ptr >= 0xfffff000UL) {
        sc1(SYS_close, mem_fd);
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
        write_status_simple("ERR=ORIL_MISMATCH\nCAP_DONE\n");
        return;
    }

    page_cache_t pc;
    pc.mem_fd = mem_fd;
    pc.count = 0u;

    const volatile uint8_t *p_mcu_blk   = pc_map_ro(&pc, CFG_MCU_PKT1_PA, 0x180u);
    const volatile uint8_t *p_ring_base = pc_map_ro(&pc, CFG_RING_16X10_PA - 8u, 8u + 320u);
    const volatile uint8_t *p_img_rec   = pc_map_ro(&pc, CFG_IMG_REC_FLAG_PA, 16u);
    const volatile uint8_t *p_ibis_cfg  = pc_map_ro(&pc, CFG_IBIS_CFG_PA, 0x40u);
    const volatile uint8_t *p_lens_man  = pc_map_ro(&pc, CFG_LENS_MANUAL_PA, 4u);
    const volatile uint8_t *p_lens_flen = pc_map_ro(&pc, CFG_LENS_FLEN_PA, 8u);

    if (!p_mcu_blk || !p_ring_base || !p_img_rec || !p_ibis_cfg || !p_lens_man || !p_lens_flen) {
        pc_unmap_all(&pc);
        sc1(SYS_close, mem_fd);
        write_status_simple("ERR=MMAP_PAGES\nCAP_DONE\n");
        return;
    }

    uint32_t buf_bytes = ((CFG_MAX_CLIP_SAMPLES * (uint32_t)sizeof(rec4_sample_t)) + 4095u) & ~4095u;
    long buf_mem = sc6(SYS_mmap2, 0, (long)buf_bytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long fmt_mem = sc6(SYS_mmap2, 0, FMT_BUF_SZ, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long idx_mem = sc6(SYS_mmap2, 0, IDX_BUF_SZ, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)buf_mem >= 0xfffff000UL ||
        (unsigned long)fmt_mem >= 0xfffff000UL ||
        (unsigned long)idx_mem >= 0xfffff000UL) {
        if ((unsigned long)buf_mem < 0xfffff000UL) sc2(SYS_munmap, buf_mem, (long)buf_bytes);
        if ((unsigned long)fmt_mem < 0xfffff000UL) sc2(SYS_munmap, fmt_mem, FMT_BUF_SZ);
        if ((unsigned long)idx_mem < 0xfffff000UL) sc2(SYS_munmap, idx_mem, IDX_BUF_SZ);
        pc_unmap_all(&pc);
        sc1(SYS_close, mem_fd);
        write_status_simple("ERR=MMAP_BUF\nCAP_DONE\n");
        return;
    }

    rec4_sample_t *samples = (rec4_sample_t *)buf_mem;
    char *fmt_buf = (char *)fmt_mem;
    sbuf_t idx_sb;
    idx_sb.buf = (char *)idx_mem;
    idx_sb.len = 0;
    idx_sb.cap = IDX_BUF_SZ;
    sb_str(&idx_sb, "IDX=REC4V1\n");
    write_file_str(OUT_IDX, idx_sb.buf, (uint32_t)idx_sb.len);

    const volatile uint8_t *pkt1 = p_mcu_blk;
    const volatile uint8_t *pkt3 = p_mcu_blk + 0x100u;
    const volatile uint8_t *ring_slots = p_ring_base + 8u;

    ts_t t_arm = {0u, 0u}, t_now = {0u, 0u};
    ts_t req = {0u, CFG_POLL_PERIOD_NS};
    (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t_arm);

    uint32_t clips = 0u;
    uint32_t session_bytes = 0u;
    uint32_t total_samples = 0u;
    uint32_t exit_reason = STOP_IDLE_TIMEOUT;
    uint32_t poll_stop_div = 0u;
    uint32_t idle_timeout_ms = CFG_IDLE_TIMEOUT_S * 1000u;

    while (clips < CFG_MAX_CLIPS) {
        if (session_bytes + (uint32_t)sizeof(rec4_hdr_t) + 280u > CFG_MAX_SESSION_BYTES) {
            exit_reason = STOP_BUDGET_FULL;
            break;
        }

        write_live_status(fmt_buf, "WAITING_REC", clips, session_bytes, total_samples, 0u, 0);

        ts_t t_wait0 = {0u, 0u};
        (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t_wait0);

        uint32_t wait_ms = 0u;
        uint32_t rec_on_streak = 0u;
        int started = 0;
        int stop_req = 0;
        int32_t pre_gx_acc = 0, pre_gy_acc = 0, pre_gz_acc = 0;
        uint32_t pre_cnt = 0u;
        uint8_t wait_prev_ridx = (uint8_t)(rd_u16_v(p_ring_base) & 0xFu);

        for (;;) {
            (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t_now);
            wait_ms = ts_diff_ms(&t_wait0, &t_now);

            uint8_t rf = p_img_rec[0];
            if (rf != 0u) {
                rec_on_streak++;
                if (rec_on_streak >= 2u) {
                    started = 1;
                    break;
                }
            } else {
                rec_on_streak = 0u;
                uint8_t wi = (uint8_t)(rd_u16_v(p_ring_base) & 0xFu);
                if (wi != wait_prev_ridx) {
                    wait_prev_ridx = wi;
                    const volatile uint8_t *sp = ring_slots + ((uint32_t)wi * 20u);
                    if (pre_cnt < 16u) {
                        pre_gx_acc += (int32_t)rd_s16_v(sp + 0u);
                        pre_gy_acc += (int32_t)rd_s16_v(sp + 2u);
                        pre_gz_acc += (int32_t)rd_s16_v(sp + 4u);
                        pre_cnt++;
                    }
                }
            }

            /* Check stop.flag every ~32 polls (~160 ms) while idle */
            poll_stop_div++;
            if ((poll_stop_div & 0x1Fu) == 0u && stop_flag_present()) {
                stop_req = 1;
                break;
            }
            if (wait_ms >= idle_timeout_ms) {
                break;
            }
            (void)sc2(SYS_nanosleep, (long)&req, 0);
        }

        if (stop_req) {
            exit_reason = STOP_FLAG;
            break;
        }
        if (!started) {
            exit_reason = STOP_IDLE_TIMEOUT;
            break;
        }

        /* Compute max samples allowed by remaining session byte budget */
        uint32_t rem_bytes = CFG_MAX_SESSION_BYTES - session_bytes;
        if (rem_bytes <= (uint32_t)sizeof(rec4_hdr_t) + (uint32_t)sizeof(rec4_sample_t)) {
            exit_reason = STOP_BUDGET_FULL;
            break;
        }
        uint32_t budget_samples = udiv_small(rem_bytes - (uint32_t)sizeof(rec4_hdr_t),
                                             (uint32_t)sizeof(rec4_sample_t));
        uint32_t clip_cap = (budget_samples < CFG_MAX_CLIP_SAMPLES) ? budget_samples : CFG_MAX_CLIP_SAMPLES;

        write_live_status(fmt_buf, "RECORDING", clips, session_bytes, total_samples, 0u, 0);

        ts_t t_rec0 = {0u, 0u};
        (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t_rec0);
        uint32_t session_t0_ms = ts_diff_ms(&t_arm, &t_rec0);
        uint32_t wait_rec_us = ts_diff_us(&t_wait0, &t_rec0);

        uint32_t ibis_en       = (rd_u32_v(p_ibis_cfg + 0u) != 0u) ? 1u : 0u;
        uint32_t ibis_oss_mode = rd_u32_v(p_ibis_cfg + 0x20u) & 0x7u;
        uint32_t lens_manual   = (p_lens_man[0] != 0u) ? 1u : 0u;

        uint8_t last_idx = (uint8_t)(rd_u16_v(p_ring_base) & 0xFu);
        uint32_t count = 0u;
        uint32_t prev_slot_us = 0u;
        uint32_t ring_overflows = 0u;
        uint32_t poll_wakeups = 0u;
        uint32_t stop_streak = 0u;
        uint32_t stop_reason = (clip_cap < CFG_MAX_CLIP_SAMPLES) ? STOP_BUDGET_FULL : STOP_BUF_FULL;

        fill_sample(&samples[count], 0u, ring_slots + ((uint32_t)last_idx * 20u),
                    pkt1, pkt3, p_lens_flen, (uint16_t)(last_idx | (1u << 4)));
        count++;

        while (count < clip_cap) {
            (void)sc2(SYS_nanosleep, (long)&req, 0);
            (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t_now);
            uint32_t now_us = ts_diff_us(&t_rec0, &t_now);
            poll_wakeups++;

            uint8_t cur_idx = (uint8_t)(rd_u16_v(p_ring_base) & 0xFu);
            uint8_t delta = (uint8_t)((cur_idx - last_idx) & 0xFu);
            if (delta >= 15u) ring_overflows++;

            if (delta > 0u) {
                uint32_t span_us = (now_us >= prev_slot_us) ? (now_us - prev_slot_us) : 0u;
                for (uint32_t k = 0u; k < (uint32_t)delta && count < clip_cap; k++) {
                    uint8_t slot = (uint8_t)((last_idx + 1u + k) & 0xFu);
                    uint32_t t_k = (k + 1u == (uint32_t)delta)
                                   ? now_us
                                   : (prev_slot_us + udiv_small(span_us * (k + 1u), (uint32_t)delta));
                    uint16_t interp = (delta > 1u && (k + 1u < (uint32_t)delta)) ? 0x100u : 0u;
                    uint16_t meta = (uint16_t)((uint16_t)slot | ((uint16_t)delta << 4) | interp);
                    fill_sample(&samples[count], t_k, ring_slots + ((uint32_t)slot * 20u),
                                pkt1, pkt3, p_lens_flen, meta);
                    count++;
                }
                last_idx = cur_idx;
                prev_slot_us = now_us;
            }

            if (p_img_rec[0] == 0u) {
                stop_streak++;
                if (stop_streak >= 3u) {
                    stop_reason = STOP_REC_STOP;
                    break;
                }
            } else {
                stop_streak = 0u;
            }
        }

        uint32_t fl_lo = samples[0].flen_01mm, fl_hi = samples[0].flen_01mm;
        for (uint32_t i = 1u; i < count; i++) {
            if (samples[i].flen_01mm < fl_lo) fl_lo = samples[i].flen_01mm;
            if (samples[i].flen_01mm > fl_hi) fl_hi = samples[i].flen_01mm;
        }

        uint32_t payload_bytes = count * (uint32_t)sizeof(rec4_sample_t);
        uint32_t payload_fnv = fnv1a_32((const uint8_t *)samples, payload_bytes);

        static const char HDR_MAGIC[8] = {'R','E','C','4','V','1','\n','\0'};
        rec4_hdr_t hdr;
        for (uint32_t k = 0u; k < 8u; k++) hdr.magic[k] = HDR_MAGIC[k];
        hdr.samples              = count;
        hdr.sample_bytes         = (uint32_t)sizeof(rec4_sample_t);
        hdr.duration_us          = (count > 0u) ? samples[count - 1u].dt_us : 0u;
        hdr.wait_rec_us          = wait_rec_us;
        hdr.session_t0_ms        = session_t0_ms;
        hdr.ring_overflows       = ring_overflows;
        hdr.poll_wakeups         = poll_wakeups;
        hdr.flen_min_01mm        = fl_lo;
        hdr.flen_max_01mm        = fl_hi;
        hdr.flags                = (ibis_en & 1u)
                                 | ((ibis_oss_mode & 7u) << 1)
                                 | ((lens_manual & 1u) << 4)
                                 | ((stop_reason & 0xFFu) << 8)
                                 | ((clips & 0xFFu) << 16);
        if (pre_cnt > 0u) {
            hdr.pre_gx    = (int16_t)sdiv_small(pre_gx_acc, pre_cnt);
            hdr.pre_gy    = (int16_t)sdiv_small(pre_gy_acc, pre_cnt);
            hdr.pre_gz    = (int16_t)sdiv_small(pre_gz_acc, pre_cnt);
            hdr.pre_valid = (uint16_t)pre_cnt;
        } else {
            hdr.pre_gx = 0; hdr.pre_gy = 0; hdr.pre_gz = 0; hdr.pre_valid = 0u;
        }
        hdr.session_bytes_before = session_bytes;
        hdr.payload_fnv32        = payload_fnv;

        write_live_status(fmt_buf, "FLUSHING", clips, session_bytes, total_samples, 0u, 0);

        clip_wr_t cw;
        cwr_init(&cw, clips, CFG_CHUNK_PAYLOAD_MAX);
        cwr_write(&cw, (const uint8_t *)&hdr, (uint32_t)sizeof(rec4_hdr_t));
        for (uint32_t i = 0u; i < count && !cw.err; i++) {
            cwr_write(&cw, (const uint8_t *)&samples[i], (uint32_t)sizeof(rec4_sample_t));
        }
        cwr_finish(&cw);

        if (cw.err) {
            exit_reason = STOP_BUDGET_FULL;
            break;
        }

        session_bytes += cw.total_bytes;
        total_samples += count;

        sb_str(&idx_sb, "CLIP="); sb_u32(&idx_sb, clips);
        sb_sp_kv_u32(&idx_sb, "SAMPLES", count);
        sb_sp_kv_u32(&idx_sb, "DUR_US", hdr.duration_us);
        sb_sp_kv_u32(&idx_sb, "T0_MS", session_t0_ms);
        sb_sp_kv_u32(&idx_sb, "PARTS", cw.part_idx);
        sb_sp_kv_u32(&idx_sb, "BYTES", cw.total_bytes);
        sb_sp_kv_u32(&idx_sb, "OVF", ring_overflows);
        sb_sp_kv_u32(&idx_sb, "IBIS", ibis_en);
        sb_sp_kv_u32(&idx_sb, "OSS", ibis_oss_mode);
        sb_sp_kv_u32(&idx_sb, "MAN", lens_manual);
        sb_sp_kv_u32(&idx_sb, "FLMIN", fl_lo);
        sb_sp_kv_u32(&idx_sb, "FLMAX", fl_hi);
        sb_sp_kv_u32(&idx_sb, "STOP", stop_reason);
        sb_str(&idx_sb, " FNV="); sb_hex32(&idx_sb, payload_fnv);
        sb_ch(&idx_sb, '\n');
        write_file_str(OUT_IDX, idx_sb.buf, (uint32_t)idx_sb.len);

        clips++;

        if (stop_reason == STOP_BUDGET_FULL) {
            exit_reason = STOP_BUDGET_FULL;
            break;
        }
        if (stop_flag_present()) {
            exit_reason = STOP_FLAG;
            break;
        }
    }

    if (clips >= CFG_MAX_CLIPS && exit_reason == STOP_IDLE_TIMEOUT) {
        exit_reason = STOP_BUDGET_FULL;
    }

    pc_unmap_all(&pc);
    sc1(SYS_close, mem_fd);

    sb_str(&idx_sb, "END_IDX\n");
    write_file_str(OUT_IDX, idx_sb.buf, (uint32_t)idx_sb.len);

    const char *final_state = (clips > 0u) ? "OK" :
                              (exit_reason == STOP_FLAG ? "STOPPED_NO_CLIPS" : "TIMEOUT_NO_REC");
    write_live_status(fmt_buf, final_state, clips, session_bytes, total_samples, exit_reason, 1);

    sc2(SYS_munmap, buf_mem, (long)buf_bytes);
    sc2(SYS_munmap, fmt_mem, FMT_BUF_SZ);
    sc2(SYS_munmap, idx_mem, IDX_BUF_SZ);
}

__attribute__((constructor)) static void rec_gyro_v4_entry(void) {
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

    do_session();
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
    assert len(raw) <= 32 * 1024, f"Logger .so too large: {len(raw)} B"
    for bad in (b"/setting", b"/etc", b"/mnt", b"/dev/mmca", b"execve", b"ptrace"):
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
    g_kv = dict(line.split("=", 1) for line in GYRO_SCAN_TXT.read_text(encoding="utf-8").splitlines() if "=" in line)
    p_kv = dict(line.split("=", 1) for line in PROBE_SCAN_TXT.read_text(encoding="utf-8").splitlines() if "=" in line)
    assert g_kv["VERSION"] == "38114_05.2021081001"
    assert g_kv["ORIL_DATA_VA"] == "6450e500"
    assert g_kv["ORIL_DATA_SZ"] == "000d103c"
    assert g_kv["RING_16X10_PA"] == "0444e992"
    assert p_kv["IMG_REC_FLAG_VA"] == "6450c492"
    assert p_kv["IBIS_CFG_VA"] == "6434f454"
    assert p_kv["LENS_MANUAL_VA"] == "644c7988"
    assert p_kv["LENS_FLEN_VA"] == "64453f98"

    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "libjit_rec_gyro_v4_a6600.c"
    c_path.write_text(REC4_C, encoding="ascii", newline="\n")

    live_so = OUT / "libJit_rec_gyro_v4_a6600_20210810.so"
    live_info = compile_so(c_path, live_so, [])

    test_so = OUT / "libJit_rec_gyro_v4_a6600_unicorn_test.so"
    test_info = compile_so(
        c_path,
        test_so,
        [
            "-DCFG_MAX_CLIPS=4u",
            "-DCFG_MAX_CLIP_SAMPLES=24u",
            "-DCFG_IDLE_TIMEOUT_S=2u",
            "-DCFG_CHUNK_PAYLOAD_MAX=128u",
            "-DCFG_MAX_SESSION_BYTES=4096u",
        ],
    )

    max_clip_bytes = 64 + 9000 * 28
    max_parts_per_clip = math.ceil(max_clip_bytes / 12288)
    assert max_parts_per_clip == 21 and max_parts_per_clip <= 64

    manifest = {
        "target": "ILCE-6600",
        "fw_build": "38114_05.2021081001",
        "purpose": "multi_clip_zero_gap_ring_imu6_ibis_zoom_logger_v4",
        "storage_backend": "tmpfs_ram_spool_only (zero SD write corruption risk on RO-SD CXD90045)",
        "addresses_verified_live": {
            "ORIL_DATA_VA": "0x6450e500",
            "ORIL_DATA_SZ": "0x000d103c",
            "IMG_REC_FLAG_PA": "0x0450c492",
            "RING_IDX_PA": "0x0444e98a",
            "RING_16X10_PA": "0x0444e992",
            "MCU_PKT1_PA": "0x040e43a0",
            "MCU_PKT3_PA": "0x040e44a0",
            "IBIS_CFG_PA": "0x0434f454",
            "LENS_MANUAL_PA": "0x044c7988",
            "LENS_FLEN_PA": "0x04453f98",
        },
        "capture_layout": {
            "magic": "REC4V1\\n\\0",
            "max_clips": 64,
            "max_samples_per_clip": 9000,
            "max_duration_per_clip_at_50hz_s": 180,
            "session_budget_bytes": 2097152,
            "approx_total_recording_min_at_50hz": 24.9,
            "idle_timeout_s": 1800,
            "hdr_bytes": 64,
            "sample_bytes": 28,
            "chunk_payload_max_bytes": 12288,
            "max_parts_per_clip": max_parts_per_clip,
            "chunk_pattern": "c<clip_hex2>_<part_hex2>.p",
            "index_file": "idx.txt",
            "checksum": "FNV-1a 32-bit over raw sample array",
        },
        "libjit": live_info,
        "unicorn_test_so": test_info,
        "safety": {
            "devmem": "O_RDONLY + PROT_READ ONLY",
            "cpu_pin": "CPU 3 (0x08)",
            "avcam_hooks": 0,
            "flash_writes": 0,
            "sd_writes": 0,
            "forbidden_strings_present": False,
        },
    }
    (OUT / "rec_gyro_v4_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
