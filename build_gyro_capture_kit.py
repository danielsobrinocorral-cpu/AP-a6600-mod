#!/usr/bin/env python3
"""Offline builder for the strictly read-only Phase-1 ILCE-6600 (38114_05.2021081001)
Live IBIS MCU Packet + 16x10 Sensor Ring capture constructor (libJit_gyro_cap_a6600_20210810.so).

Uses ONLY the physically scanned 38114_05.2021081001 addresses from a6600_live_gyro_scan.txt:
  ORIL_DATA_VA    = 0x6450E500
  ORIL_DATA_SZ    = 0x000D103C
  MCU_PKT_PA      = 0x040E44A0 (128-byte live IBIS MCU packet: +0x2A/2C/5C gyro BE16, +0x56/58 Hall BE16)
  RING_IDX_PA     = 0x0444E98A (RING_16X10_PA - 8: uint16_t head index 0..15)
  RING_16X10_PA   = 0x0444E992 (16 slots x 20 bytes: +0/2/4 gyro LE16, +8/A Hall LE16)

Security & A-cam Safety Contract:
  * ZERO hooks in av-cam.bin (pure passive CPU-3 userspace reader).
  * Opens /dev/mem strictly O_RDONLY and mmaps strictly PROT_READ (hardware MMU blocks writes).
  * Fail-closed ORIL check before reading any sensor address.
  * Waits 8s for USB unplug, captures 2000 samples (~21.5s @ ~92.9 Hz on HZ=100 kernel),
    then flushes /tmp_bt/gyro/{g*.p, h*.p, status.txt} in <= 12 KiB chunks
    (+8 B "GYROPRT\n" marker = 12,296 B max per file so USB GET_FILE2 pulls every chunk cleanly)
    and exits.
  * NEVER opens /setting, /etc, or /mnt; NEVER calls execve or ptrace.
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
STAGE = PORT / "stage" / "gyro_cap"
OUT = PORT / "build" / "gyro_cap"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
SCAN_TXT = PORT / "a6600_live_gyro_scan.txt"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

CAPTURE_C = r'''/* Strictly read-only Phase-1 ILCE-6600 (38114_05.2021081001) Live MCU+RING Gyro & Hall Capture.
 *
 * Reads BOTH live hardware sensor structures directly via O_RDONLY + PROT_READ /dev/mem:
 *   1. IBIS MCU packet (CFG_MCU_PKT_PA, 128 B):
 *        +0x2A, +0x2C, +0x5C = big-endian int16_t gyro (mg0, mg1, mg2)
 *        +0x56, +0x58        = big-endian int16_t Hall (mh0, mh1)
 *   2. 16x10 sensor ring buffer (CFG_RING_IDX_PA, CFG_RING_16X10_PA = +8):
 *        idx @ +0x00         = uint16_t head index (0..15)
 *        slot = idx * 20 B   = little-endian int16_t gyro (rg0, rg1, rg2 @ +0,+2,+4),
 *                              Hall (rh0, rh1 @ +8,+10)
 *
 * Pinned to CPU 3 (mask 0x08). Zero hooks in av-cam.bin. Zero SD/flash writes.
 * Writes ONLY /tmp_bt/gyro/{g[0-f].p, h[0-f].p, status.txt}.
 */
#include <stdint.h>

#ifndef CFG_EXPECT_ORIL_DATA_VA
#define CFG_EXPECT_ORIL_DATA_VA  0x6450E500u
#endif
#ifndef CFG_EXPECT_ORIL_DATA_SZ
#define CFG_EXPECT_ORIL_DATA_SZ  0x000D103Cu
#endif
#ifndef CFG_MCU_PKT_PA
#define CFG_MCU_PKT_PA           0x040E44A0u
#endif
#ifndef CFG_RING_IDX_PA
#define CFG_RING_IDX_PA          0x0444E98Au
#endif
#ifndef CFG_RING_16X10_PA
#define CFG_RING_16X10_PA        0x0444E992u
#endif
#ifndef CFG_START_DELAY_S
#define CFG_START_DELAY_S        8u          /* 8 s delay after USB load before sampling */
#endif
#ifndef CFG_MAX_SAMPLES
#define CFG_MAX_SAMPLES          2000u       /* ~21.5 s @ ~92.9 Hz, worst-case < 64 KiB .gcsv */
#endif
#ifndef CFG_SAMPLE_PERIOD_NS
#define CFG_SAMPLE_PERIOD_NS     4000000u    /* 4 ms req -> ~11.6 ms actual on HZ=100 kernel */
#endif
#ifndef CFG_CHUNK_PAYLOAD_MAX
#define CFG_CHUNK_PAYLOAD_MAX    12288u      /* <= 12 KiB payload + 8 B marker = 12,296 B <= GET_FILE2 safe limit */
#endif
#define MAX_PARTS                16u

#define AVCAM_PA                 0x035C6000u
#define ORIL_MAGIC               0x4C49524Fu
#define MCU_PKT_SPAN             0x80u
#define RING_BLK_SPAN            0x160u      /* 8B prefix (idx @ +0) + 16*20B (320B) = 328B <= 0x160 */
#define RING_SLOTS               16u
#define RING_SLOT_STRIDE         20u

#define OUT_DIR                  "/tmp_bt/gyro"
#define OUT_STATUS               OUT_DIR "/status.txt"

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
#define FMT_BUF_SZ               8192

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
    uint32_t dt_us;
    int16_t  mg0, mg1, mg2;
    int16_t  mh0, mh1;
    int16_t  rg0, rg1, rg2;
    int16_t  rh0, rh1;
    uint16_t ridx;
    uint16_t pad;
} sample_t;

_Static_assert(sizeof(sample_t) == 28u, "sample_t must be 28 bytes");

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
    char    *buf;
    int      len;
    int      err;
    char     chunk_prefix;
    uint32_t chunk_max;
    uint32_t part_idx;
    uint32_t part_payload;
    uint32_t total_bytes;
} wr_t;

static void wr_init_direct(wr_t *w, long fd, char *buf) {
    w->fd = fd;
    w->buf = buf;
    w->len = 0;
    w->err = 0;
    w->chunk_prefix = 0;
    w->chunk_max = 0u;
    w->part_idx = 0u;
    w->part_payload = 0u;
    w->total_bytes = 0u;
}

static void wr_init_chunked(wr_t *w, char *buf, char prefix, uint32_t chunk_max) {
    w->fd = -1;
    w->buf = buf;
    w->len = 0;
    w->err = 0;
    w->chunk_prefix = prefix;
    w->chunk_max = chunk_max;
    w->part_idx = 0u;
    w->part_payload = 0u;
    w->total_bytes = 0u;
}

static int wr_open_next(wr_t *w) {
    static const char MARKER[8] = {'G','Y','R','O','P','R','T','\n'};
    if (w->part_idx >= MAX_PARTS) {
        w->err = 1;
        return -1;
    }
    char dst[32];
    build_part_path(dst, w->chunk_prefix, w->part_idx);
    long fd = sc3(SYS_open, (long)dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        w->err = 1;
        return -1;
    }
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

static void wr_flush(wr_t *w) {
    if (w->err || w->len <= 0) { w->len = 0; return; }
    if (w->chunk_prefix == 0) {
        if (write_all(w->fd, (const uint8_t *)w->buf, (uint32_t)w->len) != 0) {
            w->err = 1;
        }
        w->len = 0;
        return;
    }
    int off = 0;
    while (off < w->len && !w->err) {
        if (w->fd < 0 || w->part_payload >= w->chunk_max) {
            if (w->fd >= 0) {
                sc1(SYS_close, w->fd);
                w->fd = -1;
            }
            if (wr_open_next(w) != 0) break;
        }
        uint32_t avail = w->chunk_max - w->part_payload;
        uint32_t rem = (uint32_t)(w->len - off);
        uint32_t take = (rem < avail) ? rem : avail;
        if (write_all(w->fd, (const uint8_t *)(w->buf + off), take) != 0) {
            w->err = 1;
            break;
        }
        w->part_payload += take;
        w->total_bytes += take;
        off += (int)take;
    }
    w->len = 0;
}

static void wr_finish(wr_t *w) {
    wr_flush(w);
    if (w->fd >= 0) {
        sc1(SYS_close, w->fd);
        w->fd = -1;
    }
}
static void wr_ch(wr_t *w, char c) {
    if (w->len >= FMT_BUF_SZ) wr_flush(w);
    if (!w->err) w->buf[w->len++] = c;
}
static void wr_str(wr_t *w, const char *s) {
    while (*s) wr_ch(w, *s++);
}
static void wr_u32(wr_t *w, uint32_t v) {
    char tmp[12];
    int n = 0;
    if (v == 0u) { wr_ch(w, '0'); return; }
    while (v > 0u) {
        uint32_t q = v / 10u;
        tmp[n++] = (char)('0' + (v - q * 10u));
        v = q;
    }
    while (n > 0) wr_ch(w, tmp[--n]);
}
static void wr_i32(wr_t *w, int32_t v) {
    if (v < 0) {
        wr_ch(w, '-');
        uint32_t mag = (uint32_t)(-(v + 1)) + 1u;
        wr_u32(w, mag);
    } else {
        wr_u32(w, (uint32_t)v);
    }
}

static void write_status_simple(const char *msg) {
    long fd = sc3(SYS_open, (long)OUT_STATUS, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    long n = 0;
    while (msg[n]) n++;
    (void)sc3(SYS_write, fd, (long)msg, n);
    sc1(SYS_close, fd);
}

static const volatile uint8_t *map_phys_ro(long mem_fd, uint32_t pa, uint32_t span,
                                           uint32_t *out_map_addr, uint32_t *out_map_len) {
    uint32_t page = pa & ~0xFFFu;
    uint32_t off = pa & 0xFFFu;
    uint32_t map_len = (off + span + 0xFFFu) & ~0xFFFu;
    long ptr = sc6(SYS_mmap2, 0, (long)map_len, PROT_READ, MAP_SHARED, mem_fd, (long)(page >> 12));
    if ((unsigned long)ptr >= 0xfffff000UL) return (const volatile uint8_t *)0;
    *out_map_addr = (uint32_t)ptr;
    *out_map_len = map_len;
    return (const volatile uint8_t *)((uint32_t)ptr + off);
}

static uint32_t rd_u32_v(const volatile uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd_u16_v(const volatile uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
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

static void wr_range(wr_t *w, const char *label, int32_t lo, int32_t hi) {
    wr_str(w, label);
    wr_i32(w, lo);
    wr_str(w, "..");
    wr_i32(w, hi);
    wr_ch(w, '\n');
}

static void do_capture(void) {
    (void)sc2(SYS_mkdir, (long)OUT_DIR, 0700);
    write_status_simple("STATE=ARMED\n");

    uint32_t cpu_mask = (1u << 3);
    (void)sc3(SYS_sched_setaffinity, 0, sizeof(cpu_mask), (long)&cpu_mask);

    long mem_fd = sc3(SYS_open, (long)"/dev/mem", O_RDONLY, 0);
    if (mem_fd < 0) { write_status_simple("ERR=OPEN_DEVMEM\nCAP_DONE\n"); return; }

    /* Fail-closed ORIL check */
    uint32_t oril_map = 0u, oril_len = 0u;
    const volatile uint8_t *oril = map_phys_ro(mem_fd, AVCAM_PA, 0x100u, &oril_map, &oril_len);
    if (!oril) { sc1(SYS_close, mem_fd); write_status_simple("ERR=MMAP_ORIL\nCAP_DONE\n"); return; }
    uint32_t magic = rd_u32_v(oril + 0x04u);
    uint32_t d_va  = rd_u32_v(oril + 0xB8u);
    uint32_t d_sz  = rd_u32_v(oril + 0xBCu);
    sc2(SYS_munmap, (long)oril_map, (long)oril_len);

    if (magic != ORIL_MAGIC || d_va != CFG_EXPECT_ORIL_DATA_VA || d_sz != CFG_EXPECT_ORIL_DATA_SZ) {
        sc1(SYS_close, mem_fd);
        write_status_simple("ERR=ORIL_MISMATCH\nCAP_DONE\n");
        return;
    }

    /* Map live IBIS MCU packet (128 B) and RING_IDX_PA..RING_16X10_PA+320 strictly PROT_READ */
    uint32_t mcu_map = 0u, mcu_len = 0u;
    const volatile uint8_t *mcu = map_phys_ro(mem_fd, CFG_MCU_PKT_PA, MCU_PKT_SPAN, &mcu_map, &mcu_len);
    uint32_t ring_blk_map = 0u, ring_blk_len = 0u;
    const volatile uint8_t *ring_blk = map_phys_ro(mem_fd, CFG_RING_IDX_PA, RING_BLK_SPAN, &ring_blk_map, &ring_blk_len);
    if (!mcu || !ring_blk) {
        if (mcu) sc2(SYS_munmap, (long)mcu_map, (long)mcu_len);
        if (ring_blk) sc2(SYS_munmap, (long)ring_blk_map, (long)ring_blk_len);
        sc1(SYS_close, mem_fd);
        write_status_simple("ERR=MMAP_SENSORS\nCAP_DONE\n");
        return;
    }

    uint32_t ring_bytes = ((CFG_MAX_SAMPLES * (uint32_t)sizeof(sample_t)) + 4095u) & ~4095u;
    long ring_mem = sc6(SYS_mmap2, 0, (long)ring_bytes, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long fmt_mem  = sc6(SYS_mmap2, 0, FMT_BUF_SZ, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)ring_mem >= 0xfffff000UL || (unsigned long)fmt_mem >= 0xfffff000UL) {
        sc2(SYS_munmap, (long)mcu_map, (long)mcu_len);
        sc2(SYS_munmap, (long)ring_blk_map, (long)ring_blk_len);
        sc1(SYS_close, mem_fd);
        write_status_simple("ERR=MMAP_RING\nCAP_DONE\n");
        return;
    }
    sample_t *ring = (sample_t *)ring_mem;
    char *fmt_buf = (char *)fmt_mem;

    if (CFG_START_DELAY_S > 0u) {
        ts_t delay = {CFG_START_DELAY_S, 0u};
        (void)sc2(SYS_nanosleep, (long)&delay, 0);
    }

    /* Count non-zero bytes in the 128-byte MCU packet once at capture start */
    uint32_t mcu_nz = 0u;
    for (uint32_t k = 0; k < MCU_PKT_SPAN; k++) {
        if (mcu[k] != 0u) mcu_nz++;
    }

    ts_t t0 = {0, 0}, tnow = {0, 0};
    ts_t req = {0, CFG_SAMPLE_PERIOD_NS};
    (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t0);

    const uint32_t ring_rel_off = CFG_RING_16X10_PA - CFG_RING_IDX_PA; /* 8u */

    for (uint32_t i = 0; i < CFG_MAX_SAMPLES; i++) {
        (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&tnow);

        /* 1. Live IBIS MCU packet (big-endian int16_t per Sony 0x63d2acd0) */
        int16_t mg0 = rd_be16_v(mcu + 0x2Au);
        int16_t mg1 = rd_be16_v(mcu + 0x2Cu);
        int16_t mg2 = rd_be16_v(mcu + 0x5Cu);
        int16_t mh0 = rd_be16_v(mcu + 0x56u);
        int16_t mh1 = rd_be16_v(mcu + 0x58u);

        /* 2. Live 16x10 sensor ring buffer (little-endian int16_t) */
        uint16_t ridx = rd_u16_v(ring_blk);
        uint32_t slot = (ridx < RING_SLOTS) ? (uint32_t)ridx : 0u;
        const volatile uint8_t *rp = ring_blk + ring_rel_off + slot * RING_SLOT_STRIDE;
        int16_t rg0 = (int16_t)rd_u16_v(rp + 0u);
        int16_t rg1 = (int16_t)rd_u16_v(rp + 2u);
        int16_t rg2 = (int16_t)rd_u16_v(rp + 4u);
        int16_t rh0 = (int16_t)rd_u16_v(rp + 8u);
        int16_t rh1 = (int16_t)rd_u16_v(rp + 10u);

        sample_t *s = &ring[i];
        s->dt_us = ts_diff_us(&t0, &tnow);
        s->mg0 = mg0; s->mg1 = mg1; s->mg2 = mg2;
        s->mh0 = mh0; s->mh1 = mh1;
        s->rg0 = rg0; s->rg1 = rg1; s->rg2 = rg2;
        s->rh0 = rh0; s->rh1 = rh1;
        s->ridx = ridx;
        s->pad = 0u;

        if (i + 1u < CFG_MAX_SAMPLES) {
            (void)sc2(SYS_nanosleep, (long)&req, 0);
        }
    }

    sc2(SYS_munmap, (long)mcu_map, (long)mcu_len);
    sc2(SYS_munmap, (long)ring_blk_map, (long)ring_blk_len);
    sc1(SYS_close, mem_fd);

    /* Compute min/max ranges and choose GCSV source (prefer MCU unless MCU gyro is all zero & RING is live) */
    int mcu_any = 0, ring_any = 0;
    int32_t mg0_lo = ring[0].mg0, mg0_hi = ring[0].mg0;
    int32_t mg1_lo = ring[0].mg1, mg1_hi = ring[0].mg1;
    int32_t mg2_lo = ring[0].mg2, mg2_hi = ring[0].mg2;
    int32_t mh0_lo = ring[0].mh0, mh0_hi = ring[0].mh0;
    int32_t mh1_lo = ring[0].mh1, mh1_hi = ring[0].mh1;
    int32_t ri_lo  = ring[0].ridx, ri_hi = ring[0].ridx;
    int32_t rg0_lo = ring[0].rg0, rg0_hi = ring[0].rg0;
    int32_t rg1_lo = ring[0].rg1, rg1_hi = ring[0].rg1;
    int32_t rg2_lo = ring[0].rg2, rg2_hi = ring[0].rg2;
    int32_t rh0_lo = ring[0].rh0, rh0_hi = ring[0].rh0;
    int32_t rh1_lo = ring[0].rh1, rh1_hi = ring[0].rh1;

    for (uint32_t i = 0; i < CFG_MAX_SAMPLES; i++) {
        const sample_t *s = &ring[i];
        if (s->mg0 || s->mg1 || s->mg2) mcu_any = 1;
        if (s->rg0 || s->rg1 || s->rg2) ring_any = 1;
        if (s->mg0 < mg0_lo) mg0_lo = s->mg0; if (s->mg0 > mg0_hi) mg0_hi = s->mg0;
        if (s->mg1 < mg1_lo) mg1_lo = s->mg1; if (s->mg1 > mg1_hi) mg1_hi = s->mg1;
        if (s->mg2 < mg2_lo) mg2_lo = s->mg2; if (s->mg2 > mg2_hi) mg2_hi = s->mg2;
        if (s->mh0 < mh0_lo) mh0_lo = s->mh0; if (s->mh0 > mh0_hi) mh0_hi = s->mh0;
        if (s->mh1 < mh1_lo) mh1_lo = s->mh1; if (s->mh1 > mh1_hi) mh1_hi = s->mh1;
        if (s->ridx < ri_lo) ri_lo = s->ridx; if (s->ridx > ri_hi) ri_hi = s->ridx;
        if (s->rg0 < rg0_lo) rg0_lo = s->rg0; if (s->rg0 > rg0_hi) rg0_hi = s->rg0;
        if (s->rg1 < rg1_lo) rg1_lo = s->rg1; if (s->rg1 > rg1_hi) rg1_hi = s->rg1;
        if (s->rg2 < rg2_lo) rg2_lo = s->rg2; if (s->rg2 > rg2_hi) rg2_hi = s->rg2;
        if (s->rh0 < rh0_lo) rh0_lo = s->rh0; if (s->rh0 > rh0_hi) rh0_hi = s->rh0;
        if (s->rh1 < rh1_lo) rh1_lo = s->rh1; if (s->rh1 > rh1_hi) rh1_hi = s->rh1;
    }

    int use_ring_for_gcsv = (!mcu_any && ring_any) ? 1 : 0;

    /* Flush Gyroflow v1.3 .gcsv directly into <= CFG_CHUNK_PAYLOAD_MAX B chunks (g[0-f].p) */
    int gcsv_err = 0;
    uint32_t g_parts = 0u, g_bytes = 0u;
    {
        wr_t w;
        wr_init_chunked(&w, fmt_buf, 'g', CFG_CHUNK_PAYLOAD_MAX);
        wr_str(&w, "GYROFLOW IMU LOG\nversion,1.3\nid,ILCE-6600\norientation,XYZ\ntscale,0.000001\ngscale,0.001065264\nt,gx,gy,gz\n");
        for (uint32_t i = 0; i < CFG_MAX_SAMPLES; i++) {
            const sample_t *s = &ring[i];
            wr_u32(&w, s->dt_us); wr_ch(&w, ',');
            if (use_ring_for_gcsv) {
                wr_i32(&w, s->rg0); wr_ch(&w, ',');
                wr_i32(&w, s->rg1); wr_ch(&w, ',');
                wr_i32(&w, s->rg2); wr_ch(&w, '\n');
            } else {
                wr_i32(&w, s->mg0); wr_ch(&w, ',');
                wr_i32(&w, s->mg1); wr_ch(&w, ',');
                wr_i32(&w, s->mg2); wr_ch(&w, '\n');
            }
        }
        wr_finish(&w);
        gcsv_err = w.err;
        g_parts = w.part_idx;
        g_bytes = w.total_bytes;
    }

    /* Flush compact 4x-decimated MCU Gyro+Hall CSV directly into <= CFG_CHUNK_PAYLOAD_MAX B chunks (h[0-f].p) */
    int hall_err = 0;
    uint32_t h_parts = 0u, h_bytes = 0u;
    {
        wr_t w;
        wr_init_chunked(&w, fmt_buf, 'h', CFG_CHUNK_PAYLOAD_MAX);
        wr_str(&w, "t_us,mg0,mg1,mg2,mh0,mh1\n");
        for (uint32_t i = 0; i < CFG_MAX_SAMPLES; i += 4u) {
            const sample_t *s = &ring[i];
            wr_u32(&w, s->dt_us); wr_ch(&w, ',');
            wr_i32(&w, s->mg0);   wr_ch(&w, ',');
            wr_i32(&w, s->mg1);   wr_ch(&w, ',');
            wr_i32(&w, s->mg2);   wr_ch(&w, ',');
            wr_i32(&w, s->mh0);   wr_ch(&w, ',');
            wr_i32(&w, s->mh1);   wr_ch(&w, '\n');
        }
        wr_finish(&w);
        hall_err = w.err;
        h_parts = w.part_idx;
        h_bytes = w.total_bytes;
    }

    /* Flush status summary with chunk metadata and min..max ranges for both sources */
    {
        long fd = sc3(SYS_open, (long)OUT_STATUS, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            wr_t w;
            wr_init_direct(&w, fd, fmt_buf);
            wr_str(&w, (gcsv_err || hall_err) ? "STATE=FLUSH_ERR\n" : "STATE=OK\n");
            wr_str(&w, "SAMPLES="); wr_u32(&w, CFG_MAX_SAMPLES); wr_ch(&w, '\n');
            wr_str(&w, "DURATION_US="); wr_u32(&w, ring[CFG_MAX_SAMPLES - 1u].dt_us); wr_ch(&w, '\n');
            wr_str(&w, use_ring_for_gcsv ? "GCSV_SRC=RING\n" : "GCSV_SRC=MCU\n");
            wr_str(&w, "CHUNK_MAX="); wr_u32(&w, CFG_CHUNK_PAYLOAD_MAX); wr_ch(&w, '\n');
            wr_str(&w, "G_PARTS="); wr_u32(&w, g_parts); wr_ch(&w, '\n');
            wr_str(&w, "G_BYTES="); wr_u32(&w, g_bytes); wr_ch(&w, '\n');
            wr_str(&w, "H_PARTS="); wr_u32(&w, h_parts); wr_ch(&w, '\n');
            wr_str(&w, "H_BYTES="); wr_u32(&w, h_bytes); wr_ch(&w, '\n');
            wr_str(&w, "MCU_NZ="); wr_u32(&w, mcu_nz); wr_ch(&w, '\n');
            wr_range(&w, "MCU_G0=", mg0_lo, mg0_hi);
            wr_range(&w, "MCU_G1=", mg1_lo, mg1_hi);
            wr_range(&w, "MCU_G2=", mg2_lo, mg2_hi);
            wr_range(&w, "MCU_H0=", mh0_lo, mh0_hi);
            wr_range(&w, "MCU_H1=", mh1_lo, mh1_hi);
            wr_range(&w, "RING_IDX=", ri_lo, ri_hi);
            wr_range(&w, "RING_G0=", rg0_lo, rg0_hi);
            wr_range(&w, "RING_G1=", rg1_lo, rg1_hi);
            wr_range(&w, "RING_G2=", rg2_lo, rg2_hi);
            wr_range(&w, "RING_H0=", rh0_lo, rh0_hi);
            wr_range(&w, "RING_H1=", rh1_lo, rh1_hi);
            wr_str(&w, "CAP_DONE\n");
            wr_flush(&w);
            sc1(SYS_close, fd);
        }
    }

    sc2(SYS_munmap, ring_mem, (long)ring_bytes);
    sc2(SYS_munmap, fmt_mem, FMT_BUF_SZ);
}

__attribute__((constructor)) static void gyro_cap_entry(void) {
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

    do_capture();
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
    assert len(raw) <= 32 * 1024, f"Capture .so too large: {len(raw)} B"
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
        assert not dt_needed
        dynsym = elf.get_section_by_name(".dynsym")
        undef = [s.name for s in dynsym.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef
        bad_helpers = [s.name for s in dynsym.iter_symbols() if s.name and BAD_HELPER_RE.match(s.name)]
        assert not bad_helpers
        text = elf.get_section_by_name(".text")
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.skipdata = True
        neon_hits = sum(
            1 for ins in md.disasm(text.data(), text["sh_addr"])
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str)
        )
        assert neon_hits == 0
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

    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "libjit_gyro_cap_a6600.c"
    c_path.write_text(CAPTURE_C, encoding="ascii", newline="\n")

    live_so = OUT / "libJit_gyro_cap_a6600_20210810.so"
    live_info = compile_so(c_path, live_so, [])

    test_so = OUT / "libJit_gyro_cap_a6600_unicorn_test.so"
    test_info = compile_so(
        c_path,
        test_so,
        ["-DCFG_MAX_SAMPLES=16u", "-DCFG_START_DELAY_S=1u", "-DCFG_CHUNK_PAYLOAD_MAX=96u"],
    )

    manifest = {
        "target": "ILCE-6600",
        "fw_build": "38114_05.2021081001",
        "purpose": "phase1_read_only_live_mcu_and_ring_gyro_hall_capture",
        "addresses_from_live_scan": {
            "ORIL_DATA_VA": "0x6450e500",
            "ORIL_DATA_SZ": "0x000d103c",
            "MCU_PKT_PA": "0x040e44a0",
            "RING_IDX_PA": "0x0444e98a",
            "RING_16X10_PA": "0x0444e992",
        },
        "libjit": live_info,
        "unicorn_test_so": test_info,
        "safety": {
            "devmem": "O_RDONLY + PROT_READ ONLY",
            "cpu_pin": "CPU 3 (0x08)",
            "avcam_hooks": 0,
            "flash_writes": 0,
            "sd_writes": 0,
            "chunk_payload_max_bytes": 12288,
            "chunk_file_max_bytes": 12296,
            "max_parts_per_stream": 16,
            "direct_chunked_output": True,
        },
    }
    (OUT / "gyro_cap_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
