#!/usr/bin/env python3
"""Offline builder for the strictly read-only 5-packet (640 B) ILCE-6600 (38114_05.2021081001)
live IBIS MCU region dumper (libJit_mcu_dump_a6600_20210810.so).

From av-cam.bin (0x6384bbac..0x6384bbfc), Sony's live IBIS MCU region is 5 contiguous
128-byte packets inside the single physical page 0x040E4000 (0x040E4320..0x040E459F):
  pkt0 @ 0x040E4320 (+0x000, 0x6384bbac)
  pkt1 @ 0x040E43A0 (+0x080, 0x6384bbc0 - BE16 +0x52/+0x54)
  pkt2 @ 0x040E4420 (+0x100, 0x6384bbd4)
  pkt3 @ 0x040E44A0 (+0x180, 0x6384bbe8 - known MCU_PKT_PA)
  pkt4 @ 0x040E4520 (+0x200, 0x6384bbfc)

Security & A-cam Safety Contract:
  * ZERO hooks in av-cam.bin (pure passive CPU-3 userspace reader).
  * Opens /dev/mem strictly O_RDONLY and mmaps strictly PROT_READ (hardware MMU blocks writes).
  * Fail-closed ORIL check before mapping or reading CFG_MCU_BLK_PA.
  * Streams MCUDMP1 binary header (32 B) + 280 x 644 B samples (180,352 B total) directly
    into 15 <= 12 KiB chunks (/tmp_bt/gyro/m[0-e].p, max file 12,296 B) + status.txt.
  * NEVER opens /setting, /etc, or /mnt; NEVER calls execve or ptrace.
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
STAGE = PORT / "stage" / "mcu_dump"
OUT = PORT / "build" / "mcu_dump"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
SCAN_TXT = PORT / "a6600_live_gyro_scan.txt"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

MCU_DUMP_C = r'''/* Strictly read-only 5-packet (640 B) ILCE-6600 (38114_05.2021081001) Live MCU Dumper.
 *
 * Maps the single physical page containing 0x040E4320..0x040E459F strictly PROT_READ
 * via O_RDONLY /dev/mem, pins to CPU 3 (mask 0x08), captures CFG_MAX_SAMPLES snapshots,
 * and streams MCUDMP1 binary header + samples directly into /tmp_bt/gyro/m[0-f].p chunks
 * (<= CFG_CHUNK_PAYLOAD_MAX B payload + 8 B "GYROPRT\n" marker).
 *
 * Zero hooks in av-cam.bin. Zero SD/flash writes.
 */
#include <stdint.h>

#ifndef CFG_EXPECT_ORIL_DATA_VA
#define CFG_EXPECT_ORIL_DATA_VA  0x6450E500u
#endif
#ifndef CFG_EXPECT_ORIL_DATA_SZ
#define CFG_EXPECT_ORIL_DATA_SZ  0x000D103Cu
#endif
#ifndef CFG_MCU_BLK_PA
#define CFG_MCU_BLK_PA           0x040E4320u  /* MCU_PKT_PA (0x040E44A0) - 0x180 */
#endif
#ifndef CFG_START_DELAY_S
#define CFG_START_DELAY_S        8u
#endif
#ifndef CFG_MAX_SAMPLES
#define CFG_MAX_SAMPLES          280u
#endif
#ifndef CFG_SAMPLE_PERIOD_NS
#define CFG_SAMPLE_PERIOD_NS     55000000u    /* ~60-70 ms actual on HZ=100 -> ~17-20 s */
#endif
#ifndef CFG_CHUNK_PAYLOAD_MAX
#define CFG_CHUNK_PAYLOAD_MAX    12288u
#endif

#define AVCAM_PA                 0x035C6000u
#define ORIL_MAGIC               0x4C49524Fu
#define MCU_PKT_SZ               128u
#define MCU_PKT_CNT              5u
#define MCU_BLK_SPAN             (MCU_PKT_SZ * MCU_PKT_CNT)  /* 640u */
#define MCU_PKT3_OFF             0x180u
#define MAX_PARTS                16u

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
#define FMT_BUF_SZ               4096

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
    char     magic[8];     /* "MCUDMP1\n" */
    uint32_t max_samples;
    uint32_t blk_bytes;    /* 640 */
    uint32_t blk_pa;       /* CFG_MCU_BLK_PA */
    uint32_t pkt3_off;     /* 0x180 */
    uint32_t duration_us;
    uint32_t pkt3_nz;
} dump_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t dt_us;
    uint8_t  blk[MCU_BLK_SPAN];
} mcu_sample_t;

_Static_assert(sizeof(dump_hdr_t) == 32u, "dump_hdr_t must be 32 bytes");
_Static_assert(sizeof(mcu_sample_t) == 644u, "mcu_sample_t must be 644 bytes");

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
    if (w->part_idx >= MAX_PARTS) {
        w->err = 1;
        return -1;
    }
    char dst[32];
    build_part_path(dst, w->prefix, w->part_idx);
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

static void cwr_write(chunk_wr_t *w, const uint8_t *data, uint32_t len) {
    uint32_t off = 0u;
    while (off < len && !w->err) {
        if (w->fd < 0 || w->part_payload >= w->chunk_max) {
            if (w->fd >= 0) {
                sc1(SYS_close, w->fd);
                w->fd = -1;
            }
            if (cwr_open_next(w) != 0) break;
        }
        uint32_t avail = w->chunk_max - w->part_payload;
        uint32_t rem = len - off;
        uint32_t take = (rem < avail) ? rem : avail;
        if (write_all(w->fd, data + off, take) != 0) {
            w->err = 1;
            break;
        }
        w->part_payload += take;
        w->total_bytes += take;
        off += take;
    }
}

static void cwr_finish(chunk_wr_t *w) {
    if (w->fd >= 0) {
        sc1(SYS_close, w->fd);
        w->fd = -1;
    }
}

typedef struct {
    char *buf;
    int   len;
} sbuf_t;

static void sb_ch(sbuf_t *s, char c) { if (s->len < FMT_BUF_SZ - 1) s->buf[s->len++] = c; }
static void sb_str(sbuf_t *s, const char *lit) { while (*lit) sb_ch(s, *lit++); }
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

static void write_status_simple(const char *msg) {
    long fd = sc3(SYS_open, (long)OUT_STATUS, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    uint32_t n = 0u;
    while (msg[n]) n++;
    (void)write_all(fd, (const uint8_t *)msg, n);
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
static uint32_t ts_diff_us(const ts_t *a, const ts_t *b) {
    uint32_t ds = b->tv_sec - a->tv_sec;
    int32_t dn = (int32_t)b->tv_nsec - (int32_t)a->tv_nsec;
    if (dn < 0) { ds--; dn += 1000000000; }
    return ds * 1000000u + (uint32_t)dn / 1000u;
}

static void do_dump(void) {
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

    /* Map 5 contiguous 128-byte MCU packets (single 4 KiB page 0x040E4000) strictly PROT_READ */
    uint32_t blk_map = 0u, blk_len = 0u;
    const volatile uint8_t *blk = map_phys_ro(mem_fd, CFG_MCU_BLK_PA, MCU_BLK_SPAN, &blk_map, &blk_len);
    if (!blk) {
        sc1(SYS_close, mem_fd);
        write_status_simple("ERR=MMAP_MCU_BLK\nCAP_DONE\n");
        return;
    }

    uint32_t ring_bytes = ((CFG_MAX_SAMPLES * (uint32_t)sizeof(mcu_sample_t)) + 4095u) & ~4095u;
    long ring_mem = sc6(SYS_mmap2, 0, (long)ring_bytes, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long fmt_mem  = sc6(SYS_mmap2, 0, FMT_BUF_SZ, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)ring_mem >= 0xfffff000UL || (unsigned long)fmt_mem >= 0xfffff000UL) {
        sc2(SYS_munmap, (long)blk_map, (long)blk_len);
        sc1(SYS_close, mem_fd);
        write_status_simple("ERR=MMAP_RING\nCAP_DONE\n");
        return;
    }
    mcu_sample_t *ring = (mcu_sample_t *)ring_mem;
    char *fmt_buf = (char *)fmt_mem;

    if (CFG_START_DELAY_S > 0u) {
        ts_t delay = {CFG_START_DELAY_S, 0u};
        (void)sc2(SYS_nanosleep, (long)&delay, 0);
    }

    ts_t t0 = {0u, 0u}, tnow = {0u, 0u};
    ts_t req = {0u, CFG_SAMPLE_PERIOD_NS};
    (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t0);

    for (uint32_t i = 0u; i < CFG_MAX_SAMPLES; i++) {
        (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&tnow);
        mcu_sample_t *s = &ring[i];
        s->dt_us = ts_diff_us(&t0, &tnow);
        for (uint32_t k = 0u; k < MCU_BLK_SPAN; k++) {
            s->blk[k] = blk[k];
        }
        if (i + 1u < CFG_MAX_SAMPLES) {
            (void)sc2(SYS_nanosleep, (long)&req, 0);
        }
    }

    sc2(SYS_munmap, (long)blk_map, (long)blk_len);
    sc1(SYS_close, mem_fd);

    /* Compute per-packet non-zero byte counts (sample 0) and changing byte-offset counts */
    uint32_t pkt_nz[MCU_PKT_CNT];
    uint32_t pkt_chg[MCU_PKT_CNT];
    for (uint32_t p = 0u; p < MCU_PKT_CNT; p++) {
        uint32_t base_off = p * MCU_PKT_SZ;
        uint32_t nz = 0u;
        uint32_t chg = 0u;
        for (uint32_t b = 0u; b < MCU_PKT_SZ; b++) {
            uint8_t v0 = ring[0].blk[base_off + b];
            if (v0 != 0u) nz++;
            uint8_t changed = 0u;
            for (uint32_t i = 1u; i < CFG_MAX_SAMPLES; i++) {
                if (ring[i].blk[base_off + b] != v0) {
                    changed = 1u;
                    break;
                }
            }
            if (changed) chg++;
        }
        pkt_nz[p] = nz;
        pkt_chg[p] = chg;
    }

    /* Stream MCUDMP1 header (32 B) + all samples directly to m[0-f].p chunks */
    static const char HDR_MAGIC[8] = {'M','C','U','D','M','P','1','\n'};
    dump_hdr_t hdr;
    for (uint32_t k = 0u; k < 8u; k++) hdr.magic[k] = HDR_MAGIC[k];
    hdr.max_samples = CFG_MAX_SAMPLES;
    hdr.blk_bytes   = MCU_BLK_SPAN;
    hdr.blk_pa      = CFG_MCU_BLK_PA;
    hdr.pkt3_off    = MCU_PKT3_OFF;
    hdr.duration_us = ring[CFG_MAX_SAMPLES - 1u].dt_us;
    hdr.pkt3_nz     = pkt_nz[3];

    chunk_wr_t cw;
    cwr_init(&cw, 'm', CFG_CHUNK_PAYLOAD_MAX);
    cwr_write(&cw, (const uint8_t *)&hdr, (uint32_t)sizeof(dump_hdr_t));
    for (uint32_t i = 0u; i < CFG_MAX_SAMPLES && !cw.err; i++) {
        cwr_write(&cw, (const uint8_t *)&ring[i], (uint32_t)sizeof(mcu_sample_t));
    }
    cwr_finish(&cw);

    /* Write status.txt */
    sbuf_t sb;
    sb.buf = fmt_buf;
    sb.len = 0;
    sb_str(&sb, cw.err ? "STATE=FLUSH_ERR\n" : "STATE=OK\n");
    sb_str(&sb, "MODE=MCU_BLK_640\n");
    sb_str(&sb, "SAMPLES="); sb_u32(&sb, CFG_MAX_SAMPLES); sb_ch(&sb, '\n');
    sb_str(&sb, "DURATION_US="); sb_u32(&sb, hdr.duration_us); sb_ch(&sb, '\n');
    sb_str(&sb, "CHUNK_MAX="); sb_u32(&sb, CFG_CHUNK_PAYLOAD_MAX); sb_ch(&sb, '\n');
    sb_str(&sb, "M_PARTS="); sb_u32(&sb, cw.part_idx); sb_ch(&sb, '\n');
    sb_str(&sb, "M_BYTES="); sb_u32(&sb, cw.total_bytes); sb_ch(&sb, '\n');
    sb_str(&sb, "PKT_NZ=");
    for (uint32_t p = 0u; p < MCU_PKT_CNT; p++) {
        if (p > 0u) sb_ch(&sb, ',');
        sb_u32(&sb, pkt_nz[p]);
    }
    sb_ch(&sb, '\n');
    sb_str(&sb, "PKT_CHG=");
    for (uint32_t p = 0u; p < MCU_PKT_CNT; p++) {
        if (p > 0u) sb_ch(&sb, ',');
        sb_u32(&sb, pkt_chg[p]);
    }
    sb_ch(&sb, '\n');
    sb_str(&sb, "CAP_DONE\n");

    long sfd = sc3(SYS_open, (long)OUT_STATUS, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (sfd >= 0) {
        (void)write_all(sfd, (const uint8_t *)sb.buf, (uint32_t)sb.len);
        sc1(SYS_close, sfd);
    }

    sc2(SYS_munmap, ring_mem, (long)ring_bytes);
    sc2(SYS_munmap, fmt_mem, FMT_BUF_SZ);
}

__attribute__((constructor)) static void mcu_dump_entry(void) {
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

    do_dump();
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
    assert len(raw) <= 32 * 1024, f"Dumper .so too large: {len(raw)} B"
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

    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "libjit_mcu_dump_a6600.c"
    c_path.write_text(MCU_DUMP_C, encoding="ascii", newline="\n")

    live_so = OUT / "libJit_mcu_dump_a6600_20210810.so"
    live_info = compile_so(c_path, live_so, [])

    test_so = OUT / "libJit_mcu_dump_a6600_unicorn_test.so"
    test_info = compile_so(
        c_path,
        test_so,
        ["-DCFG_MAX_SAMPLES=6u", "-DCFG_START_DELAY_S=1u", "-DCFG_CHUNK_PAYLOAD_MAX=512u"],
    )

    live_bytes = 32 + 280 * 644
    live_parts = math.ceil(live_bytes / 12288)
    assert live_parts == 15 and live_parts <= 16

    manifest = {
        "target": "ILCE-6600",
        "fw_build": "38114_05.2021081001",
        "purpose": "read_only_5pkt_640b_mcu_region_dumper",
        "addresses_from_live_scan": {
            "ORIL_DATA_VA": "0x6450e500",
            "ORIL_DATA_SZ": "0x000d103c",
            "MCU_BLK_PA": "0x040e4320",
            "MCU_BLK_END_PA": "0x040e459f",
            "MCU_PAGE_PA": "0x040e4000",
            "MCU_PKT3_PA": "0x040e44a0",
        },
        "capture_layout": {
            "samples": 280,
            "blk_bytes": 640,
            "hdr_bytes": 32,
            "sample_bytes": 644,
            "total_bytes": live_bytes,
            "chunk_payload_max_bytes": 12288,
            "chunk_file_max_bytes": 12296,
            "parts": live_parts,
            "start_delay_s": 8,
            "sample_period_ns": 55000000,
        },
        "libjit": live_info,
        "unicorn_test_so": test_info,
        "safety": {
            "devmem": "O_RDONLY + PROT_READ ONLY",
            "single_page_map": "0x040e4000 (4096 B)",
            "cpu_pin": "CPU 3 (0x08)",
            "avcam_hooks": 0,
            "flash_writes": 0,
            "sd_writes": 0,
            "forbidden_strings_present": False,
        },
    }
    (OUT / "mcu_dump_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
