#!/usr/bin/env python3
"""Offline builder for the Phase-1 Passive CPU-3 ILCE-6600 Gyro + IBIS Hall Logger prototype.

Builds:
  a6600_port/build/gyro_logger/gyro_logger_a6600_test.elf   (Unicorn offline test build ONLY)
  a6600_port/build/gyro_logger/gyro_logger_manifest.json

Architecture & Safety Contract:
  * ZERO hooks in av-cam.bin (pure passive userspace reader).
  * Opens /dev/mem strictly O_RDONLY and mmaps strictly PROT_READ (hardware MMU forbids writes).
  * Pins itself to CPU 3 (sched_setaffinity mask 0x08: zero av-cam IRQs).
  * Fail-closed ORIL header guard (magic + ORIL_DATA_VA + ORIL_DATA_SZ) + non-zero address guard.
  * Captures packed 20-byte samples into a pre-allocated 4 MiB RAM ring buffer (zero I/O during capture).
  * On stop, flushes native Gyroflow v1.3 .gcsv + companion Hall-effect CSV to /tmp_bt/gyro/.
  * Production 38114_05.2021081001 build stays locked with 0x00000000 placeholder addresses until
    the 5-second read-only libJit_scan_gyro_a6600.so scan resolves the exact shifted PAs.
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
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "gyro_logger"
OUT = PORT / "build" / "gyro_logger"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")

LOGGER_C = r'''/* Phase-1 Passive CPU-3 Gyro + IBIS Hall-Effect Logger for Sony ILCE-6600.
 *
 * Freestanding ARM Linux userspace prototype (no libc, raw EABI syscalls).
 * Strictly read-only on /dev/mem (O_RDONLY + PROT_READ only).
 * Writes ONLY to /tmp_bt/gyro/{capture.gcsv, capture_hall.csv, status.txt}.
 */
#include <stdint.h>

#ifndef CFG_EXPECT_ORIL_DATA_VA
#define CFG_EXPECT_ORIL_DATA_VA  0x6450E500u /* 38114_05.2021081001 */
#endif
#ifndef CFG_EXPECT_ORIL_DATA_SZ
#define CFG_EXPECT_ORIL_DATA_SZ  0x000D103Cu /* 38114_05.2021081001 */
#endif
#ifndef CFG_GYRO_STRUCT_PA
#define CFG_GYRO_STRUCT_PA       0x00000000u /* PLACEHOLDER until live gyro_report.txt */
#endif
#ifndef CFG_IBIS_AXIS_BASE_PA
#define CFG_IBIS_AXIS_BASE_PA    0x00000000u /* PLACEHOLDER until live gyro_report.txt */
#endif
#ifndef CFG_SEQ_CTX_PA
#define CFG_SEQ_CTX_PA           0x00000000u /* PLACEHOLDER until live gyro_report.txt */
#endif
#ifndef CFG_MAX_SAMPLES
#define CFG_MAX_SAMPLES          150000u     /* 5 min @ 500 Hz */
#endif
#ifndef CFG_SAMPLE_PERIOD_NS
#define CFG_SAMPLE_PERIOD_NS     2000000u    /* 2 ms = 500 Hz */
#endif

#define AVCAM_PA                 0x035C6000u
#define ORIL_MAGIC               0x4C49524Fu
#define IBIS_AXIS_STRIDE         0x2A8u
#define IBIS_RING_MAX_IDX        32u

#define OUT_DIR                  "/tmp_bt/gyro"
#define OUT_GCSV                 OUT_DIR "/capture.gcsv"
#define OUT_HALL                 OUT_DIR "/capture_hall.csv"
#define OUT_STATUS               OUT_DIR "/status.txt"
#define STOP_FLAG_PATH           "/tmp_bt/gyro_stop"

#define O_RDONLY                 00000000
#define O_WRONLY                 00000001
#define O_CREAT                  00000100
#define O_TRUNC                  00001000
#define O_NOFOLLOW               00400000
#define PROT_READ                1
#define PROT_WRITE               2
#define MAP_SHARED               0x01
#define MAP_PRIVATE              0x02
#define MAP_ANONYMOUS            0x20
#define CLOCK_MONOTONIC          1

#define SYS_exit                 1
#define SYS_write                4
#define SYS_open                 5
#define SYS_close                6
#define SYS_access               33
#define SYS_mkdir                39
#define SYS_munmap               91
#define SYS_nanosleep            162
#define SYS_mmap2                192
#define SYS_sched_setaffinity    241
#define SYS_clock_gettime        263

#define RING_BYTES               (4u * 1024u * 1024u) /* 4 MiB RAM ring buffer */
#define RING_CAP                 (RING_BYTES / 20u)   /* 209,715 samples */
#define FMT_BUF_SZ               8192

typedef struct {
    uint32_t tv_sec;
    uint32_t tv_nsec;
} ts_t;

typedef struct __attribute__((packed)) {
    uint32_t dt_us;
    int16_t  gx;
    int16_t  gy;
    int16_t  gz;
    uint16_t flags; /* bit 0 = SteadyShot movie ON, bits 1..15 = manual flen (mm) */
    int32_t  hall0;
    int32_t  hall1;
} sample_t;

_Static_assert(sizeof(sample_t) == 20u, "sample_t must be 20 bytes");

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
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5) : "memory", "cc");
    return r0;
}

/* Buffered file writer (stack/mmap buffer, zero libc) */
typedef struct {
    long fd;
    char *buf;
    int len;
    int err;
} wr_t;

static void wr_flush(wr_t *w) {
    if (w->err || w->len <= 0) { w->len = 0; return; }
    int off = 0;
    while (off < w->len) {
        long r = sc3(SYS_write, w->fd, (long)(w->buf + off), (long)(w->len - off));
        if (r <= 0) { w->err = 1; break; }
        off += (int)r;
    }
    w->len = 0;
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

static void write_status(const char *msg) {
    long fd = sc3(SYS_open, (long)OUT_STATUS, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    long n = 0;
    while (msg[n]) n++;
    (void)sc3(SYS_write, fd, (long)msg, n);
    sc1(SYS_close, fd);
}

/* Map a physical range strictly READ-ONLY (PROT_READ). Returns NULL on error. */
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

static uint32_t ts_diff_us(const ts_t *a, const ts_t *b) {
    uint32_t ds = b->tv_sec - a->tv_sec;
    int32_t dn = (int32_t)b->tv_nsec - (int32_t)a->tv_nsec;
    if (dn < 0) { ds--; dn += 1000000000; }
    return ds * 1000000u + (uint32_t)dn / 1000u;
}

void _start(void) {
    (void)sc2(SYS_mkdir, (long)OUT_DIR, 0700);

    /* 0. Fail-closed address placeholder guard */
    if (CFG_GYRO_STRUCT_PA == 0u || CFG_IBIS_AXIS_BASE_PA == 0u) {
        write_status("ERR=UNSCANNED_GUARD\n");
        sc1(SYS_exit, 10);
    }

    /* 1. Pin to CPU 3 (zero av-cam IRQs) */
    uint32_t cpu_mask = (1u << 3);
    (void)sc3(SYS_sched_setaffinity, 0, sizeof(cpu_mask), (long)&cpu_mask);

    /* 2. Open /dev/mem strictly O_RDONLY */
    long mem_fd = sc3(SYS_open, (long)"/dev/mem", O_RDONLY, 0);
    if (mem_fd < 0) {
        write_status("ERR=OPEN_DEVMEM\n");
        sc1(SYS_exit, 11);
    }

    /* 3. Verify ORIL fingerprint at AVCAM_PA before reading any sensor address */
    uint32_t oril_map = 0u, oril_len = 0u;
    const volatile uint8_t *oril = map_phys_ro(mem_fd, AVCAM_PA, 0x100u, &oril_map, &oril_len);
    if (!oril) {
        sc1(SYS_close, mem_fd);
        write_status("ERR=MMAP_ORIL\n");
        sc1(SYS_exit, 12);
    }
    uint32_t magic = rd_u32_v(oril + 0x04u);
    uint32_t d_va  = rd_u32_v(oril + 0xB8u);
    uint32_t d_sz  = rd_u32_v(oril + 0xBCu);
    sc2(SYS_munmap, (long)oril_map, (long)oril_len);

    if (magic != ORIL_MAGIC || d_va != CFG_EXPECT_ORIL_DATA_VA || d_sz != CFG_EXPECT_ORIL_DATA_SZ) {
        sc1(SYS_close, mem_fd);
        write_status("ERR=ORIL_MISMATCH\n");
        sc1(SYS_exit, 13);
    }

    /* 4. Map sensor structs strictly PROT_READ */
    uint32_t gyro_map = 0u, gyro_len = 0u;
    const volatile uint8_t *gyro = map_phys_ro(mem_fd, CFG_GYRO_STRUCT_PA, 0x100u, &gyro_map, &gyro_len);
    uint32_t ibis_map = 0u, ibis_len = 0u;
    const volatile uint8_t *ibis = map_phys_ro(mem_fd, CFG_IBIS_AXIS_BASE_PA, IBIS_AXIS_STRIDE * 2u, &ibis_map, &ibis_len);
    uint32_t seq_map = 0u, seq_len = 0u;
    const volatile uint8_t *seq = (const volatile uint8_t *)0;
    if (CFG_SEQ_CTX_PA != 0u) {
        seq = map_phys_ro(mem_fd, CFG_SEQ_CTX_PA, 0x800u, &seq_map, &seq_len);
    }
    if (!gyro || !ibis) {
        if (gyro) sc2(SYS_munmap, (long)gyro_map, (long)gyro_len);
        if (ibis) sc2(SYS_munmap, (long)ibis_map, (long)ibis_len);
        if (seq)  sc2(SYS_munmap, (long)seq_map,  (long)seq_len);
        sc1(SYS_close, mem_fd);
        write_status("ERR=MMAP_SENSORS\n");
        sc1(SYS_exit, 14);
    }

    /* 5. Allocate 4 MiB RAM ring buffer + 8 KiB formatting buffer */
    long ring_mem = sc6(SYS_mmap2, 0, RING_BYTES, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long fmt_mem  = sc6(SYS_mmap2, 0, FMT_BUF_SZ, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)ring_mem >= 0xfffff000UL || (unsigned long)fmt_mem >= 0xfffff000UL) {
        write_status("ERR=MMAP_RING\n");
        sc1(SYS_exit, 15);
    }
    sample_t *ring = (sample_t *)ring_mem;
    char *fmt_buf = (char *)fmt_mem;

    /* 6. Read factory 3x3 gyro orientation matrix once (+0xBD..+0xC5) */
    int8_t m[9];
    for (int i = 0; i < 9; i++) m[i] = (int8_t)gyro[0xBDu + (uint32_t)i];

    /* 7. Passive capture loop (zero disk/SD I/O during loop!) */
    uint32_t max_n = CFG_MAX_SAMPLES;
    if (max_n > RING_CAP) max_n = RING_CAP;

    ts_t t0 = {0, 0}, tnow = {0, 0};
    ts_t req = {0, CFG_SAMPLE_PERIOD_NS};
    (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t0);

    uint32_t count = 0u;
    while (count < max_n) {
        if (count > 0u && (count & 15u) == 0u) {
            if (sc2(SYS_access, (long)STOP_FLAG_PATH, 0) == 0) break;
        }
        (void)sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&tnow);

        /* Raw 16-bit big-endian gyro (exact match to api_get_gyro_act_sens_rsrc) */
        int16_t rx = (int16_t)(((uint16_t)gyro[0x92u] << 8) | (uint16_t)gyro[0x91u]);
        int16_t ry = (int16_t)(((uint16_t)gyro[0x94u] << 8) | (uint16_t)gyro[0x93u]);
        int16_t rz = (int16_t)(((uint16_t)gyro[0x96u] << 8) | (uint16_t)gyro[0x95u]);

        int32_t gx = (int32_t)m[0] * rx + (int32_t)m[1] * ry + (int32_t)m[2] * rz;
        int32_t gy = (int32_t)m[3] * rx + (int32_t)m[4] * ry + (int32_t)m[5] * rz;
        int32_t gz = (int32_t)m[6] * rx + (int32_t)m[7] * ry + (int32_t)m[8] * rz;

        /* Live IBIS Hall_AD_0 / Hall_AD_1 from ring buffer (+0x2A0 idx, +0x194 + idx*4) */
        const volatile uint8_t *ax0 = ibis;
        const volatile uint8_t *ax1 = ibis + IBIS_AXIS_STRIDE;
        uint16_t idx0 = rd_u16_v(ax0 + 0x2A0u);
        uint16_t idx1 = rd_u16_v(ax1 + 0x2A0u);
        int32_t h0 = (idx0 < IBIS_RING_MAX_IDX) ? (int32_t)rd_u32_v(ax0 + 0x194u + (uint32_t)idx0 * 4u) : 0;
        int32_t h1 = (idx1 < IBIS_RING_MAX_IDX) ? (int32_t)rd_u32_v(ax1 + 0x194u + (uint32_t)idx1 * 4u) : 0;

        uint16_t flags = 0u;
        if (seq) {
            uint32_t ss_on = rd_u32_v(seq + 0x788u) ? 1u : 0u;
            uint16_t flen  = rd_u16_v(seq + 0x790u);
            flags = (uint16_t)(ss_on | ((flen & 0x7FFFu) << 1));
        }

        sample_t *s = &ring[count++];
        s->dt_us = ts_diff_us(&t0, &tnow);
        s->gx    = (int16_t)gx;
        s->gy    = (int16_t)gy;
        s->gz    = (int16_t)gz;
        s->flags = flags;
        s->hall0 = h0;
        s->hall1 = h1;

        if (count < max_n) {
            (void)sc2(SYS_nanosleep, (long)&req, 0);
        }
    }

    /* Unmap /dev/mem immediately before flushing files */
    sc2(SYS_munmap, (long)gyro_map, (long)gyro_len);
    sc2(SYS_munmap, (long)ibis_map, (long)ibis_len);
    if (seq) sc2(SYS_munmap, (long)seq_map, (long)seq_len);
    sc1(SYS_close, mem_fd);

    /* 8. Flush Gyroflow v1.3 .gcsv */
    int gcsv_err = 0;
    {
        long fd = sc3(SYS_open, (long)OUT_GCSV, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (fd < 0) {
            gcsv_err = 1;
        } else {
            wr_t w = {fd, fmt_buf, 0, 0};
            wr_str(&w, "GYROFLOW IMU LOG\n");
            wr_str(&w, "version,1.3\n");
            wr_str(&w, "id,ILCE-6600\n");
            wr_str(&w, "orientation,XYZ\n");
            wr_str(&w, "tscale,0.000001\n");
            wr_str(&w, "gscale,0.001065264\n");
            wr_str(&w, "t,gx,gy,gz\n");
            for (uint32_t i = 0; i < count; i++) {
                wr_u32(&w, ring[i].dt_us); wr_ch(&w, ',');
                wr_i32(&w, ring[i].gx);    wr_ch(&w, ',');
                wr_i32(&w, ring[i].gy);    wr_ch(&w, ',');
                wr_i32(&w, ring[i].gz);    wr_ch(&w, '\n');
            }
            wr_flush(&w);
            gcsv_err = w.err;
            sc1(SYS_close, fd);
        }
    }

    /* 9. Flush companion IBIS Hall-effect + SteadyShot CSV */
    int hall_err = 0;
    {
        long fd = sc3(SYS_open, (long)OUT_HALL, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (fd < 0) {
            hall_err = 1;
        } else {
            wr_t w = {fd, fmt_buf, 0, 0};
            wr_str(&w, "t_us,gx,gy,gz,hall_x,hall_y,ss_on,flen_mm\n");
            for (uint32_t i = 0; i < count; i++) {
                wr_u32(&w, ring[i].dt_us);                 wr_ch(&w, ',');
                wr_i32(&w, ring[i].gx);                    wr_ch(&w, ',');
                wr_i32(&w, ring[i].gy);                    wr_ch(&w, ',');
                wr_i32(&w, ring[i].gz);                    wr_ch(&w, ',');
                wr_i32(&w, ring[i].hall0);                 wr_ch(&w, ',');
                wr_i32(&w, ring[i].hall1);                 wr_ch(&w, ',');
                wr_u32(&w, (uint32_t)(ring[i].flags & 1u)); wr_ch(&w, ',');
                wr_u32(&w, (uint32_t)(ring[i].flags >> 1)); wr_ch(&w, '\n');
            }
            wr_flush(&w);
            hall_err = w.err;
            sc1(SYS_close, fd);
        }
    }

    /* 10. Write status summary */
    {
        long fd = sc3(SYS_open, (long)OUT_STATUS, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            wr_t w = {fd, fmt_buf, 0, 0};
            wr_str(&w, (gcsv_err || hall_err) ? "ERR=FLUSH\n" : "OK\n");
            wr_str(&w, "SAMPLES="); wr_u32(&w, count); wr_ch(&w, '\n');
            wr_str(&w, "MATRIX=");
            for (int i = 0; i < 9; i++) {
                if (i) wr_ch(&w, ',');
                wr_i32(&w, m[i]);
            }
            wr_ch(&w, '\n');
            wr_flush(&w);
            sc1(SYS_close, fd);
        }
    }

    sc2(SYS_munmap, ring_mem, RING_BYTES);
    sc2(SYS_munmap, fmt_mem, FMT_BUF_SZ);
    sc1(SYS_exit, (gcsv_err || hall_err) ? 20 : 0);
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


def compile_elf(c_path: Path, out_path: Path, extra_defs: list[str]) -> dict:
    run([
        str(ZIG), "cc",
        "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-tree-vectorize",
        "-nostdlib", "-static",
        "-Wall", "-Wextra", "-Werror",
        "-Wl,-e,_start,-z,noexecstack,--build-id=none,-z,max-page-size=4096",
        "-s",
        *extra_defs,
        str(c_path),
        "-o", str(out_path),
    ])
    raw = out_path.read_bytes()
    for bad in (b"/setting", b"/etc", b"/mnt", b"execve", b"ptrace"):
        assert bad not in raw, f"FORBIDDEN string {bad!r} in {out_path.name}"

    with out_path.open("rb") as f:
        elf = ELFFile(f)
        hdr = elf.header
        assert hdr["e_type"] == "ET_EXEC" and hdr["e_machine"] == "EM_ARM"
        text = elf.get_section_by_name(".text")
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.skipdata = True
        neon_hits = sum(
            1 for ins in md.disasm(text.data(), text["sh_addr"])
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str)
        )
        assert neon_hits == 0, f"NEON hits in {out_path.name}: {neon_hits}"
    return {
        "path": str(out_path),
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "neon_hits": neon_hits,
    }


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "gyro_logger_a6600.c"
    c_path.write_text(LOGGER_C, encoding="ascii", newline="\n")

    # 1. Production 38114_05.2021081001 guarded build (placeholder 0x0 addresses -> fail-closed until live scan)
    prod_elf = OUT / "gyro_logger_a6600_20210810_GUARDED.elf"
    prod_info = compile_elf(c_path, prod_elf, [])

    # 2. Unicorn offline unit-test build (July 2020 ground-truth addresses, 12 samples — NEVER for live 20210810 camera)
    test_elf = OUT / "gyro_logger_a6600_unicorn_test.elf"
    test_info = compile_elf(c_path, test_elf, [
        "-DCFG_EXPECT_ORIL_DATA_VA=0x644F7A00u",
        "-DCFG_EXPECT_ORIL_DATA_SZ=0x000CF70Cu",
        "-DCFG_GYRO_STRUCT_PA=0x043C28C4u",
        "-DCFG_IBIS_AXIS_BASE_PA=0x040F4948u",
        "-DCFG_SEQ_CTX_PA=0x0442AB54u",
        "-DCFG_MAX_SAMPLES=12u",
    ])

    manifest = {
        "target": "ILCE-6600",
        "purpose": "phase1_passive_cpu3_gyro_hall_logger_proto",
        "source": str(c_path),
        "guarded_20210810_build": prod_info,
        "unicorn_test_build": test_info,
        "safety": {
            "devmem_mode": "O_RDONLY + PROT_READ ONLY",
            "cpu_affinity": "CPU 3 (mask 0x08)",
            "avcam_hooks": 0,
            "sd_writes_during_capture": 0,
        },
    }
    (OUT / "gyro_logger_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
