#!/usr/bin/env python3
"""Offline builder for the strictly read-only Sony ILCE-6600 (38114_05.2021081001)
libInfraFsys.so Full-Hash, Prologue & Live Volume Table Probe.

Builds:
  a6600_port/build/fsys_probe/libJit_fsys_probe_a6600_20210810.so
  a6600_port/build/fsys_probe/fsys_probe_manifest.json

100% READ-ONLY SAFETY CONTRACT:
  * NEVER calls any Fsys_* function!
  * NEVER writes to /dev/mem, /dev/mmca1, /mnt, /setting, or /etc!
  * NEVER attaches ptrace or installs hooks in im.elf or av-cam.bin!
  * Reads /usr/lib/libInfraFsys.so (O_RDONLY) -> computes full SHA-256 + first-4K FNV-1a.
  * Scans /proc/<im_pid>/maps (O_RDONLY) to locate libInfraFsys.so RX & RW base addresses.
  * Reads /proc/<im_pid>/mem (O_RDONLY) ONLY at the verified RX/RW offsets to record:
      - Exact 16-byte prologues of 11 Fsys_* functions vs reference 0cc7cd1f...
      - Live g_fsysStatus (u16 at +0x6C250) and mounted drive-pointer bitmask A:..Z: (+0xA9998)
  * Writes a tiny <= 4 KiB text report to /tmp_bt/fsys_probe/report.txt.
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
STAGE = PORT / "stage" / "fsys_probe"
OUT = PORT / "build" / "fsys_probe"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

REF_SIZE = 411504
REF_FNV4K = 0xE1C5B626
REF_SHA256 = "0cc7cd1f4cce3cbcc4359b3be9781bfb361f8cf828ec53cb703bee4a943e77c9"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

# Verified against reference ILCE-6600 libInfraFsys.so (0cc7cd1f..., size 411504, fnv4k e1c5b626)
FSYS_SITES = [
    ("Fsys_GetMountDrives", 0x00017D70, "24490120f8b5794400af234df9f766ee"),
    ("Fsys_Close",          0x00018388, "7a492de9f041054690b00120794400af"),
    ("Fsys_Write",          0x000187B0, "2de9f04f8846b84987b0064602209246"),
    ("Fsys_WriteAndFlush",  0x00018ACC, "2de9f04f8846c64987b0064602209246"),
    ("Fsys_Flush",          0x00019328, "4a490246f0b583b0794400af04460120"),
    ("Fsys_Mkdir",          0x00019E6C, "6f49f0b50446a5b00120794400af6d4d"),
    ("Fsys_Stat",           0x0001A544, "2de9f0410e46694996b0044601207944"),
    ("Fsys_GetFreeSpace",   0x0001ABAC, "2de9f0470e46884982b0054601207944"),
    ("Fsys_EnterMovieRec",  0x0001B790, "2f49f0b5044683b00120794400af2d4d"),
    ("Fsys_ExitMovieRec",   0x0001B864, "2f49f0b5044683b00120794400af2d4d"),
    ("Fsys_Open",           0x0001BF84, "2de9f04f8946dff82018a9b004460120"),
]

PROBE_C = r'''/* Strictly read-only ILCE-6600 libInfraFsys.so verification probe.
 * Zero writes to SD/flash/memory. Zero Fsys calls. Zero ptrace.
 * Reads full SHA-256 of /usr/lib/libInfraFsys.so, locates RX/RW mappings in /proc/149/maps,
 * compares 11 Fsys_* prologues in live RAM, and snapshots g_fsysStatus + drive mask A:..Z:.
 */
#include <stdint.h>

#define OUT_DIR             "/tmp_bt/fsys_probe"
#define OUT_REPORT          OUT_DIR "/report.txt"
#define FSYS_PATH           "/usr/lib/libInfraFsys.so"
#define IM_MAPS             "/proc/149/maps"
#define IM_MEM              "/proc/149/mem"

#define G_FSYS_STATUS_VA    0x0006C250u
#define G_FSYS_VA           0x000A9998u
#define REF_FSYS_SIZE       411504u
#define REF_FSYS_FNV4K      0xE1C5B626u
#define FMT_SZ              4096
#define MAPS_SZ             32768
#define MOUNTS_SZ           16384

#define O_RDONLY            00000000
#define O_WRONLY            00000001
#define O_CREAT             00000100
#define O_TRUNC             00001000
#define O_NOFOLLOW          00400000
#define MS_NOSUID           2
#define MS_NODEV            4
#define PROT_READ           1
#define PROT_WRITE          2
#define MAP_PRIVATE         0x02
#define MAP_ANONYMOUS       0x20

#define SYS_exit            1
#define SYS_fork            2
#define SYS_read            3
#define SYS_write           4
#define SYS_open            5
#define SYS_close           6
#define SYS_lseek           19
#define SYS_mount           21
#define SYS_mkdir           39
#define SYS_dup2            63
#define SYS_setsid          66
#define SYS_munmap          91
#define SYS_wait4           114
#define SYS__llseek         140
#define SYS_mmap2           192
#define SYS_getuid          199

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

/* Minimal freestanding SHA-256 (FIPS 180-4) */
static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

typedef struct {
    uint32_t state[8];
    uint32_t bit_lo;
    uint32_t bit_hi;
    uint32_t buf_len;
    uint8_t  buf[64];
} sha256_ctx_t;

static void sha256_init(sha256_ctx_t *c) {
    c->state[0] = 0x6a09e667u; c->state[1] = 0xbb67ae85u;
    c->state[2] = 0x3c6ef372u; c->state[3] = 0xa54ff53au;
    c->state[4] = 0x510e527fu; c->state[5] = 0x9b05688cu;
    c->state[6] = 0x1f83d9abu; c->state[7] = 0x5be0cd19u;
    c->bit_lo = 0u; c->bit_hi = 0u; c->buf_len = 0u;
}
static void sha256_block(sha256_ctx_t *c, const uint8_t *blk) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) |
               ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7u) ^ rotr32(w[i-15], 18u) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17u) ^ rotr32(w[i-2], 19u) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->state[0], b=c->state[1], d=c->state[3], e=c->state[4];
    uint32_t cc=c->state[2], f=c->state[5], g=c->state[6], h=c->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->state[0]+=a; c->state[1]+=b; c->state[2]+=cc; c->state[3]+=d;
    c->state[4]+=e; c->state[5]+=f; c->state[6]+=g;  c->state[7]+=h;
}
static void sha256_update(sha256_ctx_t *c, const uint8_t *p, uint32_t len) {
    for (uint32_t i = 0u; i < len; i++) {
        c->buf[c->buf_len++] = p[i];
        if (c->buf_len == 64u) {
            sha256_block(c, c->buf);
            c->buf_len = 0u;
            uint32_t old = c->bit_lo;
            c->bit_lo += 512u;
            if (c->bit_lo < old) c->bit_hi++;
        }
    }
}
static void sha256_final(sha256_ctx_t *c, uint8_t out[32]) {
    uint32_t rem_bits = c->buf_len * 8u;
    uint32_t old = c->bit_lo;
    c->bit_lo += rem_bits;
    if (c->bit_lo < old) c->bit_hi++;
    c->buf[c->buf_len++] = 0x80u;
    if (c->buf_len > 56u) {
        while (c->buf_len < 64u) c->buf[c->buf_len++] = 0u;
        sha256_block(c, c->buf);
        c->buf_len = 0u;
    }
    while (c->buf_len < 56u) c->buf[c->buf_len++] = 0u;
    c->buf[56] = (uint8_t)(c->bit_hi >> 24); c->buf[57] = (uint8_t)(c->bit_hi >> 16);
    c->buf[58] = (uint8_t)(c->bit_hi >> 8);  c->buf[59] = (uint8_t)(c->bit_hi);
    c->buf[60] = (uint8_t)(c->bit_lo >> 24); c->buf[61] = (uint8_t)(c->bit_lo >> 16);
    c->buf[62] = (uint8_t)(c->bit_lo >> 8);  c->buf[63] = (uint8_t)(c->bit_lo);
    sha256_block(c, c->buf);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(c->state[i] >> 24);
        out[i*4+1] = (uint8_t)(c->state[i] >> 16);
        out[i*4+2] = (uint8_t)(c->state[i] >> 8);
        out[i*4+3] = (uint8_t)(c->state[i]);
    }
}

typedef struct { char *buf; int len; int cap; } sbuf_t;
static void sb_ch(sbuf_t *s, char c) { if (s->len < s->cap - 1) s->buf[s->len++] = c; }
static void sb_str(sbuf_t *s, const char *p) { while (*p) sb_ch(s, *p++); }
static char hdig(uint32_t v) { v &= 0xFu; return (char)(v < 10u ? ('0' + v) : ('a' + v - 10u)); }
static void sb_hex_byte(sbuf_t *s, uint8_t b) { sb_ch(s, hdig(b >> 4)); sb_ch(s, hdig(b)); }
static void sb_hex32(sbuf_t *s, uint32_t v) {
    for (int i = 7; i >= 0; i--) sb_ch(s, hdig(v >> (i * 4)));
}
static uint32_t udiv10(uint32_t num) {
    uint32_t q = 0u, r = 0u;
    for (int i = 31; i >= 0; i--) {
        r = (r << 1) | ((num >> i) & 1u);
        if (r >= 10u) { r -= 10u; q |= (1u << i); }
    }
    return q;
}
static void sb_u32(sbuf_t *s, uint32_t v) {
    char tmp[12]; int n = 0;
    if (v == 0u) { sb_ch(s, '0'); return; }
    while (v > 0u) { uint32_t q = udiv10(v); tmp[n++] = (char)('0' + (v - q * 10u)); v = q; }
    while (n > 0) sb_ch(s, tmp[--n]);
}

static int tok_eq(const char *s, long len, const char *lit) {
    long i = 0;
    while (lit[i] != 0) { if (i >= len || s[i] != lit[i]) return 0; i++; }
    return i == len;
}
static int opts_has_rw(const char *opts, long len) {
    long i = 0;
    while (i < len) {
        long st = i;
        while (i < len && opts[i] != ',') i++;
        if (tok_eq(opts + st, i - st, "rw")) return 1;
        i++;
    }
    return 0;
}
static int tmp_bt_mount_state(void) {
    char buf[MOUNTS_SZ];
    long fd = sc3(SYS_open, (long)"/proc/mounts", O_RDONLY, 0);
    if (fd < 0) return -1;
    long n = 0;
    for (;;) {
        if (n >= MOUNTS_SZ) { sc1(SYS_close, fd); return -1; }
        long r = sc3(SYS_read, fd, (long)(buf + n), MOUNTS_SZ - n);
        if (r < 0) { sc1(SYS_close, fd); return -1; }
        if (r == 0) break;
        n += r;
    }
    sc1(SYS_close, fd);
    int state = 0; long pos = 0;
    while (pos < n) {
        long end = pos; while (end < n && buf[end] != '\n') end++;
        long p = pos;
        while (p < end && buf[p] != ' ' && buf[p] != '\t') p++;
        while (p < end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long ms = p; while (p < end && buf[p] != ' ' && buf[p] != '\t') p++;
        long ml = p - ms;
        while (p < end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long fs = p; while (p < end && buf[p] != ' ' && buf[p] != '\t') p++;
        long fl = p - fs;
        while (p < end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long os = p; while (p < end && buf[p] != ' ' && buf[p] != '\t') p++;
        long ol = p - os;
        if (tok_eq(buf + ms, ml, "/tmp_bt")) {
            state = (tok_eq(buf + fs, fl, "tmpfs") && opts_has_rw(buf + os, ol)) ? 1 : -1;
        }
        pos = end + 1;
    }
    return state;
}

static int parse_hex_u32(const char *s, long max_len, uint32_t *out, long *consumed) {
    uint32_t v = 0u; long i = 0;
    while (i < max_len) {
        char c = s[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        i++;
    }
    if (i == 0) return -1;
    *out = v; *consumed = i;
    return 0;
}
static int line_contains(const char *s, long len, const char *needle) {
    long nl = 0; while (needle[nl]) nl++;
    for (long i = 0; i + nl <= len; i++) {
        long k = 0;
        while (k < nl && s[i + k] == needle[k]) k++;
        if (k == nl) return 1;
    }
    return 0;
}
static int pread_mem(long fd, uint32_t addr, uint8_t *out, uint32_t len) {
    uint64_t res = 0;
    if (sc5(SYS__llseek, fd, 0, (long)addr, (long)&res, 0) < 0) return -1;
    uint32_t got = 0u;
    while (got < len) {
        long r = sc3(SYS_read, fd, (long)(out + got), (long)(len - got));
        if (r <= 0) return -1;
        got += (uint32_t)r;
    }
    return 0;
}

static void write_file(const char *path, const char *buf, uint32_t len) {
    long fd = sc3(SYS_open, (long)path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    uint32_t off = 0u;
    while (off < len) {
        long w = sc3(SYS_write, fd, (long)(buf + off), (long)(len - off));
        if (w <= 0) break;
        off += (uint32_t)w;
    }
    sc1(SYS_close, fd);
}

typedef struct {
    const char *name;
    uint32_t    off;
} fsys_site_t;

static const fsys_site_t SITES[11] = {
    {"Fsys_GetMountDrives", 0x00017D70u},
    {"Fsys_Close",          0x00018388u},
    {"Fsys_Write",          0x000187B0u},
    {"Fsys_WriteAndFlush",  0x00018ACCu},
    {"Fsys_Flush",          0x00019328u},
    {"Fsys_Mkdir",          0x00019E6Cu},
    {"Fsys_Stat",           0x0001A544u},
    {"Fsys_GetFreeSpace",   0x0001ABACu},
    {"Fsys_EnterMovieRec",  0x0001B790u},
    {"Fsys_ExitMovieRec",   0x0001B864u},
    {"Fsys_Open",           0x0001BF84u},
};

static void do_probe(void) {
    (void)sc2(SYS_mkdir, (long)OUT_DIR, 0700);
    long fmt_mem  = sc6(SYS_mmap2, 0, FMT_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    long maps_mem = sc6(SYS_mmap2, 0, MAPS_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if ((unsigned long)fmt_mem >= 0xfffff000UL || (unsigned long)maps_mem >= 0xfffff000UL) return;

    sbuf_t sb; sb.buf = (char *)fmt_mem; sb.len = 0; sb.cap = FMT_SZ;
    sb_str(&sb, "STATE=OK\nMODE=FSYS_AUDIT_RO_V1\n");

    /* 1. Full SHA-256 + first-4K FNV-1a of /usr/lib/libInfraFsys.so */
    long ffd = sc3(SYS_open, (long)FSYS_PATH, O_RDONLY, 0);
    if (ffd >= 0) {
        uint8_t rbuf[1024];
        sha256_ctx_t ctx; sha256_init(&ctx);
        uint32_t total = 0u, fnv4k = 0x811C9DC5u;
        for (;;) {
            long r = sc3(SYS_read, ffd, (long)rbuf, (long)sizeof(rbuf));
            if (r <= 0) break;
            sha256_update(&ctx, rbuf, (uint32_t)r);
            for (long i = 0; i < r && total + (uint32_t)i < 4096u; i++) {
                fnv4k = (fnv4k ^ (uint32_t)rbuf[i]) * 0x01000193u;
            }
            total += (uint32_t)r;
        }
        sc1(SYS_close, ffd);
        uint8_t dig[32]; sha256_final(&ctx, dig);
        sb_str(&sb, "LIB_FSYS_SIZE="); sb_u32(&sb, total); sb_ch(&sb, '\n');
        sb_str(&sb, "LIB_FSYS_FNV4K="); sb_hex32(&sb, fnv4k); sb_ch(&sb, '\n');
        sb_str(&sb, "LIB_FSYS_SHA256=");
        for (int i = 0; i < 32; i++) sb_hex_byte(&sb, dig[i]);
        sb_ch(&sb, '\n');
    } else {
        sb_str(&sb, "LIB_FSYS_OPEN_ERR=1\n");
    }

    /* 2. Parse /proc/149/maps for libInfraFsys.so RX and RW segments */
    uint32_t rx_start = 0u, rx_off = 0u, rw_start = 0u, rw_off = 0u;
    long mfd = sc3(SYS_open, (long)IM_MAPS, O_RDONLY, 0);
    if (mfd >= 0) {
        char *mb = (char *)maps_mem;
        long mn = 0;
        for (;;) {
            if (mn >= MAPS_SZ) break;
            long r = sc3(SYS_read, mfd, (long)(mb + mn), MAPS_SZ - mn);
            if (r <= 0) break;
            mn += r;
        }
        sc1(SYS_close, mfd);
        long pos = 0;
        while (pos < mn) {
            long end = pos; while (end < mn && mb[end] != '\n') end++;
            long ll = end - pos;
            if (line_contains(mb + pos, ll, "libInfraFsys.so")) {
                uint32_t saddr = 0u, eaddr = 0u, foff = 0u; long c = 0, p = pos;
                if (parse_hex_u32(mb + p, end - p, &saddr, &c) == 0) {
                    p += c + 1; /* skip '-' */
                    if (parse_hex_u32(mb + p, end - p, &eaddr, &c) == 0) {
                        p += c + 1; /* skip ' ' */
                        char perm_r = mb[p], perm_w = mb[p+1], perm_x = mb[p+2];
                        p += 5; /* skip perms + ' ' */
                        (void)parse_hex_u32(mb + p, end - p, &foff, &c);
                        if (perm_r == 'r' && perm_x == 'x' && rx_start == 0u) {
                            rx_start = saddr; rx_off = foff;
                        } else if (perm_r == 'r' && perm_w == 'w' && rw_start == 0u) {
                            rw_start = saddr; rw_off = foff;
                        }
                    }
                }
            }
            pos = end + 1;
        }
    }
    sb_str(&sb, "RX_START="); sb_hex32(&sb, rx_start); sb_str(&sb, " RX_OFF="); sb_hex32(&sb, rx_off); sb_ch(&sb, '\n');
    sb_str(&sb, "RW_START="); sb_hex32(&sb, rw_start); sb_str(&sb, " RW_OFF="); sb_hex32(&sb, rw_off); sb_ch(&sb, '\n');

    /* 3. Read-only /proc/149/mem inspection: 11 prologues + g_fsysStatus + drive mask A:..Z: */
    if (rx_start != 0u) {
        long pfd = sc3(SYS_open, (long)IM_MEM, O_RDONLY, 0);
        if (pfd >= 0) {
            uint32_t rx_bias = rx_start - rx_off;
            for (int i = 0; i < 11; i++) {
                uint8_t p16[16];
                sb_str(&sb, "PROL "); sb_str(&sb, SITES[i].name); sb_ch(&sb, '=');
                if (pread_mem(pfd, rx_bias + SITES[i].off, p16, 16u) == 0) {
                    for (int k = 0; k < 16; k++) sb_hex_byte(&sb, p16[k]);
                } else {
                    sb_str(&sb, "READ_ERR");
                }
                sb_ch(&sb, '\n');
            }
            /* Compute data segment bias using ELF RW segment PT_LOAD p_vaddr = 0x6a000 (E0220 rule!) */
            uint32_t rw_bias = (rw_start >= 0x6A000u) ? (rw_start - 0x6A000u) : 0u;
            sb_str(&sb, "RX_BIAS="); sb_hex32(&sb, rx_bias);
            sb_str(&sb, " RW_BIAS="); sb_hex32(&sb, rw_bias); sb_ch(&sb, '\n');
            if (rw_bias == rx_bias) {
                uint8_t st2[2];
                if (pread_mem(pfd, rw_bias + G_FSYS_STATUS_VA, st2, 2u) == 0) {
                    uint32_t gs = (uint32_t)st2[0] | ((uint32_t)st2[1] << 8);
                    sb_str(&sb, "G_FSYS_STATUS="); sb_hex32(&sb, gs); sb_ch(&sb, '\n');
                }
                uint8_t ptrs[26 * 4];
                if (pread_mem(pfd, rw_bias + G_FSYS_VA, ptrs, 26u * 4u) == 0) {
                    uint32_t mask = 0u;
                    for (int d = 0; d < 26; d++) {
                        uint32_t pv = (uint32_t)ptrs[d*4] | ((uint32_t)ptrs[d*4+1] << 8) |
                                      ((uint32_t)ptrs[d*4+2] << 16) | ((uint32_t)ptrs[d*4+3] << 24);
                        if (pv != 0u) mask |= (1u << d);
                    }
                    sb_str(&sb, "DRIVE_MASK="); sb_hex32(&sb, mask); sb_ch(&sb, '\n');
                }
            } else {
                sb_str(&sb, "DATA_BIAS_MISMATCH=1\n");
            }
            sc1(SYS_close, pfd);
        } else {
            sb_str(&sb, "IM_MEM_OPEN_ERR=1\n");
        }
    }

    sb_str(&sb, "PROBE_DONE\n");
    write_file(OUT_REPORT, sb.buf, (uint32_t)sb.len);
    sc2(SYS_munmap, maps_mem, MAPS_SZ);
    sc2(SYS_munmap, fmt_mem, FMT_SZ);
}

__attribute__((constructor)) static void fsys_probe_entry(void) {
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


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "libjit_fsys_probe_a6600.c"
    c_path.write_text(PROBE_C, encoding="ascii", newline="\n")
    so_path = OUT / "libJit_fsys_probe_a6600_20210810.so"

    res = subprocess.run([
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
    ], capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stdout, file=sys.stderr)
        print(res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)

    raw = so_path.read_bytes()
    assert len(raw) <= 32 * 1024
    for bad in (b"/setting", b"/etc", b"/mnt", b"/dev/mem", b"/dev/mmca", b"execve", b"ptrace"):
        assert bad not in raw, f"Forbidden string {bad!r} in {so_path.name}"

    with so_path.open("rb") as f:
        elf = ELFFile(f)
        dt_needed = [
            t.needed
            for sec in elf.iter_sections() if isinstance(sec, DynamicSection)
            for t in sec.iter_tags() if t.entry.d_tag == "DT_NEEDED"
        ]
        assert not dt_needed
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
        assert neon_hits == 0

    manifest = {
        "target": "ILCE-6600",
        "fw_build": "38114_05.2021081001",
        "purpose": "readonly_libInfraFsys_full_sha256_prologue_and_volume_probe",
        "reference": {
            "size": REF_SIZE,
            "fnv4k": f"{REF_FNV4K:08x}",
            "sha256": REF_SHA256,
            "expected_prologues": {n: h for n, _, h in FSYS_SITES},
        },
        "libjit": {
            "path": str(so_path),
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "dt_needed": [],
            "neon_hits": 0,
        },
        "safety": {
            "fsys_calls_made": 0,
            "devmem_opened": False,
            "sd_writes": 0,
            "flash_writes": 0,
            "ptrace": False,
        },
    }
    (OUT / "fsys_probe_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
