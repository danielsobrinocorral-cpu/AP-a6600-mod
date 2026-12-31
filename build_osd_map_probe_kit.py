#!/usr/bin/env python3
"""Offline builder for the strictly read-only Sony ILCE-6600 (38114_05.2021081001)
Live-View / Menu / Movie-REC / EVF Display-Surface (/proc/<im_pid>/maps) Probe.

Builds:
  a6600_port/build/osd_probe/libJit_osd_probe_a6600_20210810.so
  a6600_port/build/osd_probe/libJit_osd_probe_a6600_unicorn_test.so
  a6600_port/build/osd_probe/osd_probe_manifest.json

100% READ-ONLY SAFETY CONTRACT:
  * ZERO pixel writes! ZERO writes to any /dev/stream or display buffer!
  * ZERO Fsys calls! ZERO SD writes! ZERO flash writes! ZERO ptrace! ZERO hooks!
  * /dev/mem opened strictly O_RDONLY + PROT_READ ONLY (for ORIL lock + IMG_REC_FLAG).
  * Dynamically locates im.elf PID via /proc/<pid>/comm (never hardcodes PID).
  * Polls /proc/<im_pid>/maps every 500 ms, filters ONLY display-related mappings
    (/dev/stream, /dev/mem, /dev/fb), hashes the filtered snapshot, and appends a
    timestamped block to /tmp_bt/osd_probe/report.txt ONLY when mappings or REC state change!
  * Strictly caps report.txt to <= 11 KiB (single-chunk safe USB pull) and exits cleanly
    on /tmp_bt/osd_probe/stop.flag or 120 s timeout.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "osd_probe"
OUT = PORT / "build" / "osd_probe"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

OSD_PROBE_C = r'''/* Strictly read-only ILCE-6600 (38114_05.2021081001) OSD /dev/stream Map Watcher.
 * ZERO display writes, ZERO SD/flash writes, ZERO hooks, ZERO ptrace.
 * Records every change to im.elf's /dev/stream, /dev/mem, and /dev/fb mappings across
 * USB -> Menu -> Live View -> Movie REC -> EVF into /tmp_bt/osd_probe/report.txt (<= 11 KiB).
 */
#include <stdint.h>

#define OUT_DIR               "/tmp_bt/osd_probe"
#define OUT_REPORT            OUT_DIR "/report.txt"
#define STOP_FLAG             OUT_DIR "/stop.flag"

#define AVCAM_PA              0x035C6000u
#define ORIL_MAGIC            0x4C49524Fu
#define EXPECT_ORIL_DATA_VA   0x6450E500u
#define EXPECT_ORIL_DATA_SZ   0x000D103Cu
#define IMG_REC_FLAG_PA       0x0450C492u

#ifndef CFG_POLL_MS
#define CFG_POLL_MS           500u
#endif
#ifndef CFG_MAX_TICKS
#define CFG_MAX_TICKS         240u    /* 240 * 500 ms = 120 s max runtime */
#endif
#ifndef CFG_MAX_REPORT_BYTES
#define CFG_MAX_REPORT_BYTES  11264u  /* <= 11 KiB for reliable single-chunk USB pull */
#endif

#define MAPS_BUF_SZ           65536u
#define SNAP_BUF_SZ           4096u
#define MOUNTS_SZ             16384u

#define O_RDONLY              00000000
#define O_WRONLY              00000001
#define O_CREAT               00000100
#define O_TRUNC               00001000
#define O_NOFOLLOW            00400000
#define MS_NOSUID             2
#define MS_NODEV              4
#define PROT_READ             1
#define PROT_WRITE            2
#define MAP_SHARED            0x01
#define MAP_PRIVATE           0x02
#define MAP_ANONYMOUS         0x20
#define CLOCK_MONOTONIC       1

#define SYS_exit              1
#define SYS_fork              2
#define SYS_read              3
#define SYS_write             4
#define SYS_open              5
#define SYS_close             6
#define SYS_unlink            10
#define SYS_mount             21
#define SYS_mkdir             39
#define SYS_dup2              63
#define SYS_setsid            66
#define SYS_munmap            91
#define SYS_wait4             114
#define SYS_nanosleep         162
#define SYS_mmap2             192
#define SYS_getuid            199
#define SYS_clock_gettime     263

#ifndef UNICORN_RUN_INLINE
static inline long sc0(long n) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = 0;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory", "cc");
    return r0;
}
#endif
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
#ifndef UNICORN_RUN_INLINE
static inline long sc4(long n, long a, long b, long c, long d) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3) : "memory", "cc");
    return r0;
}
#endif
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

static uint32_t u32_div10(uint32_t n) {
    return (uint32_t)(((uint64_t)n * 0xCCCCCCCDULL) >> 35);
}

static uint32_t rd32_le(const volatile uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t fnv1a_bytes(const uint8_t *p, uint32_t n) {
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < n; i++) {
        h ^= (uint32_t)p[i];
        h *= 16777619u;
    }
    return h;
}

static int tok_eq(const char *s, long len, const char *lit) {
    long i = 0;
    while (lit[i] != 0) {
        if (i >= len || s[i] != lit[i]) return 0;
        i++;
    }
    return i == len;
}

static int contains_sub(const char *s, uint32_t len, const char *sub) {
    uint32_t sl = 0;
    while (sub[sl]) sl++;
    if (sl == 0 || len < sl) return 0;
    for (uint32_t i = 0; i + sl <= len; i++) {
        uint32_t j = 0;
        while (j < sl && s[i + j] == sub[j]) j++;
        if (j == sl) return 1;
    }
    return 0;
}

static uint32_t parse_hex(const char *s, uint32_t *pos, uint32_t len) {
    uint32_t v = 0;
    while (*pos < len) {
        char c = s[*pos];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        (*pos)++;
    }
    return v;
}

typedef struct {
    char *b;
    uint32_t cap;
    uint32_t n;
} sbuf_t;

static void sb_ch(sbuf_t *s, char c) { if (s->n + 1u < s->cap) s->b[s->n++] = c; }
static void sb_str(sbuf_t *s, const char *p) { while (*p) sb_ch(s, *p++); }
static void sb_mem(sbuf_t *s, const char *p, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) sb_ch(s, p[i]);
}
static void sb_u32(sbuf_t *s, uint32_t v) {
    char t[12]; uint32_t k = 0;
    if (v == 0u) { sb_ch(s, '0'); return; }
    while (v > 0u && k < sizeof(t)) {
        uint32_t q = u32_div10(v);
        t[k++] = (char)('0' + (v - q * 10u));
        v = q;
    }
    while (k > 0u) sb_ch(s, t[--k]);
}
static void sb_hex8(sbuf_t *s, uint32_t v) {
    static const char H[17] = "0123456789abcdef";
    for (int sh = 28; sh >= 0; sh -= 4) sb_ch(s, H[(v >> (uint32_t)sh) & 0xFu]);
}

static uint32_t mono_ms(void) {
    uint32_t ts[2] = {0, 0};
    sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)ts);
    uint32_t ms_part = (uint32_t)(((uint64_t)ts[1] * 0x10624DD3ULL) >> 48);
    /* Wait: ns / 1e6 -> (ns >> 10) / 976.5625; simpler: us = (ns * 0x10624DD3ULL) >> 38; ms = (us * 0x10624DD3ULL) >> 38 */
    uint32_t us_part = (uint32_t)(((uint64_t)ts[1] * 0x10624DD3ULL) >> 38);
    ms_part = (uint32_t)(((uint64_t)us_part * 0x10624DD3ULL) >> 38);
    return ts[0] * 1000u + ms_part;
}

static void sleep_ms(uint32_t ms) {
    uint32_t ts[2];
    ts[0] = (ms >= 1000u) ? 1u : 0u;
    ts[1] = (ms >= 1000u) ? 0u : (ms * 1000000u);
    sc2(SYS_nanosleep, (long)ts, 0);
}

static int ensure_tmp_bt(char *mbuf) {
    long fd = sc3(SYS_open, (long)"/proc/mounts", O_RDONLY, 0);
    if (fd < 0) return -1;
    long n = 0;
    while (n < (long)MOUNTS_SZ - 1) {
        long r = sc3(SYS_read, fd, (long)(mbuf + n), (long)MOUNTS_SZ - 1 - n);
        if (r <= 0) break;
        n += r;
    }
    sc1(SYS_close, fd);
    int mounted = 0;
    long pos = 0;
    while (pos < n) {
        long end = pos;
        while (end < n && mbuf[end] != '\n') end++;
        long p = pos;
        while (p < end && mbuf[p] != ' ') p++;
        while (p < end && mbuf[p] == ' ') p++;
        long ms = p;
        while (p < end && mbuf[p] != ' ') p++;
        if (tok_eq(mbuf + ms, p - ms, "/tmp_bt")) mounted = 1;
        pos = end + 1;
    }
    if (!mounted) {
        if (sc5(SYS_mount, (long)"tmpfs", (long)"/tmp_bt", (long)"tmpfs", MS_NOSUID | MS_NODEV,
                (long)"size=4096k,mode=0755") != 0)
            return -2;
    }
    sc2(SYS_mkdir, (long)OUT_DIR, 0755);
    return 0;
}

static void flush_report(const char *buf, uint32_t len) {
    long fd = sc3(SYS_open, (long)OUT_REPORT, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
    if (fd >= 0) {
        uint32_t off = 0;
        while (off < len) {
            long w = sc3(SYS_write, fd, (long)(buf + off), (long)(len - off));
            if (w <= 0) break;
            off += (uint32_t)w;
        }
        sc1(SYS_close, fd);
    }
}

/* Locate im.elf PID dynamically (scans PIDs 100..600 via /proc/<pid>/comm) */
static uint32_t find_im_pid(void) {
    char path[32];
    char comm[32];
    for (uint32_t pid = 100u; pid <= 600u; pid++) {
        sbuf_t sp = { path, sizeof(path), 0 };
        sb_str(&sp, "/proc/"); sb_u32(&sp, pid); sb_str(&sp, "/comm"); sb_ch(&sp, 0);
        long fd = sc3(SYS_open, (long)path, O_RDONLY, 0);
        if (fd < 0) continue;
        long r = sc3(SYS_read, fd, (long)comm, sizeof(comm) - 1u);
        sc1(SYS_close, fd);
        if (r >= 6 && comm[0] == 'i' && comm[1] == 'm' && comm[2] == '.' &&
            comm[3] == 'e' && comm[4] == 'l' && comm[5] == 'f' &&
            (r == 6 || comm[6] == '\n' || comm[6] == 0)) {
            return pid;
        }
    }
    return 0u;
}

static uint32_t snapshot_osd_maps(uint32_t im_pid, char *raw_buf, char *snap_buf, uint32_t snap_cap) {
    char mpath[32];
    sbuf_t mp = { mpath, sizeof(mpath), 0 };
    sb_str(&mp, "/proc/"); sb_u32(&mp, im_pid); sb_str(&mp, "/maps"); sb_ch(&mp, 0);

    long fd = sc3(SYS_open, (long)mpath, O_RDONLY, 0);
    if (fd < 0) return 0u;
    uint32_t total = 0;
    while (total + 1u < MAPS_BUF_SZ) {
        long r = sc3(SYS_read, fd, (long)(raw_buf + total), (long)(MAPS_BUF_SZ - 1u - total));
        if (r <= 0) break;
        total += (uint32_t)r;
    }
    sc1(SYS_close, fd);
    raw_buf[total] = 0;

    sbuf_t out = { snap_buf, snap_cap, 0 };
    uint32_t p = 0;
    while (p < total) {
        uint32_t ls = p;
        while (p < total && raw_buf[p] != '\n') p++;
        uint32_t ll = p - ls;
        if (p < total) p++;
        const char *ln = raw_buf + ls;

        int keep = contains_sub(ln, ll, "/dev/stream") ||
                   contains_sub(ln, ll, "/dev/mem") ||
                   contains_sub(ln, ll, "/dev/fb") ||
                   contains_sub(ln, ll, "libObj.so");
        if (!keep) continue;

        uint32_t q = 0;
        uint32_t start = parse_hex(ln, &q, ll);
        if (q < ll && ln[q] == '-') q++;
        uint32_t end = parse_hex(ln, &q, ll);
        while (q < ll && ln[q] == ' ') q++;
        if (q + 4u > ll) continue;
        const char *perms = ln + q;
        q += 4u;
        while (q < ll && ln[q] == ' ') q++;
        uint32_t off = parse_hex(ln, &q, ll);
        uint32_t sz = (end > start) ? (end - start) : 0u;

        /* Skip non-zero libObj.so segments to keep report super compact */
        if (contains_sub(ln, ll, "libObj.so") && !(perms[2] == 'x' && off == 0u)) continue;

        sb_str(&out, "  ");
        sb_hex8(&out, start); sb_ch(&out, '-'); sb_hex8(&out, end);
        sb_str(&out, " sz="); sb_hex8(&out, sz);
        sb_ch(&out, ' '); sb_mem(&out, perms, 4u);
        sb_str(&out, " off="); sb_hex8(&out, off);
        sb_ch(&out, ' ');
        if (contains_sub(ln, ll, "/dev/stream")) sb_str(&out, "/dev/stream");
        else if (contains_sub(ln, ll, "/dev/mem")) sb_str(&out, "/dev/mem");
        else if (contains_sub(ln, ll, "/dev/fb")) sb_str(&out, "/dev/fb");
        else sb_str(&out, "libObj.so");
        sb_ch(&out, '\n');
    }
    if (out.n < out.cap) out.b[out.n] = 0;
    return out.n;
}

static int stop_flag_exists(void) {
    long fd = sc3(SYS_open, (long)STOP_FLAG, O_RDONLY, 0);
    if (fd >= 0) {
        sc1(SYS_close, fd);
        return 1;
    }
    return 0;
}

static void run_probe_body(void) {
    long mem = sc6(SYS_mmap2, 0, (long)(MAPS_BUF_SZ + SNAP_BUF_SZ + CFG_MAX_REPORT_BYTES + MOUNTS_SZ),
                   PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem < 0 && mem > -4096) return;

    char *raw_maps = (char *)mem;
    char *snap_buf = raw_maps + MAPS_BUF_SZ;
    char *rep_buf  = snap_buf + SNAP_BUF_SZ;
    char *mnt_buf  = rep_buf + CFG_MAX_REPORT_BYTES;

    if (ensure_tmp_bt(mnt_buf) != 0) goto done_unmap;
    sc1(SYS_unlink, (long)STOP_FLAG);

    sbuf_t rep = { rep_buf, CFG_MAX_REPORT_BYTES, 0 };
    sb_str(&rep, "STATE=RUNNING\nMODE=OSD_MAP_PROBE_RO_V1\n");

    uint32_t im_pid = find_im_pid();
    sb_str(&rep, "IM_PID="); sb_u32(&rep, im_pid); sb_ch(&rep, '\n');
    if (im_pid == 0u) {
        sb_str(&rep, "ERR=NO_IM_PID\nPROBE_DONE\n");
        flush_report(rep.b, rep.n);
        goto done_unmap;
    }

    /* Read-only /dev/mem check for exact ORIL lock + live IMG_REC_FLAG */
    long dm = sc3(SYS_open, (long)"/dev/mem", O_RDONLY, 0);
    const volatile uint8_t *av_pg = 0;
    const volatile uint8_t *rec_pg = 0;
    const volatile uint8_t *rec_p = 0;
    if (dm >= 0) {
        long m0 = sc6(SYS_mmap2, 0, 4096, PROT_READ, MAP_SHARED, dm, (long)(AVCAM_PA >> 12));
        if (!(m0 < 0 && m0 > -4096)) {
            av_pg = (const volatile uint8_t *)m0;
            uint32_t mg = rd32_le(av_pg + 0x04u);
            uint32_t va = rd32_le(av_pg + 0xB8u);
            uint32_t sz = rd32_le(av_pg + 0xBCu);
            if (mg == ORIL_MAGIC && va == EXPECT_ORIL_DATA_VA && sz == EXPECT_ORIL_DATA_SZ) {
                long m1 = sc6(SYS_mmap2, 0, 4096, PROT_READ, MAP_SHARED, dm, (long)(IMG_REC_FLAG_PA >> 12));
                if (!(m1 < 0 && m1 > -4096)) {
                    rec_pg = (const volatile uint8_t *)m1;
                    rec_p = rec_pg + (IMG_REC_FLAG_PA & 0xFFFu);
                }
            }
        }
    }
    sb_str(&rep, "REC_FLAG_OK="); sb_u32(&rep, rec_p ? 1u : 0u); sb_ch(&rep, '\n');
    flush_report(rep.b, rep.n);

    uint32_t t0 = mono_ms();
    uint32_t prev_hash = 0u;
    uint32_t prev_rec = 255u;
    uint32_t snaps = 0u;

    for (uint32_t tick = 0u; tick < CFG_MAX_TICKS; tick++) {
        if (stop_flag_exists()) break;
        uint32_t rec_now = rec_p ? (uint32_t)(*rec_p) : 0u;
        uint32_t slen = snapshot_osd_maps(im_pid, raw_maps, snap_buf, SNAP_BUF_SZ);
        uint32_t h = fnv1a_bytes((const uint8_t *)snap_buf, slen);
        if (snaps == 0u || h != prev_hash || rec_now != prev_rec) {
            if (rep.n + slen + 96u >= rep.cap) {
                sb_str(&rep, "TRUNCATED=1\n");
                break;
            }
            snaps++;
            uint32_t dt = mono_ms() - t0;
            sb_str(&rep, "SNAP="); sb_u32(&rep, snaps);
            sb_str(&rep, " T_MS="); sb_u32(&rep, dt);
            sb_str(&rep, " REC="); sb_u32(&rep, rec_now);
            sb_str(&rep, " HASH="); sb_hex8(&rep, h);
            sb_ch(&rep, '\n');
            sb_mem(&rep, snap_buf, slen);
            prev_hash = h;
            prev_rec = rec_now;
            flush_report(rep.b, rep.n);
        }
        sleep_ms(CFG_POLL_MS);
    }

    sb_str(&rep, "TOTAL_SNAPS="); sb_u32(&rep, snaps); sb_ch(&rep, '\n');
    sb_str(&rep, "PROBE_DONE\n");
    /* Patch STATE=RUNNING -> STATE=OK_DONE in place */
    if (rep.n >= 14u) {
        const char ok[14] = "STATE=OK_DONE";
        for (uint32_t i = 0; i < 13u; i++) rep.b[i] = ok[i];
    }
    flush_report(rep.b, rep.n);

    if (rec_pg) sc2(SYS_munmap, (long)rec_pg, 4096);
    if (av_pg) sc2(SYS_munmap, (long)av_pg, 4096);
    if (dm >= 0) sc1(SYS_close, dm);

done_unmap:
    sc2(SYS_munmap, mem, (long)(MAPS_BUF_SZ + SNAP_BUF_SZ + CFG_MAX_REPORT_BYTES + MOUNTS_SZ));
}

#ifdef UNICORN_RUN_INLINE
__attribute__((visibility("default"))) void osd_probe_entry(void) {
    run_probe_body();
}
#else
__attribute__((constructor)) static void osd_probe_ctor(void) {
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
    (void)sc3(SYS_open, (long)"/dev/null", O_RDONLY, 0);
    (void)sc3(SYS_open, (long)"/dev/null", O_WRONLY, 0);
    (void)sc2(SYS_dup2, 1, 2);
    run_probe_body();
    sc1(SYS_exit, 0);
}
#endif
'''


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(cmd: list[str]) -> None:
    res = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit(f"CMD FAILED: {' '.join(map(str, cmd))}\n{res.stdout}\n{res.stderr}")


def audit_so(so_path: Path) -> dict[str, Any]:
    raw = so_path.read_bytes()
    for bad in (b"/setting", b"/etc", b"/mnt", b"/dev/mmca", b"Fsys_", b"execve", b"ptrace"):
        assert bad not in raw, f"Forbidden string {bad!r} in {so_path.name}"
    neon = []
    helpers = []
    with so_path.open("rb") as f:
        elf = ELFFile(f)
        dt_needed = [
            t.needed
            for sec in elf.iter_sections() if isinstance(sec, DynamicSection)
            for t in sec.iter_tags() if t.entry.d_tag == "DT_NEEDED"
        ]
        assert not dt_needed, f"Unexpected DT_NEEDED: {dt_needed}"
        symtab = elf.get_section_by_name(".symtab")
        if symtab:
            for s in symtab.iter_symbols():
                if s.name and BAD_HELPER_RE.match(s.name):
                    helpers.append(s.name)
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        for sec in elf.iter_sections():
            if not (sec["sh_flags"] & 0x4):
                continue
            for ins in md.disasm(sec.data(), sec["sh_addr"]):
                if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                    neon.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    assert not helpers, f"Bad helpers: {helpers}"
    assert not neon, f"NEON hits: {neon[:5]}"
    return {"bytes": len(raw), "sha256": sha256_bytes(raw), "neon_hits": 0, "bad_helpers": []}


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    src_c = STAGE / "osd_probe_a6600.c"
    src_c.write_text(OSD_PROBE_C, encoding="utf-8")

    prod_so = OUT / "libJit_osd_probe_a6600_20210810.so"
    run([
        str(ZIG), "cc",
        "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mno-unaligned-access", "-mfloat-abi=softfp",
        "-Os", "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-fno-tree-vectorize", "-fPIC", "-shared",
        "-Wall", "-Wextra", "-Werror",
        "-Wl,-soname,libJit.so,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        str(src_c), "-o", str(prod_so),
    ])
    prod_audit = audit_so(prod_so)

    uni_so = OUT / "libJit_osd_probe_a6600_unicorn_test.so"
    run([
        str(ZIG), "cc",
        "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mno-unaligned-access", "-mfloat-abi=softfp",
        "-Os", "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-fno-tree-vectorize", "-fPIC", "-shared",
        "-Wall", "-Wextra", "-Werror",
        "-DUNICORN_RUN_INLINE=1", "-DCFG_POLL_MS=10u", "-DCFG_MAX_TICKS=10u",
        "-Wl,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        str(src_c), "-o", str(uni_so),
    ])
    uni_audit = audit_so(uni_so)

    manifest = {
        "target": "ILCE-6600 (38114_05.2021081001)",
        "mode": "100% Read-Only OSD /dev/stream Map Watcher (Menu / Live View / Movie REC / EVF)",
        "libjit": {"path": str(prod_so), **prod_audit},
        "unicorn_so": {"path": str(uni_so), **uni_audit},
        "safety": {
            "display_writes": 0,
            "fsys_calls": 0,
            "sd_writes": 0,
            "flash_writes": 0,
            "ptrace": False,
            "devmem_read_only": True,
        },
    }
    (OUT / "osd_probe_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
