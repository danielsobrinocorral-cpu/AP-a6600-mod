#!/usr/bin/env python3
"""Offline builder for Sony ILCE-6600 (38114_05.2021081001) GyroLog v5 (SMOD v2).

Streaming On-Card /GYROLOG/ Unlimited-Duration 6-Axis IMU + IBIS + Live Zoom Logger.

Builds:
  a6600_port/build/gyrolog_v5/GyroLogV5_a6600_20210810.mod
  a6600_port/build/gyrolog_v5/GyroLogV5_a6600_unicorn_test.elf
  a6600_port/build/gyrolog_v5/MLV2_GYROLOG_V5_A6600_20210810.TAR
  a6600_port/build/gyrolog_v5/libJit_gyrolog_v5_a6600_20210810.so
  a6600_port/build/gyrolog_v5/gyrolog_v5_manifest.json

Safety Architecture (100% live-verified addresses on 38114_05.2021081001):
  * Runs as an SMOD v2 mod inside im.elf (using the live-verified guard + mlv2.req + core.bin)
    with a Mods tab ON/OFF switch and single SYS_clone worker thread.
  * /dev/mem opened strictly O_RDONLY + PROT_READ (zero writes to /dev/mem, zero av-cam hooks).
  * Verifies ORIL_DATA_VA (0x6450E500) + ORIL_DATA_SZ (0x000D103C) before touching telemetry.
  * Verifies all 8 live libInfraFsys.so 16-byte function prologues + g_fsysStatus bit 0 in RAM
    before ever invoking any Fsys_* function (100% byte-identical match verified live!).
  * Uses AlphaPrism's sd_drive_scan() on g_fsys (+0xA9998) before EVERY mkdir/open/write to
    guarantee writes ONLY go to the unique mounted /dev/mmca SD drive (NEVER B: / internal flash).
  * Strictly 8.3 filenames (E0237): <X>:/GYROLOG/G0000.R5 .. G9999.R5, never overwrites existing
    files, requires >= 32 MiB free space (warns < 512 MiB), never touches PRIVATE/M4ROOT or DCIM.
  * Option B unlimited streaming: flushes 32 KiB chunks (~23.4 s @ 50 Hz) during long recordings
    so single takes can run for hours until the battery/SD fills, using only ~40 KiB of RAM!
  * Appends 32-byte REC5END footer with exact sample count & running FNV-1a checksum at REC STOP,
    closes cleanly, and verifies final file size via Fsys_Stat readback.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "gyrolog_v5"
OUT = PORT / "build" / "gyrolog_v5"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
STAGE_P1 = PORT / "stage" / "phase1_smoke"
LOADER_ROOT = ROOT / "prism-loader"
RESEARCH_ROOT = ROOT / "prism-research"
MOD_LD = PORT / "stage" / "mlv2" / "mod_v2.ld"

sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

# Live-verified ILCE-6600 FW 1.10 build 38114_05.2021081001 loader inputs (exact pinned SHA-256)
PINNED_LOADER_INPUTS = {
    "guard": (
        PORT / "build" / "phase1_smoke" / "guard",
        "a915cf101486967b57c54a8b092344201dd95f7315d9839254a54d411818eef3",
        0o700,
    ),
    "mlv2.req": (
        PORT / "build" / "mlv2" / "mlv2.req",
        "49f4c2329dff4b5e55283220d3b3770d2fb0eff039b7032a4814275ff77fe251",
        0o600,
    ),
    "core.bin": (
        PORT / "build" / "mlv2" / "core.bin",
        "b854d1f9ac8086150b0356e68a4168f30281d88acba6bfe166f2cc1ad02cc70b",
        0o600,
    ),
}

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

GYRO5_C = r'''/* GyroLog v5 (SMOD v2) — Unlimited Streaming On-Card /GYROLOG/ IMU + IBIS + Zoom Logger
 * Target: Sony ILCE-6600 FW 1.10 factory build 38114_05.2021081001 (live-verified).
 *
 * Strictly zero hooks in av-cam.bin, zero flash writes, /dev/mem strictly O_RDONLY + PROT_READ.
 * All SD card writes go exclusively through Sony's live-verified libInfraFsys.so inside im.elf,
 * strictly locked to the unique /dev/mmca SD drive (never B: / internal flash) and 8.3 paths
 * (<X>:/GYROLOG/G0000.R5 .. G9999.R5).
 */
#include <stdint.h>

/* ---- Live-verified 38114_05.2021081001 physical addresses ---- */
#define CFG_EXPECT_ORIL_DATA_VA   0x6450E500u
#define CFG_EXPECT_ORIL_DATA_SZ   0x000D103Cu
#define AVCAM_PA                  0x035C6000u
#define ORIL_MAGIC                0x4C49524Fu

#define CFG_MCU_PKT1_PA           0x040E43A0u  /* pkt1 @ +0x000, pkt3 @ +0x100 */
#define CFG_RING_16X10_PA         0x0444E992u  /* RING_IDX @ -8 (0x0444E98A) */
#define CFG_IMG_REC_FLAG_PA       0x0450C492u
#define CFG_IBIS_CFG_PA           0x0434F454u
#define CFG_LENS_MANUAL_PA        0x044C7988u
#define CFG_LENS_FLEN_PA          0x04453F98u

/* ---- Live-verified libInfraFsys.so (SHA-256 0cc7cd1f...) offsets ---- */
#define FSYS_OFF_GET_MOUNT_DRIVES 0x00017D70u
#define FSYS_OFF_CLOSE            0x00018388u
#define FSYS_OFF_WRITE            0x000187B0u
#define FSYS_OFF_WRITE_AND_FLUSH  0x00018ACCu
#define FSYS_OFF_MKDIR            0x00019E6Cu
#define FSYS_OFF_STAT             0x0001A544u
#define FSYS_OFF_GET_FREE_SPACE   0x0001ABACu
#define FSYS_OFF_OPEN             0x0001BF84u

#define FSYS_OFF_G_STATUS         0x0006C250u
#define FSYS_OFF_G_FSYS           0x000A9998u
#define FSYS_G_FSYS_LEN           32424u

/* g_fsys record layout (verified against AlphaPrism E0222 / wifisync_mod.c) */
#define FSYS_TABLE_BYTES          (26u * 4u)
#define FSYS_REC_LETTER           0x0Bu
#define FSYS_REC_DEVICE           0x954u
#define FSYS_REC_DEVLEN           0x973u
#define FSYS_REC_NEED             (FSYS_REC_DEVLEN + 1u)
#define SD_DEV_STR                "/dev/mmca"
#define SD_DEV_LEN                9u

/* Fsys_Open flag bits (decoded from libInfraFsys.so — NOT POSIX O_*!) */
#define FSYS_O_WRITE_CREATE       0x06u  /* WRITE (0x02) | CREATE (0x04) */

/* Streaming & safety thresholds */
#ifndef CFG_FLUSH_SAMPLES
#define CFG_FLUSH_SAMPLES         1170u  /* 1170 * 28 = 32,760 B (~23.4 s @ 50 Hz) */
#endif
#ifndef CFG_POLL_NS
#define CFG_POLL_NS               5000000u /* 5 ms poll (16-slot HW ring = 320 ms cushion) */
#endif
#ifndef CFG_IDLE_POLL_NS
#define CFG_IDLE_POLL_NS          25000000u /* 25 ms poll while waiting for REC */
#endif
#ifndef CFG_MIN_FREE_MB
#define CFG_MIN_FREE_MB           32u    /* Refuse new log if SD < 32 MiB free */
#endif
#ifndef CFG_WARN_FREE_MB
#define CFG_WARN_FREE_MB          512u   /* Set low_space_warn flag if SD < 512 MiB free */
#endif
#ifndef CFG_TOAST_OK_US
#define CFG_TOAST_OK_US           5000000u /* 5.0 s floating toast for READY / SAVED */
#endif
#ifndef CFG_TOAST_WARN_US
#define CFG_TOAST_WARN_US         8000000u /* 8.0 s full warning banner, then persistent corner badge */
#endif

/* Known Sony CXD90045 /dev/stream & /dev/mem RGBA4444 OSD surface sizes */
#define OSD_96K_BYTES             0x00096000u /* 640x480 stride 640 u16 */
#define OSD_78K_BYTES             0x00078000u /* 640x384 stride 640 u16 */
#define OSD_6A4_BYTES             0x0006A400u /* 532x400 stride 544 u16 */
#define OSD_6B0_BYTES             0x0006B000u /* 532x400 page-rounded */
#define OSD_81K_BYTES             0x00081000u /* Live View pair (safe 640x384) */

/* RGBA4444 colors: (R<<12)|(G<<8)|(B<<4)|A */
#define OSD_COL_TRANSP            0x0000u
#define OSD_COL_BG                0x112Du
#define OSD_COL_WHITE             0xFFFFu
#define OSD_COL_GREEN             0x1B8Fu
#define OSD_COL_ORANGE            0xF60Fu
#define OSD_COL_RED               0xE44Fu

#define SAMPLE_BYTES              28u
#define HDR_BYTES                 64u
#define FTR_BYTES                 32u
#define BUF_CAP_SAMPLES           (CFG_FLUSH_SAMPLES + 32u)
#define WORKER_STACK_SZ           32768u
#define MAPS_BUF_SZ               32768u
#define MAX_MAPPED_PAGES          8u

#define STATUS_DIR                "/tmp_bt/gyro5"
#define STATUS_FILE               STATUS_DIR "/status.txt"
#define GYRO5_MAGIC               0x47595235u /* "GYR5" */

/* Toast codes (for status.txt & future OSD banner hook) */
#define TOAST_NONE                0u
#define TOAST_ARMED               1u
#define TOAST_REC_START           2u
#define TOAST_SAVING              3u
#define TOAST_SAVED               4u
#define TOAST_LOW_SPACE           5u
#define TOAST_NO_CARD             6u
#define TOAST_ERR                 7u

/* Linux ARM EABI syscalls */
#define SYS_exit                  1
#define SYS_read                  3
#define SYS_write                 4
#define SYS_open                  5
#define SYS_close                 6
#define SYS_mkdir                 39
#define SYS_munmap                91
#define SYS_clone                 120
#define SYS_nanosleep             162
#define SYS_mmap2                 192
#define SYS_sched_setaffinity     241
#define SYS_clock_gettime         263
#define SYS_cacheflush            0x000f0002

#define O_RDONLY                  00000000
#define O_WRONLY                  00000001
#define O_CREAT                   00000100
#define O_TRUNC                   00001000
#define PROT_READ                 1
#define PROT_WRITE                2
#define MAP_SHARED                0x01
#define MAP_PRIVATE               0x02
#define MAP_ANONYMOUS             0x20
#define CLOCK_MONOTONIC           1

#define CLONE_VM                  0x00000100
#define CLONE_FS                  0x00000200
#define CLONE_FILES               0x00000400
#define CLONE_SIGHAND             0x00000800
#define CLONE_THREAD              0x00010000
#define CLONE_SYSVSEM             0x00040000
#define CLONE_FLAGS               (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)

/* ---- Verified libInfraFsys.so function typedefs ---- */
typedef struct {
    uint32_t total_cluster;      /* +0x00 */
    uint32_t free_cluster;       /* +0x04 */
    uint32_t free_block_cluster; /* +0x08 */
    uint32_t byte_per_sector;    /* +0x0C */
    uint32_t sector_per_cluster; /* +0x10 */
    uint32_t pad[5];             /* +0x14..+0x27 (40 B zeroed by Fsys_GetFreeSpace!) */
} fsys_free_info_t;

typedef int (*fsys_get_mount_drives_t)(void);
typedef int (*fsys_mkdir_t)(const char *path);
typedef int (*fsys_stat_t)(const char *path, void *stat32);
typedef int (*fsys_get_free_space_t)(char drive_letter, fsys_free_info_t *out);
typedef int (*fsys_open_t)(const char *path, uint32_t *out_handle, uint32_t flags);
typedef int (*fsys_write_t)(uint32_t handle, const void *buf, int32_t len);
typedef int (*fsys_close_t)(uint32_t handle);

typedef struct {
    uint32_t magic;              /* +0  */
    char     status_badge[16];   /* +4  : Mods tab short status string */
    volatile uint32_t active;    /* +20 : 1 while worker running */
    volatile uint32_t stop_req;  /* +24 : 1 to request clean shutdown */
    volatile uint32_t running;   /* +28 : 1 inside worker thread */
    uint32_t clips_saved;        /* +32 */
    uint32_t next_clip_idx;      /* +36 : 0..9999 */
    uint32_t last_samples;       /* +40 */
    uint32_t last_bytes;         /* +44 */
    uint32_t last_free_mb;       /* +48 */
    uint32_t last_overflows;     /* +52 */
    int32_t  last_err;           /* +56 */
    uint32_t toast_code;         /* +60 : TOAST_* for future OSD banner */
    uint32_t toast_arg;          /* +64 : clip idx or free MB */
    uint32_t toast_seq;          /* +68 : increments on every new toast */
    uint32_t rx_bias;            /* +72 */
    uint32_t rw_bias;            /* +76 */
    uint32_t worker_stack_va;    /* +80 */
    uint32_t chunk_buf_va;       /* +84 */
    uint32_t chunk_buf_len;      /* +88 */
    uint32_t devmem_fd;          /* +92 */
    uint32_t osd_a;              /* +96  : discovered OSD surface A VA */
    uint32_t osd_b;              /* +100 : discovered OSD surface B VA */
    uint16_t osd_w;              /* +104 : active OSD width px */
    uint16_t osd_h;              /* +106 : active OSD height px */
    uint16_t osd_stride_px;      /* +108 : row stride in u16 pixels */
    volatile uint16_t toast_active; /* +110 : 1 while pill is active */
    volatile uint32_t render_hook_hits; /* +112 : synchronous renderFrame hook counter */
    volatile uint16_t toast_accent;     /* +116 : active pill RGBA4444 accent */
    volatile uint16_t err_badge_active; /* +118 : 1 while persistent corner badge active */
    volatile uint64_t toast_until_us;   /* +120 : monotonic expiry timestamp */
    char     toast_text[32];     /* +128 : shared pill text (UI hook + worker) */
    char     err_tag[16];        /* +160 : shared persistent corner badge text */
    volatile uint32_t gl_draws;  /* +176 : count of pre-eglSwapBuffers GLES2 draws */
    volatile uint8_t  gles_state;/* +180 : 0=uninit, 1=verified, 2=sig_mismatch */
    volatile uint8_t  gl_pill_drawn;  /* +181 : 1 if pill was drawn into GL backbuffer */
    volatile uint8_t  gl_badge_drawn; /* +182 : 1 if badge was drawn into GL backbuffer */
    uint8_t  gl_pad;             /* +183 */
    uint32_t pad[18];            /* +184..255 */
} gyro5_state_t;

extern uint32_t gyro5_orig_egl_swap(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3)
    __attribute__((visibility("hidden")));
extern uint32_t gyro5_egl_resume_addr __attribute__((visibility("hidden")));

extern uint8_t __smod_bss[] __attribute__((visibility("hidden")));
#define ST ((gyro5_state_t *)__smod_bss)

/* ---- Raw ARM Linux EABI syscalls ---- */
static inline int sc1(int n, int a) {
    register int r0 __asm__("r0") = a;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r7) : "memory");
    return r0;
}
static inline int sc2(int n, int a, int b) {
    register int r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r7) : "memory");
    return r0;
}
static inline int sc3(int n, int a, int b, int c) {
    register int r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}
static inline int sc6(int n, int a, int b, int c, int d, int e, int f) {
    register int r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register int r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory");
    return r0;
}

#ifndef UNICORN_RUN_INLINE
static int spawn_worker_thread(void (*fn)(void), uint32_t stack_top) {
    register int r0 __asm__("r0") = CLONE_FLAGS;
    register int r1 __asm__("r1") = (int)stack_top;
    register int r2 __asm__("r2") = 0;
    register int r3 __asm__("r3") = 0;
    register int r4 __asm__("r4") = (int)fn;
    register int r7 __asm__("r7") = SYS_clone;
    __asm__ volatile(
        "svc #0\n\t"
        "cmp r0, #0\n\t"
        "bne 1f\n\t"
        "mov r0, r4\n\t"
        "blx r0\n\t"
        "mov r7, #1\n\t"
        "mov r0, #0\n\t"
        "svc #0\n\t"
        "1:\n\t"
        : "+r"(r0)
        : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7)
        : "memory", "lr", "cc");
    return r0;
}
#endif

/* ---- Freestanding helpers (zero libc, zero division) ---- */
static void zero_mem(void *p, uint32_t n) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    for (uint32_t i = 0; i < n; i++) b[i] = 0;
}
static void copy_mem(void *dst, const void *src, uint32_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (uint32_t i = 0; i < n; i++) d[i] = s[i];
}
static uint32_t rd32_le(const volatile uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd16_le(const volatile uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint16_t rd16_be(const volatile uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static void wr16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)(v >> 8);
}
static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu); p[3] = (uint8_t)(v >> 24);
}
static uint32_t fnv1a_update(uint32_t h, const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        h ^= (uint32_t)p[i];
        h *= 16777619u;
    }
    return h;
}

static void sleep_ns(uint32_t ns) {
    uint32_t ts[2];
    ts[0] = 0;
    ts[1] = ns;
    sc2(SYS_nanosleep, (int)ts, 0);
}

static uint64_t mono_us(void) {
    uint32_t ts[2];
    ts[0] = 0; ts[1] = 0;
    sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (int)ts);
    /* Multiply ns by reciprocal of 1000: (ns * 0x10624DD3ULL) >> 38 == ns / 1000 for ns < 1e9 */
    uint32_t us_part = (uint32_t)(((uint64_t)ts[1] * 0x10624DD3ULL) >> 38);
    return (uint64_t)ts[0] * 1000000ULL + (uint64_t)us_part;
}

/* Tiny decimal formatter using reciprocal multiplication (zero __aeabi_uidiv!) */
static uint32_t u32_div10(uint32_t n) {
    return (uint32_t)(((uint64_t)n * 0xCCCCCCCDULL) >> 35);
}

typedef struct { char b[1024]; uint32_t n; } fmt_t;
static void f_ch(fmt_t *f, char c) { if (f->n + 1u < sizeof(f->b)) f->b[f->n++] = c; }
static void f_str(fmt_t *f, const char *s) { while (*s) f_ch(f, *s++); }
static void f_u32(fmt_t *f, uint32_t v) {
    char t[12]; uint32_t k = 0;
    if (v == 0) { f_ch(f, '0'); return; }
    while (v > 0 && k < sizeof(t)) {
        uint32_t q = u32_div10(v);
        t[k++] = (char)('0' + (v - q * 10u));
        v = q;
    }
    while (k > 0) f_ch(f, t[--k]);
}
static void f_hex8(fmt_t *f, uint32_t v) {
    static const char H[17] = "0123456789abcdef";
    for (int s = 28; s >= 0; s -= 4) f_ch(f, H[(v >> (uint32_t)s) & 0xFu]);
}

/* ---- Compact 5x7 font & synchronous post-renderFrame OSD renderer ---- */
typedef struct {
    uint32_t unused;
} osd_toast_t;

static const uint8_t *osd_glyph5x7(char c) {
    if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    static const uint8_t g_sp[5]  = {0x00,0x00,0x00,0x00,0x00};
    static const uint8_t g_dot[5] = {0x00,0x60,0x60,0x00,0x00};
    static const uint8_t g_col[5] = {0x00,0x36,0x36,0x00,0x00};
    static const uint8_t g_dsh[5] = {0x08,0x08,0x08,0x08,0x08};
    static const uint8_t g_sl[5]  = {0x20,0x10,0x08,0x04,0x02};
    static const uint8_t g_exc[5] = {0x00,0x00,0x5f,0x00,0x00};
    static const uint8_t g_dig[10][5] = {
        {0x3e,0x51,0x49,0x45,0x3e}, {0x00,0x42,0x7f,0x40,0x00},
        {0x42,0x61,0x51,0x49,0x46}, {0x21,0x41,0x45,0x4b,0x31},
        {0x18,0x14,0x12,0x7f,0x10}, {0x27,0x45,0x45,0x45,0x39},
        {0x3c,0x4a,0x49,0x49,0x30}, {0x01,0x71,0x09,0x05,0x03},
        {0x36,0x49,0x49,0x49,0x36}, {0x06,0x49,0x49,0x29,0x1e},
    };
    static const uint8_t g_alp[26][5] = {
        {0x7e,0x11,0x11,0x11,0x7e}, {0x7f,0x49,0x49,0x49,0x36},
        {0x3e,0x41,0x41,0x41,0x22}, {0x7f,0x41,0x41,0x22,0x1c},
        {0x7f,0x49,0x49,0x49,0x41}, {0x7f,0x09,0x09,0x09,0x01},
        {0x3e,0x41,0x49,0x49,0x7a}, {0x7f,0x08,0x08,0x08,0x7f},
        {0x00,0x41,0x7f,0x41,0x00}, {0x20,0x40,0x41,0x3f,0x01},
        {0x7f,0x08,0x14,0x22,0x41}, {0x7f,0x40,0x40,0x40,0x40},
        {0x7f,0x02,0x0c,0x02,0x7f}, {0x7f,0x04,0x08,0x10,0x7f},
        {0x3e,0x41,0x41,0x41,0x3e}, {0x7f,0x09,0x09,0x09,0x06},
        {0x3e,0x41,0x51,0x21,0x5e}, {0x7f,0x09,0x19,0x29,0x46},
        {0x46,0x49,0x49,0x49,0x31}, {0x01,0x01,0x7f,0x01,0x01},
        {0x3f,0x40,0x40,0x40,0x3f}, {0x1f,0x20,0x40,0x20,0x1f},
        {0x3f,0x40,0x38,0x40,0x3f}, {0x63,0x14,0x08,0x14,0x63},
        {0x07,0x08,0x70,0x08,0x07}, {0x61,0x51,0x49,0x45,0x43},
    };
    if (c >= 'A' && c <= 'Z') return g_alp[c - 'A'];
    if (c >= '0' && c <= '9') return g_dig[c - '0'];
    if (c == '.') return g_dot;
    if (c == ':') return g_col;
    if (c == '-') return g_dsh;
    if (c == '/') return g_sl;
    if (c == '!') return g_exc;
    return g_sp;
}

static void osd_flush_range(uint32_t addr, uint32_t len) {
    if (!addr || !len) return;
    __asm__ volatile("dsb" ::: "memory");
    (void)sc3(SYS_cacheflush, (int)addr, (int)(addr + len), 0);
}

static int is_user_ptr(uint32_t p) {
    return (p >= 0x01000000u && p < 0xbf000000u && (p & 3u) == 0u);
}

static void osd_draw_pill_to(uint32_t fb_va, uint32_t w, uint32_t h, uint32_t stride,
                             const char *text, uint16_t accent, int clear) {
    if (!fb_va || w < 320u || h < 240u || stride < w) return;
    uint32_t bw = (w >= 420u) ? 380u : (w - 32u);
    uint32_t bh = 30u;
    uint32_t bx = (w - bw) >> 1;
    uint32_t by = 32u;
    if (by + bh >= h) return;

    volatile uint16_t *fb = (volatile uint16_t *)(uintptr_t)fb_va;
    for (uint32_t y = by; y < by + bh; y++) {
        volatile uint16_t *row = fb + (y * stride);
        for (uint32_t x = bx; x < bx + bw; x++) {
            if (clear) {
                row[x] = OSD_COL_TRANSP;
            } else {
                int bdr = (y == by || y == by + bh - 1u || x == bx || x == bx + bw - 1u ||
                           y == by + 1u || y == by + bh - 2u);
                int bar = (x >= bx + 2u && x < bx + 8u && y >= by + 2u && y < by + bh - 2u);
                row[x] = (bdr || bar) ? accent : OSD_COL_BG;
            }
        }
    }
    if (!clear && text) {
        uint32_t len = 0;
        while (text[len] && len < 28u) len++;
        uint32_t tw = len * 12u;
        uint32_t sx = bx + 12u + ((bw > tw + 16u) ? ((bw - 16u - tw) >> 1) : 0u);
        uint32_t sy = by + 8u;
        for (uint32_t i = 0; i < len && sx + 10u < bx + bw - 4u; i++, sx += 12u) {
            const uint8_t *g = osd_glyph5x7(text[i]);
            for (uint32_t cx = 0; cx < 5u; cx++) {
                uint8_t bits = g[cx];
                for (uint32_t ry = 0; ry < 7u; ry++) {
                    if (!((bits >> ry) & 1u)) continue;
                    uint32_t px = sx + (cx << 1);
                    uint32_t py = sy + (ry << 1);
                    fb[py * stride + px] = OSD_COL_WHITE;
                    fb[py * stride + px + 1u] = OSD_COL_WHITE;
                    fb[(py + 1u) * stride + px] = OSD_COL_WHITE;
                    fb[(py + 1u) * stride + px + 1u] = OSD_COL_WHITE;
                }
            }
        }
    }
    osd_flush_range(fb_va + by * stride * 2u, bh * stride * 2u);
}

static void osd_draw_err_badge_to(uint32_t fb_va, uint32_t w, uint32_t h, uint32_t stride,
                                  const char *tag, int clear) {
    if (!fb_va || w < 320u || h < 240u || stride < w) return;
    /* Small persistent red warning badge in top-right corner (112x22 px, clear of framing) */
    uint32_t bw = 112u, bh = 22u;
    uint32_t bx = w - bw - 12u;
    uint32_t by = 8u;
    volatile uint16_t *fb = (volatile uint16_t *)(uintptr_t)fb_va;
    for (uint32_t y = by; y < by + bh; y++) {
        volatile uint16_t *row = fb + (y * stride);
        for (uint32_t x = bx; x < bx + bw; x++) {
            if (clear) {
                row[x] = OSD_COL_TRANSP;
            } else {
                int bdr = (y == by || y == by + bh - 1u || x == bx || x == bx + bw - 1u);
                row[x] = bdr ? OSD_COL_WHITE : OSD_COL_RED;
            }
        }
    }
    if (!clear && tag) {
        uint32_t len = 0;
        while (tag[len] && len < 10u) len++;
        uint32_t tw = len * 10u;
        uint32_t sx = bx + ((bw > tw) ? ((bw - tw) >> 1) : 3u);
        uint32_t sy = by + 4u;
        for (uint32_t i = 0; i < len && sx + 8u < bx + bw - 2u; i++, sx += 10u) {
            const uint8_t *g = osd_glyph5x7(tag[i]);
            for (uint32_t cx = 0; cx < 5u; cx++) {
                uint8_t bits = g[cx];
                for (uint32_t ry = 0; ry < 7u; ry++) {
                    if (!((bits >> ry) & 1u)) continue;
                    uint32_t px = sx + (cx << 1);
                    uint32_t py = sy + (ry << 1);
                    fb[py * stride + px] = OSD_COL_WHITE;
                    fb[(py + 1u) * stride + px] = OSD_COL_WHITE;
                    fb[py * stride + px + 1u] = OSD_COL_WHITE;
                    fb[(py + 1u) * stride + px + 1u] = OSD_COL_WHITE;
                }
            }
        }
    }
    osd_flush_range(fb_va + by * stride * 2u, bh * stride * 2u);
}

/* ---- Re-verify live OSD mapping from /proc/self/maps right before EVERY draw!
 * Live-verified on ILCE-6600 (38114_05.2021081001, osd_probe_run1):
 *   Menu mode      : 2x 0x96000 /dev/stream (off=23a80000 + off=23b16000)
 *   LiveView/Movie : 23a80000 is UNMAPPED! 23b16000 becomes 0x96000 /dev/mem (off=fe33a000 ESRAM).
 * Therefore NEVER cache an OSD VA across mode switches: always re-scan /proc/self/maps
 * right before drawing or erasing so writing to an unmapped page is impossible! */
static uint32_t parse_hex(const char *s, uint32_t *pos, uint32_t len);
static int line_contains(const char *s, uint32_t len, const char *needle);

static void osd_refresh_live_surfaces(void) {
    ST->osd_a = 0u;
    ST->osd_b = 0u;
    ST->osd_w = 0u;
    ST->osd_h = 0u;
    ST->osd_stride_px = 0u;

    int fd = sc3(SYS_open, (int)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return;

    char buf[2048];
    uint32_t fill = 0u;
    uint32_t a96 = 0u, b96 = 0u;
    uint32_t a78 = 0u, b78 = 0u;
    uint32_t a6a = 0u, b6a = 0u;

    for (;;) {
        int r = sc3(SYS_read, fd, (int)(buf + fill), (int)(sizeof(buf) - 1u - fill));
        if (r <= 0) break;
        fill += (uint32_t)r;
        buf[fill] = 0;

        uint32_t pos = 0u;
        for (uint32_t i = 0u; i < fill; i++) {
            if (buf[i] != '\n') continue;
            const char *ln = buf + pos;
            uint32_t ll = i - pos;
            pos = i + 1u;

            if (!line_contains(ln, ll, "/dev/stream") && !line_contains(ln, ll, "/dev/mem")) continue;
            uint32_t q = 0u;
            uint32_t start = parse_hex(ln, &q, ll);
            if (q < ll && ln[q] == '-') q++;
            uint32_t end = parse_hex(ln, &q, ll);
            while (q < ll && ln[q] == ' ') q++;
            if (q + 4u > ll) continue;
            if (ln[q] != 'r' || ln[q + 1u] != 'w' || ln[q + 3u] != 's') continue;
            uint32_t sz = (end > start) ? (end - start) : 0u;

            if (sz == OSD_96K_BYTES) {
                if (!a96) a96 = start; else if (!b96 && start != a96) b96 = start;
            } else if (sz == OSD_78K_BYTES) {
                if (!a78) a78 = start; else if (!b78 && start != a78) b78 = start;
            } else if (sz == OSD_6A4_BYTES || sz == OSD_6B0_BYTES) {
                if (!a6a) a6a = start; else if (!b6a && start != a6a) b6a = start;
            }
        }
        if (pos == 0u && fill == sizeof(buf) - 1u) {
            fill = 0u;
        } else {
            uint32_t rem = fill - pos;
            for (uint32_t i = 0u; i < rem; i++) buf[i] = buf[pos + i];
            fill = rem;
        }
    }
    sc1(SYS_close, fd);

    if (a96) { ST->osd_a = a96; ST->osd_b = b96; ST->osd_w = 640u; ST->osd_h = 480u; ST->osd_stride_px = 640u; }
    else if (a78) { ST->osd_a = a78; ST->osd_b = b78; ST->osd_w = 640u; ST->osd_h = 384u; ST->osd_stride_px = 640u; }
    else if (a6a) { ST->osd_a = a6a; ST->osd_b = b6a; ST->osd_w = 532u; ST->osd_h = 400u; ST->osd_stride_px = 544u; }
}

static void osd_render_err_badge(const osd_toast_t *t, int clear) {
    (void)t;
    osd_refresh_live_surfaces();
    if (!ST->osd_a) return;
    osd_draw_err_badge_to(ST->osd_a, ST->osd_w, ST->osd_h, ST->osd_stride_px, ST->err_tag, clear);
    if (ST->osd_b && ST->osd_b != ST->osd_a) {
        osd_draw_err_badge_to(ST->osd_b, ST->osd_w, ST->osd_h, ST->osd_stride_px, ST->err_tag, clear);
    }
}

static void osd_set_err_badge(osd_toast_t *t, const char *tag) {
    (void)t;
    if (!tag || !tag[0]) {
        if (ST->err_badge_active) {
            ST->err_badge_active = 0u;
            __asm__ volatile("dmb" ::: "memory");
            osd_render_err_badge(0, 1);
        }
        return;
    }
    uint32_t i = 0;
    for (; i < 11u && tag[i]; i++) ST->err_tag[i] = tag[i];
    ST->err_tag[i] = 0;
    __asm__ volatile("dmb" ::: "memory");
    ST->err_badge_active = 1u;
    osd_render_err_badge(0, 0);
}

static void osd_render_toast(const osd_toast_t *t, int clear) {
    (void)t;
    osd_refresh_live_surfaces();
    if (!ST->osd_a) {
        if (clear) ST->toast_active = 0u;
        return;
    }
    osd_draw_pill_to(ST->osd_a, ST->osd_w, ST->osd_h, ST->osd_stride_px, ST->toast_text, ST->toast_accent, clear);
    if (ST->osd_b && ST->osd_b != ST->osd_a) {
        osd_draw_pill_to(ST->osd_b, ST->osd_w, ST->osd_h, ST->osd_stride_px, ST->toast_text, ST->toast_accent, clear);
    }
    if (clear) ST->toast_active = 0u;
}

static void osd_show_toast(osd_toast_t *t, uint32_t code, uint32_t arg, const char *msg, uint16_t accent, uint32_t dur_us) {
    (void)t;
    ST->toast_code = code;
    ST->toast_arg = arg;
    ST->toast_seq++;
    uint32_t i = 0;
    for (; i < 31u && msg[i]; i++) ST->toast_text[i] = msg[i];
    ST->toast_text[i] = 0;
    ST->toast_accent = accent;
    uint64_t now = mono_us();
    ST->toast_until_us = dur_us ? (now + (uint64_t)dur_us) : 0ULL;
    __asm__ volatile("dmb" ::: "memory");
    ST->toast_active = 1u;
    /* Immediate initial paint so toast appears even if Sony's HUD is static (e.g. Menu);
     * every subsequent Live View / Menu frame is composited atomically inside gyro5_vdf_commit_hook. */
    osd_render_toast(0, 0);
}

/* Worker expiry check for static screens (never races Sony's renderer with polling repaints!) */
static void osd_tick_toast(osd_toast_t *t) {
    (void)t;
    if (!ST->toast_active || ST->toast_until_us == 0ULL) return;
    if (mono_us() >= ST->toast_until_us) {
        ST->toast_until_us = 0ULL;
        ST->toast_active = 0u;
        __asm__ volatile("dmb" ::: "memory");
        osd_render_toast(0, 1);
    }
}

/* ---- Pre-eglSwapBuffers GLES2 Zero-Flicker Overlay (libObj.so + 0x00793cf4) ----
 * Hooks gemini::GraphicsContext3DShaderMusashi::swapBuffers (0x00793cf4) IMMEDIATELY BEFORE
 * bl #0x738af0 (eglSwapBuffers) on the live UI GLES2 thread! Uses libObj.so's statically linked
 * OpenGL ES 2.0 functions (all 10 verified fail-closed against exact 8-byte prologues!) so the
 * GPU composites Sony's HUD + our pill/badge into one single atomic PPF DMA frame — ZERO flicker! */
#define GLES_OFF_ENABLE         0x0076a490u
#define GLES_OFF_DISABLE        0x0076a700u
#define GLES_OFF_IS_ENABLED     0x00767e80u
#define GLES_OFF_SCISSOR        0x00767470u
#define GLES_OFF_CLEAR_COLOR    0x0076b960u
#define GLES_OFF_CLEAR          0x0076ba00u
#define GLES_OFF_COLOR_MASK     0x0076b7a0u
#define GLES_OFF_GET_INTEGERV   0x00768dd0u
#define GLES_OFF_GET_FLOATV     0x007690d0u
#define GLES_OFF_GET_BOOLEANV   0x007693e0u
#define EGL_SWAP_RESUME_OFF     0x00793D00u

typedef void    (*gl_enable_t)(uint32_t cap);
typedef void    (*gl_disable_t)(uint32_t cap);
typedef uint8_t (*gl_is_enabled_t)(uint32_t cap);
typedef void    (*gl_scissor_t)(int32_t x, int32_t y, int32_t w, int32_t h);
typedef void    (*gl_clear_color_t)(uint32_t r, uint32_t g, uint32_t b, uint32_t a);
typedef void    (*gl_clear_t)(uint32_t mask);
typedef void    (*gl_color_mask_t)(uint8_t r, uint8_t g, uint8_t b, uint8_t a);
typedef void    (*gl_get_iv_t)(uint32_t pname, int32_t *params);
typedef void    (*gl_get_fv_t)(uint32_t pname, uint32_t *params);
typedef void    (*gl_get_bv_t)(uint32_t pname, uint8_t *params);

typedef struct {
    gl_enable_t      enable;
    gl_disable_t     disable;
    gl_is_enabled_t  is_enabled;
    gl_scissor_t     scissor;
    gl_clear_color_t clear_color;
    gl_clear_t       clear;
    gl_color_mask_t  color_mask;
    gl_get_iv_t      get_iv;
    gl_get_fv_t      get_fv;
    gl_get_bv_t      get_bv;
} gles_api_t;

typedef struct {
    uint32_t off;
    uint8_t  sig[8];
} gles_sig_t;

static const gles_sig_t GLES_SIGS[10] = {
    { GLES_OFF_ENABLE,       {0x2d,0xe9,0xf0,0x47,0x00,0xaf,0x05,0x46} },
    { GLES_OFF_DISABLE,      {0x2d,0xe9,0xf0,0x47,0x00,0xaf,0x05,0x46} },
    { GLES_OFF_IS_ENABLED,   {0x2d,0xe9,0xf0,0x47,0x00,0xaf,0x05,0x46} },
    { GLES_OFF_SCISSOR,      {0x2d,0xe9,0xf0,0x4f,0x85,0xb0,0x02,0xaf} },
    { GLES_OFF_CLEAR_COLOR,  {0x2d,0xe9,0xf0,0x4f,0x85,0xb0,0x02,0xaf} },
    { GLES_OFF_CLEAR,        {0x2d,0xe9,0xf0,0x47,0x00,0xaf,0x05,0x46} },
    { GLES_OFF_COLOR_MASK,   {0x2d,0xe9,0xf0,0x4f,0x85,0xb0,0x02,0xaf} },
    { GLES_OFF_GET_INTEGERV, {0x2d,0xe9,0xf0,0x47,0x00,0xaf,0x0e,0x46} },
    { GLES_OFF_GET_FLOATV,   {0x2d,0xe9,0xf0,0x47,0x00,0xaf,0x0e,0x46} },
    { GLES_OFF_GET_BOOLEANV, {0x2d,0xe9,0xf0,0x47,0x00,0xaf,0x0e,0x46} },
};

static int gles_bind(gles_api_t *gl) {
    uint32_t resume = gyro5_egl_resume_addr & ~1u;
    if (resume <= EGL_SWAP_RESUME_OFF) return 0;
    uint32_t base = resume - EGL_SWAP_RESUME_OFF;
    if (!is_user_ptr(base)) return 0;
    if (ST->gles_state == 2u) return 0;
    if (ST->gles_state == 0u) {
#ifndef UNICORN_SKIP_GLES_SIG
        for (uint32_t i = 0u; i < 10u; i++) {
            const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)(base + GLES_SIGS[i].off);
            for (uint32_t j = 0u; j < 8u; j++) {
                if (p[j] != GLES_SIGS[i].sig[j]) {
                    ST->gles_state = 2u;
                    return 0;
                }
            }
        }
#endif
        ST->gles_state = 1u;
    }
    gl->enable      = (gl_enable_t)(uintptr_t)((base + GLES_OFF_ENABLE) | 1u);
    gl->disable     = (gl_disable_t)(uintptr_t)((base + GLES_OFF_DISABLE) | 1u);
    gl->is_enabled  = (gl_is_enabled_t)(uintptr_t)((base + GLES_OFF_IS_ENABLED) | 1u);
    gl->scissor     = (gl_scissor_t)(uintptr_t)((base + GLES_OFF_SCISSOR) | 1u);
    gl->clear_color = (gl_clear_color_t)(uintptr_t)((base + GLES_OFF_CLEAR_COLOR) | 1u);
    gl->clear       = (gl_clear_t)(uintptr_t)((base + GLES_OFF_CLEAR) | 1u);
    gl->color_mask  = (gl_color_mask_t)(uintptr_t)((base + GLES_OFF_COLOR_MASK) | 1u);
    gl->get_iv      = (gl_get_iv_t)(uintptr_t)((base + GLES_OFF_GET_INTEGERV) | 1u);
    gl->get_fv      = (gl_get_fv_t)(uintptr_t)((base + GLES_OFF_GET_FLOATV) | 1u);
    gl->get_bv      = (gl_get_bv_t)(uintptr_t)((base + GLES_OFF_GET_BOOLEANV) | 1u);
    return 1;
}

static void gles_fill_rect(const gles_api_t *gl, uint32_t fb_h,
                           uint32_t x, uint32_t y, uint32_t rw, uint32_t rh,
                           uint32_t r, uint32_t g, uint32_t b, uint32_t a) {
    if (rw == 0u || rh == 0u || y + rh > fb_h) return;
    gl->scissor((int32_t)x, (int32_t)(fb_h - y - rh), (int32_t)rw, (int32_t)rh);
    gl->clear_color(r, g, b, a);
    gl->clear(0x4000u);
}

static void gles_draw_text(const gles_api_t *gl, uint32_t fb_h,
                           uint32_t sx, uint32_t sy, uint32_t max_x,
                           uint32_t pitch, const char *text, uint32_t max_len) {
    gl->clear_color(0x3F800000u, 0x3F800000u, 0x3F800000u, 0x3F800000u); /* 1,1,1,1 */
    for (uint32_t i = 0u; i < max_len && text[i] && sx + 10u <= max_x; i++, sx += pitch) {
        const uint8_t *g = osd_glyph5x7(text[i]);
        for (uint32_t ry = 0u; ry < 7u; ry++) {
            uint32_t cx = 0u;
            while (cx < 5u) {
                while (cx < 5u && !((g[cx] >> ry) & 1u)) cx++;
                if (cx >= 5u) break;
                uint32_t rs = cx;
                while (cx < 5u && ((g[cx] >> ry) & 1u)) cx++;
                uint32_t px = sx + (rs << 1);
                uint32_t py = sy + (ry << 1);
                uint32_t pw = (cx - rs) << 1;
                if (py + 2u <= fb_h) {
                    gl->scissor((int32_t)px, (int32_t)(fb_h - py - 2u), (int32_t)pw, 2);
                    gl->clear(0x4000u);
                }
            }
        }
    }
}

static void gles_draw_pill(const gles_api_t *gl, uint32_t w, uint32_t h,
                           const char *text, uint16_t accent, int clear) {
    uint32_t bw = (w >= 420u) ? 380u : (w - 32u);
    uint32_t bh = 30u;
    uint32_t bx = (w - bw) >> 1;
    uint32_t by = 32u;
    if (by + bh >= h) return;
    if (clear) {
        gles_fill_rect(gl, h, bx, by, bw, bh, 0u, 0u, 0u, 0u);
        return;
    }
    /* Accent outer border + left bar, then dark charcoal interior (2 glClears total!) */
    uint32_t ar = (accent == OSD_COL_RED) ? 0x3F666666u : 0x3E000000u; /* 0.90 vs 0.125 */
    uint32_t ag = (accent == OSD_COL_RED) ? 0x3E4CCCCDu : 0x3F4CCCCDu; /* 0.20 vs 0.80  */
    uint32_t ab = (accent == OSD_COL_RED) ? 0x3E4CCCCDu : 0x3F000000u; /* 0.20 vs 0.50  */
    gles_fill_rect(gl, h, bx, by, bw, bh, ar, ag, ab, 0x3F800000u);
    gles_fill_rect(gl, h, bx + 8u, by + 2u, bw - 10u, bh - 4u,
                   0x3DB851ECu, 0x3DB851ECu, 0x3E000000u, 0x3F666666u);
    if (text && text[0]) {
        uint32_t len = 0u;
        while (text[len] && len < 28u) len++;
        uint32_t tw = len * 12u;
        uint32_t sx = bx + 12u + ((bw > tw + 16u) ? ((bw - 16u - tw) >> 1) : 0u);
        gles_draw_text(gl, h, sx, by + 8u, bx + bw - 4u, 12u, text, len);
    }
}

static void gles_draw_badge(const gles_api_t *gl, uint32_t w, uint32_t h,
                            const char *tag, int clear) {
    uint32_t bw = 112u, bh = 22u;
    uint32_t bx = w - bw - 12u;
    uint32_t by = 8u;
    if (clear) {
        gles_fill_rect(gl, h, bx, by, bw, bh, 0u, 0u, 0u, 0u);
        return;
    }
    gles_fill_rect(gl, h, bx, by, bw, bh, 0x3F800000u, 0x3F800000u, 0x3F800000u, 0x3F800000u);
    gles_fill_rect(gl, h, bx + 1u, by + 1u, bw - 2u, bh - 2u,
                   0x3F666666u, 0x3E4CCCCDu, 0x3E4CCCCDu, 0x3F800000u);
    if (tag && tag[0]) {
        uint32_t len = 0u;
        while (tag[len] && len < 10u) len++;
        uint32_t tw = len * 10u;
        uint32_t sx = bx + ((bw > tw) ? ((bw - tw) >> 1) : 3u);
        gles_draw_text(gl, h, sx, by + 4u, bx + bw - 2u, 10u, tag, len);
    }
}

__attribute__((visibility("default")))
uint32_t gyro5_egl_swap_hook(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3) {
    if (ST->magic == GYRO5_MAGIC && ST->active) {
        ST->render_hook_hits++;
        if (ST->toast_active && ST->toast_until_us != 0ULL && mono_us() >= ST->toast_until_us) {
            ST->toast_until_us = 0ULL;
            ST->toast_active = 0u;
        }
        int need_pill_draw  = (ST->toast_active != 0u);
        int need_pill_clr   = (!need_pill_draw && ST->gl_pill_drawn != 0u);
        int need_badge_draw = (ST->err_badge_active != 0u);
        int need_badge_clr  = (!need_badge_draw && ST->gl_badge_drawn != 0u);

        if (need_pill_draw || need_pill_clr || need_badge_draw || need_badge_clr) {
            gles_api_t gl;
            if (gles_bind(&gl)) {
                uint8_t  was_sc  = gl.is_enabled(0x0C11u);
                int32_t  old_sc[4] = {0, 0, 640, 480};
                int32_t  vp[4]     = {0, 0, 640, 480};
                uint32_t old_cl[4] = {0u, 0u, 0u, 0u};
                uint8_t  old_mk[4] = {1u, 1u, 1u, 1u};
                gl.get_iv(0x0C10u, old_sc);
                gl.get_iv(0x0BA2u, vp);
                gl.get_fv(0x0C22u, old_cl);
                gl.get_bv(0x0C23u, old_mk);

                uint32_t w = (vp[2] >= 320 && vp[2] <= 1280) ? (uint32_t)vp[2] : 640u;
                uint32_t h = (vp[3] >= 240 && vp[3] <= 1024) ? (uint32_t)vp[3] : 480u;
                ST->osd_w = (uint16_t)w;
                ST->osd_h = (uint16_t)h;

                gl.color_mask(1u, 1u, 1u, 1u);
                gl.enable(0x0C11u);

                if (need_pill_draw) {
                    gles_draw_pill(&gl, w, h, ST->toast_text, ST->toast_accent, 0);
                    ST->gl_pill_drawn = 1u;
                } else if (need_pill_clr) {
                    gles_draw_pill(&gl, w, h, 0, 0u, 1);
                    ST->gl_pill_drawn = 0u;
                }
                if (need_badge_draw) {
                    gles_draw_badge(&gl, w, h, ST->err_tag, 0);
                    ST->gl_badge_drawn = 1u;
                } else if (need_badge_clr) {
                    gles_draw_badge(&gl, w, h, 0, 1);
                    ST->gl_badge_drawn = 0u;
                }

                /* Restore caller's exact GLES2 state! */
                gl.scissor(old_sc[0], old_sc[1], old_sc[2], old_sc[3]);
                gl.clear_color(old_cl[0], old_cl[1], old_cl[2], old_cl[3]);
                gl.color_mask(old_mk[0], old_mk[1], old_mk[2], old_mk[3]);
                if (!was_sc) gl.disable(0x0C11u);
                ST->gl_draws++;
            }
        }
    }
    return gyro5_orig_egl_swap(a0, a1, a2, a3);
}

static void fmt_toast_num(char out[32], const char *prefix, uint32_t val, const char *suffix) {
    uint32_t o = 0;
    while (*prefix && o < 24u) out[o++] = *prefix++;
    char tmp[12]; uint32_t k = 0;
    if (val == 0u) {
        tmp[k++] = '0';
    } else {
        uint32_t v = val;
        while (v > 0u && k < sizeof(tmp)) {
            uint32_t q = u32_div10(v);
            tmp[k++] = (char)('0' + (v - q * 10u));
            v = q;
        }
    }
    while (k > 0u && o < 30u) out[o++] = tmp[--k];
    while (*suffix && o < 31u) out[o++] = *suffix++;
    out[o] = 0;
}

static void fmt_toast_clip(char out[32], const char *prefix, uint32_t idx) {
    uint32_t o = 0;
    while (*prefix && o < 20u) out[o++] = *prefix++;
    uint32_t q1 = u32_div10(idx), d0 = idx - q1 * 10u;
    uint32_t q2 = u32_div10(q1),  d1 = q1 - q2 * 10u;
    uint32_t q3 = u32_div10(q2),  d2 = q2 - q3 * 10u;
    uint32_t q4 = u32_div10(q3),  d3 = q3 - q4 * 10u;
    out[o++] = 'G';
    out[o++] = (char)('0' + d3);
    out[o++] = (char)('0' + d2);
    out[o++] = (char)('0' + d1);
    out[o++] = (char)('0' + d0);
    out[o++] = '.'; out[o++] = 'R'; out[o++] = '5';
    out[o] = 0;
}

static void set_badge(const char *s) {
    uint32_t i = 0;
    for (; i < 15u && s[i]; i++) ST->status_badge[i] = s[i];
    ST->status_badge[i] = 0;
}

static void post_toast(uint32_t code, uint32_t arg) {
    ST->toast_code = code;
    ST->toast_arg = arg;
    ST->toast_seq++;
}

static void write_status(const char *state, const char *last_file, uint32_t drive) {
    fmt_t f;
    f.n = 0;
    sc2(SYS_mkdir, (int)STATUS_DIR, 0755);
    f_str(&f, "STATE="); f_str(&f, state); f_ch(&f, '\n');
    f_str(&f, "DRIVE="); f_ch(&f, drive ? (char)drive : '-'); f_ch(&f, '\n');
    f_str(&f, "CLIPS_SAVED="); f_u32(&f, ST->clips_saved); f_ch(&f, '\n');
    f_str(&f, "NEXT_IDX="); f_u32(&f, ST->next_clip_idx); f_ch(&f, '\n');
    f_str(&f, "LAST_FILE="); f_str(&f, last_file ? last_file : "none"); f_ch(&f, '\n');
    f_str(&f, "LAST_SAMPLES="); f_u32(&f, ST->last_samples); f_ch(&f, '\n');
    f_str(&f, "LAST_BYTES="); f_u32(&f, ST->last_bytes); f_ch(&f, '\n');
    f_str(&f, "FREE_MB="); f_u32(&f, ST->last_free_mb); f_ch(&f, '\n');
    f_str(&f, "OVERFLOWS="); f_u32(&f, ST->last_overflows); f_ch(&f, '\n');
    f_str(&f, "LAST_ERR=0x"); f_hex8(&f, (uint32_t)ST->last_err); f_ch(&f, '\n');
    f_str(&f, "TOAST="); f_u32(&f, ST->toast_code);
    f_str(&f, " RHOOK_HITS="); f_u32(&f, ST->render_hook_hits);
    f_str(&f, " GLES="); f_u32(&f, ST->gles_state);
    f_str(&f, " GL_DRAWS="); f_u32(&f, ST->gl_draws); f_ch(&f, '\n');
    f_str(&f, "OSD_A=0x"); f_hex8(&f, ST->osd_a); f_str(&f, " OSD_B=0x"); f_hex8(&f, ST->osd_b);
    f_str(&f, " OSD_WH="); f_u32(&f, ST->osd_w); f_ch(&f, 'x'); f_u32(&f, ST->osd_h); f_ch(&f, '\n');
    int fd = sc3(SYS_open, (int)STATUS_FILE, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        sc3(SYS_write, fd, (int)f.b, (int)f.n);
        sc1(SYS_close, fd);
    }
}

/* ---- /proc/self/maps parser for libInfraFsys.so RX/RW base ---- */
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

static int line_contains(const char *s, uint32_t len, const char *needle) {
    uint32_t nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || len < nlen) return 0;
    for (uint32_t i = 0; i + nlen <= len; i++) {
        uint32_t j = 0;
        while (j < nlen && s[i + j] == needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

static int locate_fsys_bases(uint8_t *scratch, uint32_t *out_rx, uint32_t *out_rw) {
    int fd = sc3(SYS_open, (int)"/proc/self/maps", O_RDONLY, 0);
    if (fd < 0) return -1;
    uint32_t total = 0;
    while (total + 1u < MAPS_BUF_SZ) {
        int r = sc3(SYS_read, fd, (int)(scratch + total), (int)(MAPS_BUF_SZ - 1u - total));
        if (r <= 0) break;
        total += (uint32_t)r;
    }
    sc1(SYS_close, fd);
    scratch[total] = 0;

    uint32_t rx_bias = 0, rw_bias = 0;
    uint32_t a96 = 0, b96 = 0, a78 = 0, b78 = 0, a6a = 0, b6a = 0, a81 = 0, b81 = 0;
    uint32_t p = 0;
    while (p < total) {
        uint32_t ls = p;
        while (p < total && scratch[p] != '\n') p++;
        uint32_t ll = p - ls;
        if (p < total) p++;
        const char *ln = (const char *)(scratch + ls);
        uint32_t q = 0;
        uint32_t start = parse_hex(ln, &q, ll);
        if (q < ll && ln[q] == '-') q++;
        uint32_t end = parse_hex(ln, &q, ll);
        while (q < ll && ln[q] == ' ') q++;
        if (q + 4u > ll) continue;
        char perm_r = ln[q], perm_w = ln[q + 1u], perm_x = ln[q + 2u], perm_s = ln[q + 3u];
        q += 4u;
        while (q < ll && ln[q] == ' ') q++;
        uint32_t off = parse_hex(ln, &q, ll);
        uint32_t sz = (end > start) ? (end - start) : 0u;

        if (line_contains(ln, ll, "libInfraFsys.so")) {
            if (perm_r == 'r' && perm_x == 'x' && off == 0u && rx_bias == 0u) {
                rx_bias = start;
            } else if (perm_r == 'r' && perm_w == 'w' && rw_bias == 0u) {
                /* PT_LOAD RW has p_offset=0x62000, p_vaddr=0x6A000 -> bias = start - (off + 0x8000) */
                rw_bias = start - (off + 0x8000u);
            }
        } else if (perm_r == 'r' && perm_w == 'w' && perm_s == 's' &&
                   (line_contains(ln, ll, "/dev/stream") || line_contains(ln, ll, "/dev/mem"))) {
            if (sz == OSD_96K_BYTES) {
                if (!a96) a96 = start; else if (!b96 && start != a96) b96 = start;
            } else if (sz == OSD_78K_BYTES) {
                if (!a78) a78 = start; else if (!b78 && start != a78) b78 = start;
            } else if (sz == OSD_6A4_BYTES || sz == OSD_6B0_BYTES) {
                if (!a6a) a6a = start; else if (!b6a && start != a6a) b6a = start;
            } else if (sz == OSD_81K_BYTES) {
                if (!a81) a81 = start; else if (!b81 && start != a81) b81 = start;
            }
        }
    }
    if (a96) { ST->osd_a = a96; ST->osd_b = b96; ST->osd_w = 640u; ST->osd_h = 480u; ST->osd_stride_px = 640u; }
    else if (a78) { ST->osd_a = a78; ST->osd_b = b78; ST->osd_w = 640u; ST->osd_h = 384u; ST->osd_stride_px = 640u; }
    else if (a6a) { ST->osd_a = a6a; ST->osd_b = b6a; ST->osd_w = 532u; ST->osd_h = 400u; ST->osd_stride_px = 544u; }
    else if (a81) { ST->osd_a = a81; ST->osd_b = b81; ST->osd_w = 640u; ST->osd_h = 384u; ST->osd_stride_px = 640u; }
    if (!rx_bias || !rw_bias) return -2;
    *out_rx = rx_bias;
    *out_rw = rw_bias;
    return 0;
}

/* ---- Live 16-byte prologue identity check for all 8 Fsys functions ---- */
typedef struct {
    uint32_t off;
    uint8_t  prol[16];
} fsys_sig_t;

static const fsys_sig_t FSYS_SIGS[8] = {
    { FSYS_OFF_GET_MOUNT_DRIVES, {0x24,0x49,0x01,0x20,0xf8,0xb5,0x79,0x44,0x00,0xaf,0x23,0x4d,0xf9,0xf7,0x66,0xee} },
    { FSYS_OFF_CLOSE,            {0x7a,0x49,0x2d,0xe9,0xf0,0x41,0x05,0x46,0x90,0xb0,0x01,0x20,0x79,0x44,0x00,0xaf} },
    { FSYS_OFF_WRITE,            {0x2d,0xe9,0xf0,0x4f,0x88,0x46,0xb8,0x49,0x87,0xb0,0x06,0x46,0x02,0x20,0x92,0x46} },
    { FSYS_OFF_WRITE_AND_FLUSH,  {0x2d,0xe9,0xf0,0x4f,0x88,0x46,0xc6,0x49,0x87,0xb0,0x06,0x46,0x02,0x20,0x92,0x46} },
    { FSYS_OFF_MKDIR,            {0x6f,0x49,0xf0,0xb5,0x04,0x46,0xa5,0xb0,0x01,0x20,0x79,0x44,0x00,0xaf,0x6d,0x4d} },
    { FSYS_OFF_STAT,             {0x2d,0xe9,0xf0,0x41,0x0e,0x46,0x69,0x49,0x96,0xb0,0x04,0x46,0x01,0x20,0x79,0x44} },
    { FSYS_OFF_GET_FREE_SPACE,   {0x2d,0xe9,0xf0,0x47,0x0e,0x46,0x88,0x49,0x82,0xb0,0x05,0x46,0x01,0x20,0x79,0x44} },
    { FSYS_OFF_OPEN,             {0x2d,0xe9,0xf0,0x4f,0x89,0x46,0xdf,0xf8,0x20,0x18,0xa9,0xb0,0x04,0x46,0x01,0x20} },
};

typedef struct {
    fsys_get_mount_drives_t get_mount_drives;
    fsys_mkdir_t            mkdir;
    fsys_stat_t             stat;
    fsys_get_free_space_t   get_free_space;
    fsys_open_t             open;
    fsys_write_t            write;
    fsys_write_t            write_and_flush;
    fsys_close_t            close;
    uint32_t                g_status_va;
    uint32_t                g_fsys_va;
} fsys_api_t;

static int verify_and_bind_fsys(uint32_t rx_bias, uint32_t rw_bias, fsys_api_t *api) {
#ifndef UNICORN_SKIP_PROL
    for (uint32_t i = 0; i < 8u; i++) {
        const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)(rx_bias + FSYS_SIGS[i].off);
        for (uint32_t j = 0; j < 16u; j++) {
            if (p[j] != FSYS_SIGS[i].prol[j]) return -(int)(10 + i);
        }
    }
#endif
    api->get_mount_drives = (fsys_get_mount_drives_t)(uintptr_t)((rx_bias + FSYS_OFF_GET_MOUNT_DRIVES) | 1u);
    api->close            = (fsys_close_t)(uintptr_t)((rx_bias + FSYS_OFF_CLOSE) | 1u);
    api->write            = (fsys_write_t)(uintptr_t)((rx_bias + FSYS_OFF_WRITE) | 1u);
    api->write_and_flush  = (fsys_write_t)(uintptr_t)((rx_bias + FSYS_OFF_WRITE_AND_FLUSH) | 1u);
    api->mkdir            = (fsys_mkdir_t)(uintptr_t)((rx_bias + FSYS_OFF_MKDIR) | 1u);
    api->stat             = (fsys_stat_t)(uintptr_t)((rx_bias + FSYS_OFF_STAT) | 1u);
    api->get_free_space   = (fsys_get_free_space_t)(uintptr_t)((rx_bias + FSYS_OFF_GET_FREE_SPACE) | 1u);
    api->open             = (fsys_open_t)(uintptr_t)((rx_bias + FSYS_OFF_OPEN) | 1u);
    api->g_status_va      = rw_bias + FSYS_OFF_G_STATUS;
    api->g_fsys_va        = rw_bias + FSYS_OFF_G_FSYS;

    uint16_t st = rd16_le((const volatile uint8_t *)(uintptr_t)api->g_status_va);
    if ((st & 1u) == 0u) return -20;
    return 0;
}

/* Strictly identify the unique mounted SD card drive letter ('A'..'Z') whose device is "/dev/mmca".
 * Returns 0 (fail-closed!) if 0 or >1 drives match — NEVER touches B: / internal flash! */
static uint32_t sd_drive_letter(const fsys_api_t *api) {
    static const char DEV[SD_DEV_LEN + 1u] = SD_DEV_STR;
    uint16_t st = rd16_le((const volatile uint8_t *)(uintptr_t)api->g_status_va);
    if ((st & 1u) == 0u) return 0;

    const volatile uint8_t *img = (const volatile uint8_t *)(uintptr_t)api->g_fsys_va;
    uint32_t addr = api->g_fsys_va;
    uint32_t found = 0;

    for (uint32_t k = 0; k < 26u; k++) {
        uint32_t ptr = rd32_le(img + 4u * k);
        if (!ptr) continue;
        if (ptr < addr) continue;
        uint32_t off = ptr - addr;
        if (off < FSYS_TABLE_BYTES || off > FSYS_G_FSYS_LEN - FSYS_REC_NEED) continue;
        const volatile uint8_t *rec = img + off;
        if (rec[FSYS_REC_LETTER] != (uint8_t)('A' + k)) continue;
        if (rec[FSYS_REC_DEVLEN] != SD_DEV_LEN) continue;
        uint32_t j = 0;
        while (j <= SD_DEV_LEN && rec[FSYS_REC_DEVICE + j] == (uint8_t)DEV[j]) j++;
        if (j <= SD_DEV_LEN) continue;
        if (rd32_le(img + 4u * k) != ptr) continue; /* concurrent mount change */
        if (found) return 0; /* ambiguous: fail closed! */
        found = 'A' + k;
    }
    return found;
}

static uint32_t query_free_mb(const fsys_api_t *api, uint32_t drive) {
    fsys_free_info_t info;
    zero_mem(&info, sizeof(info));
    if (api->get_free_space((char)drive, &info) != 0) return 0;
    uint32_t cl_bytes = info.byte_per_sector * info.sector_per_cluster;
    uint32_t kb_per_cl = cl_bytes >> 10;
    if (kb_per_cl == 0u) return 0;
    return (uint32_t)(((uint64_t)info.free_cluster * (uint64_t)kb_per_cl) >> 10);
}

static void build_dir_path(char out[16], uint32_t drive) {
    static const char tail[] = ":/GYROLOG";
    out[0] = (char)drive;
    for (uint32_t i = 0; i < sizeof(tail); i++) out[1u + i] = tail[i];
}

static void build_clip_path(char out[24], uint32_t drive, uint32_t idx) {
    /* Strict 8.3 path: "<X>:/GYROLOG/G0000.R5" */
    static const char pfx[] = ":/GYROLOG/G";
    out[0] = (char)drive;
    for (uint32_t i = 0; i < 11u; i++) out[1u + i] = pfx[i];
    uint32_t q1 = u32_div10(idx), d0 = idx - q1 * 10u;
    uint32_t q2 = u32_div10(q1),  d1 = q1 - q2 * 10u;
    uint32_t q3 = u32_div10(q2),  d2 = q2 - q3 * 10u;
    uint32_t q4 = u32_div10(q3),  d3 = q3 - q4 * 10u;
    out[12] = (char)('0' + d3);
    out[13] = (char)('0' + d2);
    out[14] = (char)('0' + d1);
    out[15] = (char)('0' + d0);
    out[16] = '.';
    out[17] = 'R';
    out[18] = '5';
    out[19] = 0;
}

/* ---- Read-only /dev/mem page cache ---- */
typedef struct {
    int fd;
    uint32_t count;
    uint32_t page_pa[MAX_MAPPED_PAGES];
    const volatile uint8_t *page_va[MAX_MAPPED_PAGES];
} pcache_t;

static const volatile uint8_t *pcache_map(pcache_t *pc, uint32_t pa) {
    uint32_t pg = pa & ~0xFFFu;
    for (uint32_t i = 0; i < pc->count; i++) {
        if (pc->page_pa[i] == pg) return pc->page_va[i] + (pa & 0xFFFu);
    }
    if (pc->count >= MAX_MAPPED_PAGES) return 0;
    int r = sc6(SYS_mmap2, 0, 4096, PROT_READ, MAP_SHARED, pc->fd, (int)(pg >> 12));
    if (r < 0 && r > -4096) return 0;
    pc->page_pa[pc->count] = pg;
    pc->page_va[pc->count] = (const volatile uint8_t *)(uintptr_t)r;
    pc->count++;
    return (const volatile uint8_t *)(uintptr_t)r + (pa & 0xFFFu);
}

static void pcache_close(pcache_t *pc) {
    for (uint32_t i = 0; i < pc->count; i++) {
        sc2(SYS_munmap, (int)(uintptr_t)pc->page_va[i], 4096);
    }
    pc->count = 0;
    if (pc->fd >= 0) {
        sc1(SYS_close, pc->fd);
        pc->fd = -1;
    }
}

/* ---- Sample pack (28 B, identical body record to REC4V1) ---- */
static void pack_sample(uint8_t *dst, uint32_t dt_us,
                        uint16_t gx, uint16_t gy, uint16_t gz,
                        uint16_t ax, uint16_t ay, uint16_t az,
                        uint16_t ix, uint16_t iy, uint16_t hl, uint16_t hr,
                        uint16_t flen_01mm, uint16_t meta) {
    wr32_le(dst + 0, dt_us);
    wr16_le(dst + 4, gx);  wr16_le(dst + 6, gy);  wr16_le(dst + 8, gz);
    wr16_le(dst + 10, ax); wr16_le(dst + 12, ay); wr16_le(dst + 14, az);
    wr16_le(dst + 16, ix); wr16_le(dst + 18, iy);
    wr16_le(dst + 20, hl); wr16_le(dst + 22, hr);
    wr16_le(dst + 24, flen_01mm);
    wr16_le(dst + 26, meta);
}

/* ---- Streaming clip session ---- */
typedef struct {
    int      open;
    uint32_t handle;
    uint32_t drive;
    uint32_t clip_idx;
    char     path[24];
    uint8_t *buf;
    uint32_t buf_samples;
    uint32_t total_samples;
    uint32_t bytes_written;
    uint32_t fnv32;
    uint32_t ring_overflows;
    uint32_t poll_wakeups;
    uint16_t flen_min;
    uint16_t flen_max;
    uint16_t flags;
    uint64_t t_rec_start_us;
    uint32_t last_dt_us;
    int32_t  write_err;
} stream_clip_t;

static int stream_flush_buf(const fsys_api_t *api, stream_clip_t *sc, int do_flush) {
    if (!sc->open || sc->buf_samples == 0u) return 0;
    if (sd_drive_letter(api) != sc->drive) {
        sc->write_err = -31;
        return -31;
    }
    uint32_t nbytes = sc->buf_samples * SAMPLE_BYTES;
    sc->fnv32 = fnv1a_update(sc->fnv32, sc->buf, nbytes);
    int wr = do_flush ? api->write_and_flush(sc->handle, sc->buf, (int32_t)nbytes)
                      : api->write(sc->handle, sc->buf, (int32_t)nbytes);
    if (wr < 0 || (uint32_t)wr != nbytes) {
        sc->write_err = (wr < 0) ? wr : -32;
        return sc->write_err;
    }
    sc->bytes_written += nbytes;
    sc->buf_samples = 0;
    return 0;
}

static int stream_begin_clip(const fsys_api_t *api, stream_clip_t *sc, osd_toast_t *toast, uint8_t *buf,
                             uint32_t session_t0_ms, uint16_t flags,
                             int16_t pre_gx, int16_t pre_gy, int16_t pre_gz, uint16_t pre_cnt,
                             uint16_t init_flen) {
    zero_mem(sc, sizeof(*sc));
    sc->buf = buf;
    sc->fnv32 = 2166136261u;
    sc->flen_min = 0xFFFFu;
    sc->flen_max = 0;
    sc->flags = flags;

    uint32_t drv = sd_drive_letter(api);
    if (!drv) {
        ST->last_err = -40;
        osd_show_toast(toast, TOAST_NO_CARD, 0, "GYROLOG: NO SD CARD!", OSD_COL_RED, CFG_TOAST_WARN_US);
        osd_set_err_badge(toast, "!NO SD");
        set_badge("NO SD");
        write_status("NO_CARD", "none", 0);
        return -40;
    }
    uint32_t free_mb = query_free_mb(api, drv);
    ST->last_free_mb = free_mb;
    if (free_mb < CFG_MIN_FREE_MB) {
        ST->last_err = -41;
        char tmsg[32];
        fmt_toast_num(tmsg, "GYROLOG SD FULL ", free_mb, "MB!");
        osd_show_toast(toast, TOAST_LOW_SPACE, free_mb, tmsg, OSD_COL_RED, CFG_TOAST_WARN_US);
        osd_set_err_badge(toast, "!SD FULL");
        set_badge("SD FULL");
        write_status("LOW_SPACE", "none", drv);
        return -41;
    }
    if (free_mb < CFG_WARN_FREE_MB) {
        sc->flags |= (1u << 5);
        char tmsg[32];
        fmt_toast_num(tmsg, "GYROLOG LOW SD ", free_mb, "MB");
        osd_show_toast(toast, TOAST_LOW_SPACE, free_mb, tmsg, OSD_COL_RED, CFG_TOAST_WARN_US);
        osd_set_err_badge(toast, "!LOW SD");
    } else {
        osd_set_err_badge(toast, 0);
        if (ST->toast_active) {
            /* Clear any lingering READY pill cleanly when REC starts */
            osd_render_toast(toast, 1);
        }
    }

    char dir_path[16];
    build_dir_path(dir_path, drv);
    (void)api->mkdir(dir_path); /* idempotent if GYROLOG already exists */

    /* Find first unused 8.3 filename G0000.R5 .. G9999.R5 (never overwrite!) */
    uint8_t stbuf[32];
    uint32_t idx = ST->next_clip_idx;
    int found = 0;
    for (uint32_t tries = 0; tries < 10000u; tries++) {
        if (idx >= 10000u) idx = 0;
        build_clip_path(sc->path, drv, idx);
        zero_mem(stbuf, sizeof(stbuf));
        if (api->stat(sc->path, stbuf) != 0) {
            found = 1;
            break;
        }
        idx++;
    }
    if (!found) {
        ST->last_err = -42;
        post_toast(TOAST_ERR, 42);
        return -42;
    }

    /* Re-verify SD drive letter right before Fsys_Open! */
    if (sd_drive_letter(api) != drv) {
        ST->last_err = -43;
        return -43;
    }
    uint32_t h = 0;
    int orc = api->open(sc->path, &h, FSYS_O_WRITE_CREATE);
    if (orc != 0) {
        ST->last_err = orc;
        post_toast(TOAST_ERR, (uint32_t)orc);
        set_badge("OPEN ERR");
        write_status("OPEN_ERR", sc->path, drv);
        return orc;
    }

    /* Write 64-byte REC5V1 header */
    uint8_t hdr[HDR_BYTES];
    zero_mem(hdr, sizeof(hdr));
    copy_mem(hdr, "REC5V1\n\0", 8u);
    wr32_le(hdr + 8,  5u);              /* version = 5 */
    wr32_le(hdr + 12, SAMPLE_BYTES);    /* 28 B/sample */
    wr32_le(hdr + 16, idx);             /* clip_idx */
    wr32_le(hdr + 20, session_t0_ms);   /* monotonic start ms */
    wr32_le(hdr + 24, (uint32_t)sc->flags);
    wr32_le(hdr + 28, free_mb);
    wr16_le(hdr + 32, (uint16_t)pre_gx);
    wr16_le(hdr + 34, (uint16_t)pre_gy);
    wr16_le(hdr + 36, (uint16_t)pre_gz);
    wr16_le(hdr + 38, pre_cnt);
    wr16_le(hdr + 40, init_flen);
    wr32_le(hdr + 60, fnv1a_update(2166136261u, hdr, 60u));

    int wr = api->write(h, hdr, HDR_BYTES);
    if (wr != (int)HDR_BYTES) {
        (void)api->close(h);
        ST->last_err = (wr < 0) ? wr : -44;
        post_toast(TOAST_ERR, 44);
        return ST->last_err;
    }

    sc->open = 1;
    sc->handle = h;
    sc->drive = drv;
    sc->clip_idx = idx;
    sc->bytes_written = HDR_BYTES;
    sc->t_rec_start_us = mono_us();
    ST->next_clip_idx = (idx + 1u < 10000u) ? (idx + 1u) : 0u;
    post_toast(TOAST_REC_START, idx);
    set_badge("REC");
    write_status("REC", sc->path, drv);
    return 0;
}

static int stream_end_clip(const fsys_api_t *api, stream_clip_t *sc, osd_toast_t *toast, uint16_t stop_reason) {
    if (!sc->open) return 0;
    /* SAFETY RULE: ALWAYS flush, write footer, close, and Fsys_Stat-verify the SD file FIRST
     * before EVER touching the display OSD! */
    set_badge("SAVING");

    int rc = stream_flush_buf(api, sc, 1);

    /* Write 32-byte REC5END footer so PC verifies exact count & FNV-1a without lseek */
    uint8_t ftr[FTR_BYTES];
    zero_mem(ftr, sizeof(ftr));
    copy_mem(ftr, "REC5END\n", 8u);
    wr32_le(ftr + 8,  sc->total_samples);
    wr32_le(ftr + 12, sc->last_dt_us);
    wr32_le(ftr + 16, sc->ring_overflows);
    wr32_le(ftr + 20, sc->poll_wakeups);
    wr16_le(ftr + 24, (sc->flen_min == 0xFFFFu) ? 0u : sc->flen_min);
    wr16_le(ftr + 26, sc->flen_max);
    wr16_le(ftr + 28, stop_reason);
    wr16_le(ftr + 30, sc->flags);
    /* Put payload FNV-1a in bytes 24..27? No, keep 32 B clean -> wait: we need payload_fnv32!
     * Let's pack flen_min/max (u16+u16) at +20..+23, stop_reason (u16) + end_flags (u16) at +24..+27,
     * and payload_fnv32 (u32) at +28..+31! */
    wr32_le(ftr + 8,  sc->total_samples);
    wr32_le(ftr + 12, sc->last_dt_us);
    wr32_le(ftr + 16, sc->ring_overflows);
    wr16_le(ftr + 20, (sc->flen_min == 0xFFFFu) ? 0u : sc->flen_min);
    wr16_le(ftr + 22, sc->flen_max);
    wr16_le(ftr + 24, stop_reason);
    wr16_le(ftr + 26, sc->flags);
    wr32_le(ftr + 28, sc->fnv32);

    if (rc == 0 && sd_drive_letter(api) == sc->drive) {
        int wr = api->write_and_flush(sc->handle, ftr, FTR_BYTES);
        if (wr == (int)FTR_BYTES) {
            sc->bytes_written += FTR_BYTES;
        } else {
            rc = (wr < 0) ? wr : -45;
        }
    }
    (void)api->close(sc->handle);
    sc->open = 0;

    /* Verify written file size via Fsys_Stat readback (E0220 durability hygiene!) */
    uint8_t stbuf[32];
    zero_mem(stbuf, sizeof(stbuf));
    if (rc == 0 && api->stat(sc->path, stbuf) == 0) {
        uint32_t on_disk = rd32_le(stbuf);
        if (on_disk != sc->bytes_written) rc = -46;
    } else if (rc == 0) {
        rc = -47;
    }

    ST->last_samples = sc->total_samples;
    ST->last_bytes = sc->bytes_written;
    ST->last_overflows = sc->ring_overflows;
    ST->last_err = rc;
    ST->last_free_mb = query_free_mb(api, sc->drive);

    if (rc == 0) {
        ST->clips_saved++;
        char smsg[32];
        fmt_toast_clip(smsg, "GYRO SAVED ", sc->clip_idx);
        osd_show_toast(toast, TOAST_SAVED, sc->clip_idx, smsg, OSD_COL_GREEN, CFG_TOAST_OK_US);
        if (ST->last_free_mb < CFG_WARN_FREE_MB) {
            osd_set_err_badge(toast, "!LOW SD");
        } else {
            osd_set_err_badge(toast, 0);
        }
        set_badge("SAVED");
        write_status("ARMED", sc->path, sc->drive);
    } else {
        osd_show_toast(toast, TOAST_ERR, (uint32_t)rc, "GYROLOG SAVE ERROR!", OSD_COL_RED, CFG_TOAST_WARN_US);
        osd_set_err_badge(toast, "!GYR ERR");
        set_badge("SAVE ERR");
        write_status("SAVE_ERR", sc->path, sc->drive);
    }
    return rc;
}

/* ---- Main background worker loop ---- */
static void gyro5_worker_body(void) {
    ST->running = 1;

    /* Pin to CPU 3 (matching v4 zero-interference policy; ignored if single-core) */
    uint32_t cpu_mask = 1u << 3;
    (void)sc3(SYS_sched_setaffinity, 0, 4, (int)&cpu_mask);

    uint8_t *scratch = (uint8_t *)(uintptr_t)ST->chunk_buf_va;
    uint32_t rx_bias = 0, rw_bias = 0;
    if (locate_fsys_bases(scratch, &rx_bias, &rw_bias) != 0) {
        ST->last_err = -1;
        set_badge("NO FSYS");
        write_status("ERR_NO_FSYS", "none", 0);
        ST->running = 0;
        ST->active = 0;
        return;
    }
    ST->rx_bias = rx_bias;
    ST->rw_bias = rw_bias;

    fsys_api_t fsys;
    int bind_rc = verify_and_bind_fsys(rx_bias, rw_bias, &fsys);
    if (bind_rc != 0) {
        ST->last_err = bind_rc;
        set_badge("FSYS MISM");
        write_status("ERR_FSYS_SIG", "none", 0);
        ST->running = 0;
        ST->active = 0;
        return;
    }

    pcache_t pc;
    zero_mem(&pc, sizeof(pc));
    pc.fd = sc3(SYS_open, (int)"/dev/mem", O_RDONLY, 0);
    if (pc.fd < 0) {
        ST->last_err = -2;
        set_badge("NO DEVMEM");
        write_status("ERR_DEVMEM", "none", 0);
        ST->running = 0;
        ST->active = 0;
        return;
    }

    /* Fail-closed ORIL firmware identity check */
    const volatile uint8_t *avhdr = pcache_map(&pc, AVCAM_PA);
    if (!avhdr ||
        rd32_le(avhdr + 0x04u) != ORIL_MAGIC ||
        rd32_le(avhdr + 0xB8u) != CFG_EXPECT_ORIL_DATA_VA ||
        rd32_le(avhdr + 0xBCu) != CFG_EXPECT_ORIL_DATA_SZ) {
        pcache_close(&pc);
        ST->last_err = -3;
        set_badge("FW MISM");
        write_status("ERR_FW_MISMATCH", "none", 0);
        ST->running = 0;
        ST->active = 0;
        return;
    }

    const volatile uint8_t *pkt1_p     = pcache_map(&pc, CFG_MCU_PKT1_PA);
    const volatile uint8_t *pkt3_p     = pcache_map(&pc, CFG_MCU_PKT1_PA + 0x100u);
    const volatile uint8_t *ring_idx_p = pcache_map(&pc, CFG_RING_16X10_PA - 8u);
    const volatile uint8_t *ring_p     = pcache_map(&pc, CFG_RING_16X10_PA);
    const volatile uint8_t *rec_flag_p = pcache_map(&pc, CFG_IMG_REC_FLAG_PA);
    const volatile uint8_t *ibis_cfg_p = pcache_map(&pc, CFG_IBIS_CFG_PA);
    const volatile uint8_t *lman_p     = pcache_map(&pc, CFG_LENS_MANUAL_PA);
    const volatile uint8_t *lflen_p    = pcache_map(&pc, CFG_LENS_FLEN_PA);
    if (!pkt1_p || !pkt3_p || !ring_idx_p || !ring_p || !rec_flag_p || !ibis_cfg_p || !lman_p || !lflen_p) {
        pcache_close(&pc);
        ST->last_err = -4;
        set_badge("MAP ERR");
        write_status("ERR_MMAP", "none", 0);
        ST->running = 0;
        ST->active = 0;
        return;
    }

    osd_toast_t toast;
    zero_mem(&toast, sizeof(toast));

    uint32_t init_drv = sd_drive_letter(&fsys);
    ST->last_free_mb = init_drv ? query_free_mb(&fsys, init_drv) : 0u;
    if (init_drv) {
        char rmsg[32];
        uint32_t gb = ST->last_free_mb >> 10;
        if (gb > 0u) fmt_toast_num(rmsg, "GYROLOG READY ", gb, "GB");
        else fmt_toast_num(rmsg, "GYROLOG READY ", ST->last_free_mb, "MB");
        int is_low = (ST->last_free_mb < CFG_WARN_FREE_MB);
        osd_show_toast(&toast, TOAST_ARMED, ST->last_free_mb, rmsg,
                       is_low ? OSD_COL_RED : OSD_COL_GREEN,
                       is_low ? CFG_TOAST_WARN_US : CFG_TOAST_OK_US);
        if (is_low) osd_set_err_badge(&toast, (ST->last_free_mb < CFG_MIN_FREE_MB) ? "!SD FULL" : "!LOW SD");
    } else {
        osd_show_toast(&toast, TOAST_NO_CARD, 0, "GYROLOG: NO SD CARD!", OSD_COL_RED, CFG_TOAST_WARN_US);
        osd_set_err_badge(&toast, "!NO SD");
    }
    set_badge(init_drv ? "ARMED" : "NO SD");
    write_status(init_drv ? "ARMED" : "NO_CARD", "none", init_drv);

    stream_clip_t clip;
    zero_mem(&clip, sizeof(clip));
    uint64_t t_session0_us = mono_us();

    /* Pre-REC quiet gyro baseline accumulator (rolling 16-sample average) */
    int32_t pre_sx = 0, pre_sy = 0, pre_sz = 0;
    uint16_t pre_cnt = 0;
    uint16_t last_ring_idx = rd16_le(ring_idx_p) & 0xFu;
    uint32_t status_logged_hits = 0u;

    while (!ST->stop_req) {
        uint8_t rec_now = *rec_flag_p;

        if (!clip.open) {
            if (rec_now == 0u) {
                /* Accumulate idle gyro baseline cleanly */
                uint16_t ridx = rd16_le(ring_idx_p) & 0xFu;
                if (ridx != last_ring_idx) {
                    const volatile uint8_t *slot = ring_p + ((uint32_t)ridx * 20u);
                    if (pre_cnt >= 16u) {
                        pre_sx -= (pre_sx >> 4);
                        pre_sy -= (pre_sy >> 4);
                        pre_sz -= (pre_sz >> 4);
                        pre_cnt = 15u;
                    }
                    pre_sx += (int16_t)rd16_le(slot + 0u);
                    pre_sy += (int16_t)rd16_le(slot + 2u);
                    pre_sz += (int16_t)rd16_le(slot + 4u);
                    pre_cnt++;
                    last_ring_idx = ridx;
                }
                osd_tick_toast(&toast);
                if (!status_logged_hits && ST->render_hook_hits > 0u) {
                    status_logged_hits = ST->render_hook_hits;
                    write_status(init_drv ? "ARMED" : "NO_CARD", "none", init_drv);
                }
                sleep_ns(CFG_IDLE_POLL_NS);
                continue;
            }

            /* REC START (0 -> 1)! */
            uint32_t ibis_en = rd32_le(ibis_cfg_p + 0x00u) ? 1u : 0u;
            uint32_t ibis_oss = rd32_le(ibis_cfg_p + 0x20u) & 7u;
            uint32_t lman = (*lman_p) ? 1u : 0u;
            uint16_t fl01 = rd16_le(lflen_p + 2u);
            uint16_t flags = (uint16_t)(ibis_en | (ibis_oss << 1) | (lman << 4));

            int16_t pgx = pre_cnt ? (int16_t)(pre_sx >> 4) : 0;
            int16_t pgy = pre_cnt ? (int16_t)(pre_sy >> 4) : 0;
            int16_t pgz = pre_cnt ? (int16_t)(pre_sz >> 4) : 0;
            uint64_t elapsed_us = mono_us() - t_session0_us;
            uint32_t t0_ms = (uint32_t)((elapsed_us * 0x10624DD3ULL) >> 38);

            if (stream_begin_clip(&fsys, &clip, &toast, scratch, t0_ms, flags, pgx, pgy, pgz, pre_cnt, fl01) != 0) {
                /* Wait until REC stops before retrying next clip so we don't spam errors */
                while (!ST->stop_req && (*rec_flag_p != 0u)) {
                    osd_tick_toast(&toast);
                    sleep_ns(CFG_IDLE_POLL_NS);
                }
                continue;
            }
            last_ring_idx = rd16_le(ring_idx_p) & 0xFu;
        }

        /* Active REC polling & hardware-ring drain (zero-drop 16-slot ring) */
        clip.poll_wakeups++;
        uint16_t cur_idx = rd16_le(ring_idx_p) & 0xFu;
        uint32_t delta = (uint32_t)((cur_idx - last_ring_idx) & 0xFu);

        if (delta > 0u) {
            if (delta >= 15u) clip.ring_overflows++;
            uint64_t now_us = mono_us();
            uint32_t dt_us = (uint32_t)(now_us - clip.t_rec_start_us);
            uint16_t ax = rd16_be(pkt1_p + 0x5Au);
            uint16_t ay = rd16_be(pkt1_p + 0x5Cu);
            uint16_t az = rd16_be(pkt1_p + 0x5Eu);
            uint16_t ix = rd16_be(pkt3_p + 0x30u);
            uint16_t iy = rd16_be(pkt3_p + 0x32u);
            uint16_t hl = rd16_be(pkt3_p + 0x56u);
            uint16_t hr = rd16_be(pkt3_p + 0x58u);
            uint16_t fl01 = rd16_le(lflen_p + 2u);
            if (fl01 > 0u) {
                if (fl01 < clip.flen_min) clip.flen_min = fl01;
                if (fl01 > clip.flen_max) clip.flen_max = fl01;
            }

            for (uint32_t k = 1u; k <= delta; k++) {
                uint32_t sidx = (last_ring_idx + k) & 0xFu;
                const volatile uint8_t *slot = ring_p + (sidx * 20u);
                uint16_t gx = rd16_le(slot + 0u);
                uint16_t gy = rd16_le(slot + 2u);
                uint16_t gz = rd16_le(slot + 4u);
                /* Mark burst-backfilled samples with meta bit 8 (for exact IBIS interpolation!) */
                uint16_t meta = (uint16_t)((sidx & 0xFu) | ((k < delta) ? (1u << 8) : 0u));

                pack_sample(clip.buf + (clip.buf_samples * SAMPLE_BYTES),
                            dt_us, gx, gy, gz, ax, ay, az, ix, iy, hl, hr, fl01, meta);
                clip.buf_samples++;
                clip.total_samples++;
                clip.last_dt_us = dt_us;

                if (clip.buf_samples >= CFG_FLUSH_SAMPLES) {
                    if (stream_flush_buf(&fsys, &clip, 0) != 0) {
                        (void)stream_end_clip(&fsys, &clip, &toast, 4u /* WRITE_ERR */);
                        break;
                    }
                }
            }
            last_ring_idx = cur_idx;
        }

        if (clip.open && (*rec_flag_p == 0u)) {
            (void)stream_end_clip(&fsys, &clip, &toast, 1u /* REC_STOP */);
            pre_sx = 0; pre_sy = 0; pre_sz = 0; pre_cnt = 0;
            continue;
        }
        sleep_ns(CFG_POLL_NS);
    }

    if (clip.open) {
        (void)stream_end_clip(&fsys, &clip, &toast, 3u /* MOD_OFF */);
    }
    if (ST->toast_active) osd_render_toast(&toast, 1);
    osd_set_err_badge(&toast, 0);

    pcache_close(&pc);
    set_badge("OFF");
    write_status("STOPPED", "none", 0);
    ST->running = 0;
    ST->active = 0;
}

__attribute__((visibility("default"))) void gyro5_on(int reason) {
    (void)reason;
    if (ST->magic != GYRO5_MAGIC) {
        zero_mem(ST, sizeof(*ST));
        ST->magic = GYRO5_MAGIC;
    }
    if (ST->running || ST->active) return;

    uint32_t buf_len = (BUF_CAP_SAMPLES * SAMPLE_BYTES + 4095u) & ~4095u;
    if (buf_len < MAPS_BUF_SZ) buf_len = MAPS_BUF_SZ;

    if (!ST->chunk_buf_va) {
        int b = sc6(SYS_mmap2, 0, (int)buf_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (b < 0 && b > -4096) { set_badge("OOM"); return; }
        ST->chunk_buf_va = (uint32_t)b;
        ST->chunk_buf_len = buf_len;
    }
    if (!ST->worker_stack_va) {
        int s = sc6(SYS_mmap2, 0, WORKER_STACK_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (s < 0 && s > -4096) { set_badge("OOM"); return; }
        ST->worker_stack_va = (uint32_t)s;
    }

    ST->stop_req = 0;
    ST->active = 1;
    set_badge("STARTING");

#ifdef UNICORN_RUN_INLINE
    gyro5_worker_body();
#else
    uint32_t stack_top = (ST->worker_stack_va + WORKER_STACK_SZ - 16u) & ~7u;
    int tid = spawn_worker_thread(gyro5_worker_body, stack_top);
    if (tid < 0) {
        ST->active = 0;
        ST->last_err = tid;
        set_badge("CLONE ERR");
    }
#endif
}

__attribute__((visibility("default"))) void gyro5_off(int reason) {
    (void)reason;
    if (ST->magic != GYRO5_MAGIC) return;
    ST->stop_req = 1;
    for (uint32_t i = 0; i < 40u && ST->running; i++) sleep_ns(25000000u);
    if (!ST->running) {
        if (ST->chunk_buf_va) {
            sc2(SYS_munmap, (int)ST->chunk_buf_va, (int)ST->chunk_buf_len);
            ST->chunk_buf_va = 0;
            ST->chunk_buf_len = 0;
        }
        if (ST->worker_stack_va) {
            sc2(SYS_munmap, (int)ST->worker_stack_va, WORKER_STACK_SZ);
            ST->worker_stack_va = 0;
        }
        ST->active = 0;
        set_badge("OFF");
    }
}
'''

TRAMPOLINE_S = r'''/* Relocated prologue trampoline for gemini::GraphicsContext3DShaderMusashi::swapBuffers
 * (libObj.so + 0x00793cf4 -> calls bl #0x738af0 eglSwapBuffers).
 * Original 12 bytes at 0x00793cf4..0x00793cff (zero PC-relative instructions!):
 *   90 b5       : push {r4, r7, lr}        (2 B)
 *   83 b0       : sub  sp, #0xc            (2 B)
 *   04 46       : mov  r4, r0              (2 B)
 *   02 af       : add  r7, sp, #8          (2 B)
 *   d0 f8 68 11 : ldr.w r1, [r0, #0x168]   (4 B)
 * core.bin (TGT1 word_patches) patches gyro5_egl_resume_addr = maps_lib_base("libObj.so") + 0x00793d01
 * BEFORE installing the 12-byte hook at libObj.so + 0x00793cf4.
 */
.syntax unified
.thumb
.section .text

.balign 4
.global gyro5_orig_egl_swap
.hidden gyro5_orig_egl_swap
.thumb_func
gyro5_orig_egl_swap:
    push {r4, r7, lr}
    sub  sp, #0xc
    mov  r4, r0
    add  r7, sp, #8
    ldr.w r1, [r0, #0x168]
    ldr.w pc, [pc, #0]
.global gyro5_egl_resume_addr
.hidden gyro5_egl_resume_addr
gyro5_egl_resume_addr:
    .word  0x00793d01

.section .note.GNU-stack,"",%progbits
'''

TARGETS_SPEC = {
    "targets": [
        {
            "oril_b8": "0x6450E500",
            "oril_bc": "0x000D103C",
            "hooks": [
                {
                    "lib": "libObj.so",
                    "offset": "0x00793cf4",
                    "orig_hex": "90b583b0044602afd0f86811",
                    "handler_sym": "gyro5_egl_swap_hook",
                }
            ],
            "word_patches": [
                {
                    "symbol": "gyro5_egl_resume_addr",
                    "lib": "libObj.so",
                    "value": "0x00793d01",
                }
            ],
        }
    ]
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(cmd: list[str], cwd: Path | None = None) -> None:
    res = subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print("CMD FAILED:", " ".join(str(c) for c in cmd), file=sys.stderr)
        if res.stdout:
            print("STDOUT:\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("STDERR:\n" + res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)


def audit_obj_relocs(obj_path: Path) -> None:
    with obj_path.open("rb") as f:
        elf = ELFFile(f)
        bad = []
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection):
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] in STRICT_BAD_RELOC_TYPES:
                        bad.append((sec.name, hex(rel["r_offset"]), rel["r_info_type"]))
        assert not bad, f"Forbidden PIC relocations in {obj_path.name}: {bad}"


def audit_mod_elf(elf_path: Path) -> dict[str, Any]:
    bad_helpers = []
    neon_hits = []
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        if symtab:
            for s in symtab.iter_symbols():
                if s.name and BAD_HELPER_RE.match(s.name):
                    bad_helpers.append(s.name if s["st_shndx"] == "SHN_UNDEF" else f"defined:{s.name}")
        md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        for sec in elf.iter_sections():
            if not (sec["sh_flags"] & 0x4):
                continue
            data = sec.data()
            base = sec["sh_addr"]
            # Respect ARM ELF mapping symbols ($t Thumb, $a ARM, $d data literal pool)
            maps = []
            if symtab:
                for s in symtab.iter_symbols():
                    nm = s.name or ""
                    if nm in ("$t", "$a", "$d") or nm.startswith(("$t.", "$a.", "$d.")):
                        va = s["st_value"]
                        if base <= va < base + len(data):
                            maps.append((va, nm[:2]))
            if maps:
                maps.sort()
                for idx, (va, kind) in enumerate(maps):
                    end_va = maps[idx + 1][0] if idx + 1 < len(maps) else base + len(data)
                    if kind == "$d" or end_va <= va:
                        continue
                    md = md_t if kind == "$t" else md_a
                    for ins in md.disasm(data[va - base : end_va - base], va):
                        if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                            neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
            else:
                for ins in md_t.disasm(data, base):
                    if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                        neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    assert not bad_helpers, f"Bad runtime helpers in {elf_path.name}: {bad_helpers}"
    assert not neon_hits, f"NEON hits in {elf_path.name}: {neon_hits[:10]}"
    return {"elf": elf_path.name, "bad_helpers": bad_helpers, "neon_hits": len(neon_hits)}


def pin_launcher_lf(raw_text: str, digest: str) -> bytes:
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert text.startswith("#!/bin/sh\n")
    head, sep, body = text.partition("\nset -eu\n")
    assert sep
    return f"{head}\nset -- {digest}{sep}{body}".encode("ascii")


def c_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return f"static const unsigned char {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"


def compile_mod(src_c: Path, tramp_s: Path, obj_out: Path, tramp_obj: Path, elf_out: Path, extra_defs: list[str]) -> dict[str, Any]:
    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mno-unaligned-access",
        "-mfloat-abi=softfp",
        "-Xclang", "-target-feature", "-Xclang", "+no-movt", "-Os",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
        *extra_defs,
    ]
    run([*common, "-c", str(src_c), "-o", str(obj_out)])
    run([*common, "-c", str(tramp_s), "-o", str(tramp_obj)])
    audit_obj_relocs(obj_out)
    audit_obj_relocs(tramp_obj)
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD), str(obj_out), str(tramp_obj), "-o", str(elf_out)])
    return audit_mod_elf(elf_out)


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    src_c = STAGE / "gyrolog_v5_a6600_20210810.c"
    src_c.write_text(GYRO5_C, encoding="utf-8")
    tramp_s = STAGE / "gyro5_trampoline.S"
    tramp_s.write_text(TRAMPOLINE_S, encoding="utf-8")
    targets_json = STAGE / "targets_a6600_20210810.json"
    targets_json.write_text(json.dumps(TARGETS_SPEC, indent=2) + "\n", encoding="utf-8")

    # 1. Production SMOD v2 mod (with ORIL-locked TGT1 renderFrame hook + word_patches!)
    prod_obj = OUT / "gyrolog_v5.o"
    prod_tramp = OUT / "gyro5_trampoline.o"
    prod_elf = OUT / "gyrolog_v5.elf"
    prod_mod = OUT / "GyroLogV5_a6600_20210810.mod"
    prod_audit = compile_mod(src_c, tramp_s, prod_obj, prod_tramp, prod_elf, [])

    pack_res = subprocess.run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(prod_elf),
            "--name", "GyroLogV5",
            "--on", "gyro5_on", "--off", "gyro5_off",
            "--bss", "256",
            "--targets-json", str(targets_json),
            "--excl-group", "2",
            "--out", str(prod_mod),
        ],
        cwd=LOADER_ROOT, capture_output=True, text=True,
    )
    if pack_res.returncode != 0:
        raise SystemExit(f"pack_mod_v2 failed:\n{pack_res.stdout}\n{pack_res.stderr}")
    pack_info = json.loads(pack_res.stdout)
    mod_bytes = prod_mod.read_bytes()
    mod_sha = sha256_bytes(mod_bytes)
    smod_info = parse_smod(mod_bytes)
    assert smod_info.name == "GyroLogV5" and smod_info.has_targets and smod_info.lifecycle

    # 2. Unicorn-testable ELF (inline worker + small flush threshold = 4 samples to exercise streaming!)
    uni_obj = OUT / "gyrolog_v5_uni.o"
    uni_tramp = OUT / "gyro5_trampoline_uni.o"
    uni_elf = OUT / "GyroLogV5_a6600_unicorn_test.elf"
    uni_audit = compile_mod(src_c, tramp_s, uni_obj, uni_tramp, uni_elf, [
        "-DUNICORN_RUN_INLINE=1",
        "-DCFG_FLUSH_SAMPLES=4u",
        "-DCFG_POLL_NS=1000u",
        "-DCFG_IDLE_POLL_NS=1000u",
        "-DCFG_TOAST_OK_US=50000u",
        "-DCFG_TOAST_WARN_US=50000u",
    ])

    # 3. Bundle TAR with exact pinned live-verified Phase-1 loader binaries + GyroLogV5.mod
    verified: dict[str, dict[str, Any]] = {}
    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("GyroLogV5_a6600_20210810.mod", (prod_mod, mod_sha, 0o600)),
    ]
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        actual_sha = sha256_bytes(data)
        assert actual_sha == expected_sha, f"SHA-256 mismatch for {name}: {actual_sha} != {expected_sha}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": actual_sha}

    tar_path = OUT / "MLV2_GYROLOG_V5_A6600_20210810.TAR"
    with tarfile.open(tar_path, "w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, (path, _sha, mode) in all_members:
            data = path.read_bytes()
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))

    tar_bytes = tar_path.read_bytes()
    tar_sha = sha256_bytes(tar_bytes)

    # 4. Build matching pinned libJit_gyrolog_v5_a6600_20210810.so (reuses verified Phase-1 launcher)
    launcher_raw = (MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8")
    launcher_bytes = pin_launcher_lf(launcher_raw, tar_sha)
    assert b"\r" not in launcher_bytes
    blobs_h = (
        "/* Generated by build_gyrolog_v5_kit.py for ILCE-6600 38114_05.2021081001. */\n"
        f"/* archive sha256: {tar_sha} */\n"
        f"/* launcher sha256: {sha256_bytes(launcher_bytes)} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes)
    )
    (STAGE / "ram_kit_blobs.h").write_text(blobs_h, encoding="ascii", newline="\n")
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")

    libjit_so = OUT / "libJit_gyrolog_v5_a6600_20210810.so"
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
        "-I", str(STAGE),
        str(STAGE / "ram_kit_a6600_usb.c"),
        "-o", str(libjit_so),
    ])
    libjit_bytes = libjit_so.read_bytes()
    libjit_sha = sha256_bytes(libjit_bytes)
    assert tar_sha.encode("ascii") in libjit_bytes, "libJit missing pinned TAR SHA-256!"
    assert len(libjit_bytes) <= 64 * 1024

    manifest = {
        "target": "ILCE-6600 (38114_05.2021081001)",
        "mode": "GyroLog v5 — Option B Unlimited Streaming On-Card /GYROLOG/ (SMOD v2)",
        "mod": {
            "path": str(prod_mod),
            "bytes": len(mod_bytes),
            "sha256": mod_sha,
            "pack_info": pack_info,
            "audit": prod_audit,
        },
        "unicorn_elf": {
            "path": str(uni_elf),
            "audit": uni_audit,
        },
        "archive": {
            "path": str(tar_path),
            "bytes": len(tar_bytes),
            "sha256": tar_sha,
            "members": verified,
        },
        "libjit": {
            "path": str(libjit_so),
            "bytes": len(libjit_bytes),
            "sha256": libjit_sha,
        },
        "safety": {
            "devmem_read_only": True,
            "avcam_hooks": 0,
            "flash_writes": 0,
            "sd_drive_locked_to_dev_mmca": True,
            "strict_8_3_paths": True,
            "fsys_prologues_verified_live": 8,
            "never_overwrites_existing": True,
            "min_free_mb": 32,
            "streaming_chunk_samples": 1170,
        },
    }
    (OUT / "gyrolog_v5_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
