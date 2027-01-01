#!/usr/bin/env python3
"""Offline builder for the Sony ILCE-6600 (FW 1.10 / build 38114_05.2021081001)
Daily-Driver Combo RAM Kit:
  1. Cine422_a6600_20210810.mod (clean hardware-proven modes + 6K-1080 10b 422 + 100p/120p):
       - Video Mode : Stock 420 | 4K 10b 420 | 6K-1080 10b
       - 4K/6K Rate : Stock 100M | 150 Mbps | 200 Mbps | 240 Mbps
       - 100p Mode  : Stock 100M | 10b 422 100M | 10b 422 150M | 420 150M
       - GOP        : Short no-B | Short | Stock (default)
       - Debayer    : Soft 50% | Stock (default)
     (Broken 4K 4:2:2 Z90 and 4K 4:2:2 All-Intra modes removed!)
  2. GyroLogV5_a6600_20210810.mod (live-verified unlimited streaming /GYROLOG/ logger + OSD)

All 38114_05.2021081001 addresses are 100% live-verified via read-only camera scans
(a6600_live_avcam_scan.txt + c6k_probe_run1/report.txt):
  - ORIL_DATA_VA      = 0x6450E500, ORIL_DATA_SZ = 0x000D103C
  - CINE_ROW_BASE_PA  = 0x03E51108 (rows 0..5 = 4K, 6..7 = 120p/100p 100M, 10..14 = HD 50M)
  - CINE_CH_4K_BASE_PA= 0x03E55AA8 (ch 6..7 = 0x03E55B98, ch 10..14 = 0x03E55C38)
  - SSYC[0] .bss      = 0x04369F2C, 0x04369F74, 0x04369F98 (exact NR_WORK - 0x8014 + delta)
  - SITE7_APL0        = 0x0391EED4 (8 B, 64/64 B window bit-identical to ref)
  - SITE8_CHROMA      = 0x03686BEE (2 B, 00 23 -> 01 23)
  - SITE9_IBUFWIDTH   = 0x039EED68 (26 B, InputBufferWidth x2 when compress == 0)

100% offline — zero USB contact, zero upstream edits.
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
STAGE_P1 = PORT / "stage" / "phase1_smoke"
STAGE = PORT / "stage" / "daily_combo_20210810"
OUT = PORT / "build" / "daily_combo_20210810"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
LOADER_ROOT = ROOT / "prism-loader"
MODS_ROOT = ROOT / "prism-mods" / "mods"
RESEARCH_ROOT = ROOT / "prism-research"
MOD_LD = PORT / "stage" / "mlv2" / "mod_v2.ld"

sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

# Live-verified ILCE-6600 FW 1.10 build 38114_05.2021081001 constants
ORIL_DATA_VA = 0x6450E500
ORIL_DATA_SZ = 0x000D103C
AVC_ROW_BASE_PA = 0x03E51108
CH_4K_BASE_PA = 0x03E55AA8
CH_100P_BASE_PA = 0x03E55B98
CH_HD_BASE_PA = 0x03E55C38

SSYC_B0_PA = 0x04369F2C
SSYC_F8_PA = 0x04369F74
SSYC_11C_PA = 0x04369F98
SITE7_APL0_PA = 0x0391EED4
SITE8_CHROMA_PA = 0x03686BEE
SITE9_IBUFWIDTH_PA = 0x039EED68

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
        "52069f645c6ea38be406b25e1a4a6459378a11aee42bdbda39011e137f72971c",
        0o600,
    ),
    "GyroLogV5_a6600_20210810.mod": (
        PORT / "build" / "gyrolog_v5" / "GyroLogV5_a6600_20210810.mod",
        "14adcb38fe9b686662bf749913d06758a73e6ee71c61a35866e97015dbc93a3c",
        0o600,
    ),
}

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|__aeabi_.*div.*)$")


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
            items = []
            if symtab:
                for s in symtab.iter_symbols():
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0:
                        va = s["st_value"] & ~1
                        if base <= va < base + len(data):
                            items.append((va, s["st_size"], s["st_value"] & 1))
            if items:
                for va, sz, is_t in sorted(items):
                    md = md_t if is_t else md_a
                    for ins in md.disasm(data[va - base : va - base + sz], va):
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
    assert not re.search(r"^set -- ", text, re.M)
    head, sep, body = text.partition("\nset -eu\n")
    assert sep
    return f"{head}\nset -- {digest}{sep}{body}".encode("ascii")


def c_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return f"static const unsigned char {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"


CINE422_A6600_C = r'''/* Cine422 (SMOD v2 + SMNU submenu) -- ILCE-6600 FW 1.10 (38114_05.2021081001)
 *
 * Clean hardware-verified RAM-only cinema video mod for ILCE-6600 (38114_05.2021081001):
 *   cfg[0] Video Mode :
 *        0 = Stock 420      (default: Sony stock 8-bit 4:2:0)
 *        1 = 4K 10b 420     (High 10 L5.1 10-bit 4:2:0, PredMode=1, EbcMode=(4,6), <= 240M + HD 10b 422 @ 100M)
 *        2 = 6K-1080 10b    (6K-oversampled -> 1080p 10-bit 4:2:2, APL0 bypass -> 0x2d9, <= 240M + HD 10b 422 @ 100M)
 *   cfg[1] 4K/6K Rate : 0 = Stock 100M | 1 = 150 Mbps | 2 = 200 Mbps | 3 = 240 Mbps (rows 0, 1, 4)
 *   cfg[2] 100p Mode  : 0 = Stock 100M | 1 = 10b 422 100M | 2 = 10b 422 150M | 3 = 420 150M (rows 6, 7)
 *   cfg[3] GOP        : 0 = Short no-B (IPPP, M=1) | 1 = Short (6/12/15f) | 2 = Stock (default)
 *   cfg[4] Debayer    : 0 = Soft 50% (halves /usr/sabin/dcv_psf_table_movie*.bin via bind-mount) | 1 = Stock (default)
 *
 * Safety: verifies ORIL header (0x6450E500 / 0x000D103C), preflights all sites against
 * stock-or-patched before any write, verifies readback, rolls back on write error, and
 * restores 100% stock on OFF.
 * Log: /tmp_bt/mods/cine422.log
 */
#include <stdint.h>

#define CINE_MAGIC          0x32323443u /* "C422" */
#define AVCAM_PHYS_BASE     0x035C6000u
#define ORIL_MAGIC_0        0xEA00000Au
#define ORIL_MAGIC_1        0x4C49524Fu /* "ORIL" */
#define ORIL_VERSION        0x00000004u

/* Live-verified ILCE-6600 FW 1.10 (38114_05.2021081001) addresses */
#define ORIL_DATA_VA_EXP    0x6450E500u
#define ORIL_DATA_SZ_EXP    0x000D103Cu
#define CINE_ROW_BASE_PA    0x03E51108u
#define CINE_ROW_STRIDE     0x64u
#define CINE_CH_4K_BASE_PA  0x03E55AA8u /* rows 0..5 */
#define CINE_CH_100P_BASE_PA 0x03E55B98u /* rows 6..7 (120p/100p 100M) */
#define CINE_CH_HD_BASE_PA  0x03E55C38u /* rows 10..14 (HD 50M) */
#define CINE_CH_STRIDE      0x28u

#define OFF_MN              0x1Cu
#define OFF_IDR_SL          0x20u
#define OFF_PROF6           0x25u
#define OFF_TGT_V           0x38u
#define OFF_PEAK_S          0x3Cu
#define OFF_PEAK_V          0x40u
#define OFF_CPB_S           0x44u
#define OFF_CPB_V           0x48u

#define W100_TGT_V          0x00172068u
#define W100_PEAK_S         0x00000007u
#define W100_PEAK_V         0x00002FAEu
#define W100_CPB_S          0x00000005u
#define W100_CPB_V          0x00031974u

#define W50_TGT_V           0x000BEBC1u
#define W50_PEAK_S          0x00000006u
#define W50_PEAK_V          0x00003937u
#define W50_CPB_S           0x00000004u
#define W50_CPB_V           0x0003D08Fu

/* DCV Soft 50% (identical FNV-1a on 38114_05.2021081001) */
#define DCV_DATA_OFF        144u
#define DCV_BUF_SZ          0x5000u
#define DCV_STOCK_FNV_MOV   0xc895f1e0u
#define DCV_STOCK_FNV_4K    0xf7a5de6eu
#define DCV_STOCK_FNV_BAY   0x3075f916u
#define DCV_CORR_FNV_MOV    0x6d9baa01u
#define DCV_CORR_FNV_4K     0x3c2f6e07u
#define DCV_CORR_FNV_BAY    0x4ed6a75fu

struct cine_bss_state {
    uint32_t magic;
    uint8_t  cfg[8];          /* __smod_bss + 4: [0]=mode, [1]=rate, [2]=p100, [3]=gop, [4]=dcv */
    uint32_t active;
    uint32_t apply_count;
    uint32_t dcv_mask;
};

extern uint8_t __smod_bss[] __attribute__((visibility("hidden")));
#define ST ((struct cine_bss_state *)__smod_bss)

/* --- Syscalls & small helpers (no libc) --- */

static long sc3(long n, long a, long b, long c) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}

static long sc5(long n, long a, long b, long c, long d, long e) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c,
                  r3 __asm__("r3") = d, r4 __asm__("r4") = e;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7) : "memory");
    return r0;
}

static long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c,
                  r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory");
    return r0;
}

typedef struct { char b[192]; int n; } lbuf_t;
static void lb_ch(lbuf_t *l, char c) { if (l->n < (int)sizeof(l->b) - 1) l->b[l->n++] = c; }
static void lb_str(lbuf_t *l, const char *s) { while (*s) lb_ch(l, *s++); }
static void lb_hex(lbuf_t *l, uint32_t v) {
    for (int i = 28; i >= 0; i -= 4) {
        uint32_t d = (v >> i) & 0xfu;
        lb_ch(l, (char)(d < 10 ? ('0' + d) : ('a' + d - 10)));
    }
}
static void lb_flush(lbuf_t *l) {
    long fd = sc3(5, (long)"/tmp_bt/mods/cine422.log", 0x441, 0644);
    if (fd >= 0) {
        if (sc3(19, fd, 0, 2) >= 65536) {
            static const char note[] = "[log] truncated at 64 KiB\n";
            sc3(6, fd, 0, 0);
            fd = sc3(5, (long)"/tmp_bt/mods/cine422.log", 0x241, 0644);
            if (fd >= 0) sc3(4, fd, (long)note, (long)sizeof(note) - 1);
        }
        if (fd >= 0) {
            sc3(4, fd, (long)l->b, l->n);
            sc3(6, fd, 0, 0);
        }
    }
}

static void *map_page(long fd, uint32_t pa, int rw) {
    long ret = sc6(192, 0, 4096, rw ? 3 : 1, 1, fd, (long)(pa >> 12));
    if ((unsigned long)ret >= 0xfffff000UL) return (void *)0;
    return (void *)ret;
}
static void unmap_page(const volatile void *p) { sc3(91, (long)p, 4096, 0); }

static int bytes_eq(const volatile uint8_t *a, const uint8_t *b, uint8_t len) {
    for (uint8_t i = 0; i < len; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static int read_u32_pa(long fd, uint32_t pa, uint32_t *out) {
    const volatile uint32_t *m = (const volatile uint32_t *)map_page(fd, pa & ~0xfffu, 0);
    if (!m) return -1;
    *out = m[(pa & 0xfffu) >> 2];
    unmap_page(m);
    return 0;
}

static int write_u32_pa(long fd, uint32_t pa, uint32_t val) {
    volatile uint32_t *m = (volatile uint32_t *)map_page(fd, pa & ~0xfffu, 1);
    if (!m) return -1;
    uint32_t idx = (pa & 0xfffu) >> 2;
    if (m[idx] == val) { unmap_page(m); return 0; }
    m[idx] = val;
    __sync_synchronize();
    int ok = (m[idx] == val);
    unmap_page(m);
    return ok ? 1 : -1;
}

static int write_bytes_pa(long fd, uint32_t pa, const uint8_t *want, uint8_t len) {
    uint32_t off = pa & 0xfffu;
    if (off + len > 4096u) return -1;
    volatile uint8_t *m = (volatile uint8_t *)map_page(fd, pa & ~0xfffu, 1);
    if (!m) return -1;
    volatile uint8_t *p = m + off;
    if (bytes_eq(p, want, len)) { unmap_page(m); return 0; }
    for (uint8_t i = 0; i < len; i++) p[i] = want[i];
    __sync_synchronize();
    int ok = bytes_eq(p, want, len);
    unmap_page(m);
    return ok ? 1 : -1;
}

static int check_oril(long fd) {
    const volatile uint32_t *h = (const volatile uint32_t *)map_page(fd, AVCAM_PHYS_BASE, 0);
    if (!h) return 0;
    int ok = (h[0] == ORIL_MAGIC_0 && h[1] == ORIL_MAGIC_1 && h[2] == ORIL_VERSION &&
              h[0xB8u / 4u] == ORIL_DATA_VA_EXP && h[0xBCu / 4u] == ORIL_DATA_SZ_EXP);
    unmap_page(h);
    return ok;
}

/* --- Video Profile / Bitrate / GOP / 100p / 6K->1080p APL0 Bypass Tables --- */

static const uint8_t PROF_4K_STK[6]     = {0x64u, 0x33u, 0x01u, 0x00u, 0x05u, 0x07u};
static const uint8_t PROF_4K_10B_420[6] = {0x6Eu, 0x33u, 0x01u, 0x01u, 0x04u, 0x06u};
static const uint8_t PROF_422_10B[6]    = {0x7Au, 0x33u, 0x02u, 0x01u, 0x04u, 0x06u};
static const uint8_t PROF_HD_L42[6]     = {0x64u, 0x2Au, 0x01u, 0x00u, 0x05u, 0x07u};
static const uint8_t PROF_HD_L41[6]     = {0x64u, 0x29u, 0x01u, 0x00u, 0x05u, 0x07u};
static const uint8_t PROF_100P_STK[6]   = {0x64u, 0x33u, 0x01u, 0x00u, 0x01u, 0x07u};

static const uint8_t CH_STK[6]          = {0x00u, 0x01u, 0x01u, 0x03u, 0x05u, 0x07u};
static const uint8_t CH_4K_10B_420[6]   = {0x01u, 0x01u, 0x01u, 0x01u, 0x04u, 0x06u};
static const uint8_t CH_422_10B[6]      = {0x01u, 0x02u, 0x01u, 0x03u, 0x04u, 0x06u};
static const uint8_t CH_100P_STK[6]     = {0x00u, 0x01u, 0x01u, 0x02u, 0x01u, 0x07u};
static const uint8_t CH_100P_422_10B[6] = {0x01u, 0x02u, 0x01u, 0x02u, 0x04u, 0x06u};

static const uint8_t  K4_ROWS[3]         = {0u, 1u, 4u};
static const uint32_t K4_ALL_MN_STK[6]   = {0x000F0003u, 0x000C0003u, 0x000F0003u, 0x000C0003u, 0x000C0003u, 0x000C0003u};
static const uint32_t K4_ALL_IDR_STK[6]  = {0x0800001Eu, 0x08000018u, 0x0800001Eu, 0x08000018u, 0x08000018u, 0x08000018u};
static const uint32_t K4_TIERS[4][3]     = {
    {0x00172068u, 0x00002FAEu, 0x00031974u}, /* 0: 100M stock */
    {0x0022B09Cu, 0x00004785u, 0x0004A62Eu}, /* 1: 150M */
    {0x002E40D1u, 0x00005F5Du, 0x000632E9u}, /* 2: 200M */
    {0x003780FBu, 0x0000726Fu, 0x0007704Bu}, /* 3: 240M */
};

typedef struct {
    uint8_t  row;
    uint8_t  n_short;
    uint8_t  is_l42;
    uint32_t mn_stock;
    uint32_t idr_stock;
} hd_row_t;

static const hd_row_t HD_ROWS[5] = {
    {10u, 15u, 1u, 0x001E0003u, 0x0400003Cu},
    {11u, 12u, 1u, 0x00180003u, 0x04000030u},
    {12u,  6u, 0u, 0x000F0003u, 0x0400001Eu},
    {13u,  6u, 0u, 0x000C0003u, 0x04000018u},
    {14u,  6u, 0u, 0x000C0003u, 0x04000018u},
};

typedef struct {
    uint32_t pa;
    uint8_t  len;
    uint8_t  stock[26];
    uint8_t  patched[26];
} hd1080_site_t;

/* Live-verified 38114_05.2021081001 6K-1080 10b 422 sites (c6k_probe_run1/report.txt) */
#define HD_SITE_N   9u
#define HD_SITE_IND 6u
static const hd1080_site_t HD1080_SITES[HD_SITE_N] = {
    {0x04369f2cu, 4u, {0x95,0x02,0x00,0x00}, {0xd9,0x02,0x00,0x00}}, /* SSYC yc_mode_b0_mem */
    {0x04369f30u, 4u, {0x01,0x00,0x00,0x00}, {0x00,0x00,0x00,0x00}}, /* SSYC yc_mode_b0_comp */
    {0x04369f74u, 4u, {0x95,0x02,0x00,0x00}, {0xd9,0x02,0x00,0x00}}, /* SSYC yc_mode_f8_mem */
    {0x04369f78u, 4u, {0x01,0x00,0x00,0x00}, {0x00,0x00,0x00,0x00}}, /* SSYC yc_mode_f8_comp */
    {0x04369f98u, 4u, {0x95,0x02,0x00,0x00}, {0xd9,0x02,0x00,0x00}}, /* SSYC yc_mode_11c_mem */
    {0x04369f9cu, 4u, {0x01,0x00,0x00,0x00}, {0x00,0x00,0x00,0x00}}, /* SSYC yc_mode_11c_comp */
    {0x0391eed4u, 8u, {0x01,0x3b,0x04,0x2b,0x1a,0xd8,0xe6,0x4b},
                      {0x00,0x2b,0x1b,0xd0,0x01,0x23,0x17,0xe0}},     /* SITE7 APL0 bypass */
    {0x03686beeu, 2u, {0x00,0x23}, {0x01,0x23}},                      /* SITE8 IMOLA input_image_chroma=1 */
    {0x039eed68u, 26u,
     {0x84,0xf8,0x20,0x60,0x84,0xf8,0x21,0x60,0xe3,0x61,0x02,0x23,0x84,0xf8,0x22,0x60,0x84,0xf8,0x23,0x30,0xd5,0xf8,0xb0,0x77,0x00,0x2f},
     {0x26,0x62,0xd5,0xf8,0xb0,0x77,0x00,0x2f,0x08,0xbf,0x5b,0x00,0xe3,0x61,0x02,0x23,0x84,0xf8,0x23,0x30,0x00,0x2f,0x00,0xbf,0x00,0xbf}},
};

static uint32_t gop_mn(uint32_t mn_stock, uint32_t n_short, uint8_t gop, int force_no_b) {
    if (gop == 2u) return force_no_b ? ((mn_stock & 0xFFFF0000u) | 1u) : mn_stock;
    return ((gop == 1u && !force_no_b) ? 3u : 1u) | (n_short << 16);
}

static uint32_t gop_idr(uint32_t idr_stock, uint32_t n_short, uint8_t gop) {
    if (gop == 2u) return idr_stock;
    return (idr_stock & 0xFFFF0000u) | ((n_short * 2u) & 0xFFFFu);
}

static int preflight_bytes(long fd, uint32_t pa, const uint8_t *a, const uint8_t *b, uint8_t len) {
    uint32_t off = pa & 0xfffu;
    if (off + len > 4096u) return 0;
    const volatile uint8_t *m = (const volatile uint8_t *)map_page(fd, pa & ~0xfffu, 0);
    if (!m) return 0;
    int ok = bytes_eq(m + off, a, len) || bytes_eq(m + off, b, len);
    unmap_page(m);
    return ok;
}

static int preflight_video(long fd) {
    /* 1. 4K rows 0..5 + create_ch + GOP */
    for (uint32_t r = 0; r < 6u; r++) {
        uint32_t rpa = CINE_ROW_BASE_PA + r * CINE_ROW_STRIDE;
        uint32_t cpa = CINE_CH_4K_BASE_PA + r * CINE_CH_STRIDE;
        int ok_p = preflight_bytes(fd, rpa + OFF_PROF6, PROF_4K_STK, PROF_4K_10B_420, 6u) ||
                   preflight_bytes(fd, rpa + OFF_PROF6, PROF_422_10B, PROF_422_10B, 6u);
        int ok_c = preflight_bytes(fd, cpa, CH_STK, CH_4K_10B_420, 6u) ||
                   preflight_bytes(fd, cpa, CH_422_10B, CH_422_10B, 6u);
        if (!ok_p || !ok_c) return -1;
        uint32_t mn = 0, idr = 0;
        if (read_u32_pa(fd, rpa + OFF_MN, &mn) || read_u32_pa(fd, rpa + OFF_IDR_SL, &idr)) return -1;
        int ok_g = 0;
        for (uint8_t g = 0; g < 3u; g++) {
            if (idr == gop_idr(K4_ALL_IDR_STK[r], 6u, g)) {
                for (int fnb = 0; fnb < 2; fnb++) {
                    if (mn == gop_mn(K4_ALL_MN_STK[r], 6u, g, fnb)) ok_g = 1;
                }
            }
        }
        if (!ok_g) return -1;
    }
    /* 2. 4K 100M rows 0, 1, 4 bitrate */
    for (uint32_t k = 0; k < 3u; k++) {
        uint32_t rpa = CINE_ROW_BASE_PA + K4_ROWS[k] * CINE_ROW_STRIDE;
        uint32_t tv = 0, pv = 0, cv = 0;
        if (read_u32_pa(fd, rpa + OFF_TGT_V, &tv) || read_u32_pa(fd, rpa + OFF_PEAK_V, &pv) ||
            read_u32_pa(fd, rpa + OFF_CPB_V, &cv)) return -1;
        int ok_t = 0;
        for (uint32_t t = 0; t < 4u; t++) {
            if (tv == K4_TIERS[t][0] && pv == K4_TIERS[t][1] && cv == K4_TIERS[t][2]) ok_t = 1;
        }
        if (!ok_t) return -1;
    }
    /* 3. 120p/100p 100M rows 6..7 + create_ch */
    for (uint32_t k = 0; k < 2u; k++) {
        uint32_t rpa = CINE_ROW_BASE_PA + (6u + k) * CINE_ROW_STRIDE;
        uint32_t cpa = CINE_CH_100P_BASE_PA + k * CINE_CH_STRIDE;
        if (!preflight_bytes(fd, rpa + OFF_PROF6, PROF_100P_STK, PROF_422_10B, 6u)) return -1;
        if (!preflight_bytes(fd, cpa, CH_100P_STK, CH_100P_422_10B, 6u)) return -1;
        uint32_t tv = 0, pv = 0, cv = 0;
        if (read_u32_pa(fd, rpa + OFF_TGT_V, &tv) || read_u32_pa(fd, rpa + OFF_PEAK_V, &pv) ||
            read_u32_pa(fd, rpa + OFF_CPB_V, &cv)) return -1;
        int ok_b = (tv == K4_TIERS[0][0] && pv == K4_TIERS[0][1] && cv == K4_TIERS[0][2]) ||
                   (tv == K4_TIERS[1][0] && pv == K4_TIERS[1][1] && cv == K4_TIERS[1][2]);
        if (!ok_b) return -1;
    }
    /* 4. HD 50M rows 10..14 + create_ch */
    for (uint32_t k = 0; k < 5u; k++) {
        const hd_row_t *h = &HD_ROWS[k];
        uint32_t rpa = CINE_ROW_BASE_PA + h->row * CINE_ROW_STRIDE;
        uint32_t cpa = CINE_CH_HD_BASE_PA + k * CINE_CH_STRIDE;
        const uint8_t *stk = h->is_l42 ? PROF_HD_L42 : PROF_HD_L41;
        if (!preflight_bytes(fd, rpa + OFF_PROF6, stk, PROF_422_10B, 6u)) return -1;
        if (!preflight_bytes(fd, cpa, CH_STK, CH_422_10B, 6u)) return -1;
        uint32_t tv = 0, pv = 0, cv = 0, mn = 0, idr = 0;
        if (read_u32_pa(fd, rpa + OFF_TGT_V, &tv) || read_u32_pa(fd, rpa + OFF_PEAK_V, &pv) ||
            read_u32_pa(fd, rpa + OFF_CPB_V, &cv) || read_u32_pa(fd, rpa + OFF_MN, &mn) ||
            read_u32_pa(fd, rpa + OFF_IDR_SL, &idr)) return -1;
        int ok_b = (tv == W50_TGT_V && pv == W50_PEAK_V && cv == W50_CPB_V) ||
                   (tv == W100_TGT_V && pv == W100_PEAK_V && cv == W100_CPB_V);
        int ok_g = 0;
        for (uint8_t g = 0; g < 3u; g++) {
            if (mn == gop_mn(h->mn_stock, h->n_short, g, 0) &&
                idr == gop_idr(h->idr_stock, h->n_short, g)) ok_g = 1;
        }
        if (!ok_b || !ok_g) return -1;
    }
    /* 5. 6K-1080 APL0 bypass indicator site */
    if (!preflight_bytes(fd, HD1080_SITES[HD_SITE_IND].pa, HD1080_SITES[HD_SITE_IND].stock,
                         HD1080_SITES[HD_SITE_IND].patched, HD1080_SITES[HD_SITE_IND].len)) return -1;
    return 0;
}

static int apply_video(long fd, int on, uint8_t mode, uint8_t tier, uint8_t p100, uint8_t gop) {
    int want_hd_10b = (on && (mode == 1u || mode == 2u));
    int want_6k1080 = (on && mode == 2u);
    int k4_no_b     = (on && mode == 1u);
    uint8_t use_tier = (on && (mode == 1u || mode == 2u)) ? (tier < 4u ? tier : 0u) : 0u;
    uint8_t use_gop  = on ? (gop < 3u ? gop : 2u) : 2u;
    const uint8_t *prof_4k = (!on || mode == 0u || mode >= 3u) ? PROF_4K_STK
                           : (mode == 1u)                      ? PROF_4K_10B_420
                                                               : PROF_422_10B;
    const uint8_t *ch_4k   = (!on || mode == 0u || mode >= 3u) ? CH_STK
                           : (mode == 1u)                      ? CH_4K_10B_420
                                                               : CH_422_10B;

    /* 1. 6K-1080 APL0 bypass + SSYC + IMOLA (all 9 sites preflighted together) */
    int is_6k1080_active = !preflight_bytes(fd, HD1080_SITES[HD_SITE_IND].pa, HD1080_SITES[HD_SITE_IND].stock,
                                            HD1080_SITES[HD_SITE_IND].stock, HD1080_SITES[HD_SITE_IND].len);
    if (want_6k1080 || is_6k1080_active) {
        for (uint32_t i = 0; i < HD_SITE_N; i++) {
            if (!preflight_bytes(fd, HD1080_SITES[i].pa, HD1080_SITES[i].stock,
                                 HD1080_SITES[i].patched, HD1080_SITES[i].len)) return -1;
        }
        for (uint32_t i = 0; i < HD_SITE_N; i++) {
            const uint8_t *want = want_6k1080 ? HD1080_SITES[i].patched : HD1080_SITES[i].stock;
            if (write_bytes_pa(fd, HD1080_SITES[i].pa, want, HD1080_SITES[i].len) < 0) return -1;
        }
    }

    /* 2. 4K rows 0..5 */
    for (uint32_t r = 0; r < 6u; r++) {
        uint32_t rpa = CINE_ROW_BASE_PA + r * CINE_ROW_STRIDE;
        uint32_t cpa = CINE_CH_4K_BASE_PA + r * CINE_CH_STRIDE;
        uint32_t mn = gop_mn(K4_ALL_MN_STK[r], 6u, use_gop, k4_no_b);
        uint32_t idr = gop_idr(K4_ALL_IDR_STK[r], 6u, use_gop);
        if (write_bytes_pa(fd, rpa + OFF_PROF6, prof_4k, 6u) < 0) return -1;
        if (write_bytes_pa(fd, cpa, ch_4k, 6u) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_MN, mn) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_IDR_SL, idr) < 0) return -1;
    }
    for (uint32_t k = 0; k < 3u; k++) {
        uint32_t rpa = CINE_ROW_BASE_PA + K4_ROWS[k] * CINE_ROW_STRIDE;
        if (write_u32_pa(fd, rpa + OFF_TGT_V, K4_TIERS[use_tier][0]) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_PEAK_V, K4_TIERS[use_tier][1]) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_CPB_V, K4_TIERS[use_tier][2]) < 0) return -1;
    }

    /* 3. 120p/100p 100M rows 6..7 (independent menu option) */
    uint8_t use_p100 = (on && p100 < 4u) ? p100 : 0u;
    int p100_422 = (use_p100 == 1u || use_p100 == 2u);
    uint8_t p100_tier = (use_p100 == 2u || use_p100 == 3u) ? 1u : 0u;
    for (uint32_t k = 0; k < 2u; k++) {
        uint32_t rpa = CINE_ROW_BASE_PA + (6u + k) * CINE_ROW_STRIDE;
        uint32_t cpa = CINE_CH_100P_BASE_PA + k * CINE_CH_STRIDE;
        if (write_bytes_pa(fd, rpa + OFF_PROF6, p100_422 ? PROF_422_10B : PROF_100P_STK, 6u) < 0) return -1;
        if (write_bytes_pa(fd, cpa, p100_422 ? CH_100P_422_10B : CH_100P_STK, 6u) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_TGT_V, K4_TIERS[p100_tier][0]) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_PEAK_V, K4_TIERS[p100_tier][1]) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_CPB_V, K4_TIERS[p100_tier][2]) < 0) return -1;
    }

    /* 4. HD 50M rows 10..14 */
    for (uint32_t k = 0; k < 5u; k++) {
        const hd_row_t *h = &HD_ROWS[k];
        uint32_t rpa = CINE_ROW_BASE_PA + h->row * CINE_ROW_STRIDE;
        uint32_t cpa = CINE_CH_HD_BASE_PA + k * CINE_CH_STRIDE;
        const uint8_t *stk = h->is_l42 ? PROF_HD_L42 : PROF_HD_L41;
        if (write_bytes_pa(fd, rpa + OFF_PROF6, want_hd_10b ? PROF_422_10B : stk, 6u) < 0) return -1;
        if (write_bytes_pa(fd, cpa, want_hd_10b ? CH_422_10B : CH_STK, 6u) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_TGT_V, want_hd_10b ? W100_TGT_V : W50_TGT_V) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_PEAK_S, want_hd_10b ? W100_PEAK_S : W50_PEAK_S) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_PEAK_V, want_hd_10b ? W100_PEAK_V : W50_PEAK_V) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_CPB_S, want_hd_10b ? W100_CPB_S : W50_CPB_S) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_CPB_V, want_hd_10b ? W100_CPB_V : W50_CPB_V) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_MN, gop_mn(h->mn_stock, h->n_short, use_gop, 0)) < 0) return -1;
        if (write_u32_pa(fd, rpa + OFF_IDR_SL, gop_idr(h->idr_stock, h->n_short, use_gop)) < 0) return -1;
    }
    return 0;
}

/* --- DCV Soft 50% (bind-mount scaled /usr/sabin/dcv_psf_table_movie*.bin) --- */

static const char *dcv_dst(int i) {
    return i == 0 ? "/usr/sabin/dcv_psf_table_movie.bin"
         : i == 1 ? "/usr/sabin/dcv_psf_table_movie_4k.bin"
                  : "/usr/sabin/dcv_psf_table_movie_bayer.bin";
}
static const char *dcv_src(int i) {
    return i == 0 ? "/tmp_bt/mods/cine422/dcv_psf_table_movie.bin"
         : i == 1 ? "/tmp_bt/mods/cine422/dcv_psf_table_movie_4k.bin"
                  : "/tmp_bt/mods/cine422/dcv_psf_table_movie_bayer.bin";
}
static uint32_t dcv_sz(int i) { return i == 2 ? 18288u : 10728u; }
static uint32_t dcv_stk_fnv(int i) { return i == 0 ? DCV_STOCK_FNV_MOV : i == 1 ? DCV_STOCK_FNV_4K : DCV_STOCK_FNV_BAY; }
static uint32_t dcv_cor_fnv(int i) { return i == 0 ? DCV_CORR_FNV_MOV : i == 1 ? DCV_CORR_FNV_4K : DCV_CORR_FNV_BAY; }

static uint32_t fnv1a(const uint8_t *p, uint32_t n) {
    uint32_t h = 0x811C9DC5u;
    for (uint32_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x01000193u;
    return h;
}

static int vfs_read(const char *path, uint8_t *buf, uint32_t want) {
    long fd = sc3(5, (long)path, 0, 0);
    if (fd < 0) return -1;
    uint32_t pos = 0;
    int rc = 0;
    for (;;) {
        long r = sc3(3, fd, (long)(buf + pos), (long)(DCV_BUF_SZ - pos));
        if (r < 0) { rc = -1; break; }
        if (r == 0) break;
        pos += (uint32_t)r;
        if (pos >= DCV_BUF_SZ) { rc = -1; break; }
    }
    sc3(6, fd, 0, 0);
    return (rc == 0 && pos == want) ? 0 : -1;
}

static int vfs_write(const char *path, const uint8_t *buf, uint32_t len) {
    long fd = sc3(5, (long)path, 0x241, 0644);
    if (fd < 0) return -1;
    uint32_t pos = 0;
    int rc = 0;
    while (pos < len) {
        long w = sc3(4, fd, (long)(buf + pos), (long)(len - pos));
        if (w <= 0) { rc = -1; break; }
        pos += (uint32_t)w;
    }
    sc3(6, fd, 0, 0);
    return rc;
}

static int32_t rnd_half(int32_t v) {
    uint32_t a = (uint32_t)(v < 0 ? -v : v) * 2u + 2u;
    int32_t q = (int32_t)(a / 4u);
    return v < 0 ? -q : q;
}
static int16_t rd16(const uint8_t *p) { return (int16_t)(uint16_t)(p[0] | (p[1] << 8)); }
static void wr16(uint8_t *p, int32_t v) { p[0] = (uint8_t)(v & 0xff); p[1] = (uint8_t)((v >> 8) & 0xff); }

static int scale_rec(uint8_t *rec, uint32_t n, uint32_t centre) {
    int32_t sum = 0, out_sum = 0;
    for (uint32_t k = 0; k < n; k++) {
        int32_t v = rd16(rec + 2 * k), s = rnd_half(v);
        sum += v; out_sum += s;
        wr16(rec + 2 * k, s);
    }
    int32_t c = rd16(rec + 2 * centre) + rnd_half(sum) - out_sum;
    if (c < -32768 || c > 32767) return -1;
    wr16(rec + 2 * centre, c);
    return 0;
}

static int scale_dcv_table(uint8_t *buf, int i) {
    if (i < 2) {
        for (uint32_t z = 0; z < 63u; z++)
            if (scale_rec(buf + DCV_DATA_OFF + z * 168u, 84u, 40u)) return -1;
    } else {
        for (uint32_t g = 0; g < 3u; g++)
            for (uint32_t z = 0; z < 63u; z++)
                if (scale_rec(buf + DCV_DATA_OFF + g * 6048u + z * 96u, 48u, g ? 12u : 22u)) return -1;
    }
    return 0;
}

static int dcv_stat_of(long nr, long arg, uint32_t id[4]) {
    uint32_t st[26];
    if (sc3(nr, arg, (long)st, 0) < 0) return -1;
    id[0] = st[0]; id[1] = st[1]; id[2] = st[24]; id[3] = st[25];
    return 0;
}

static int dcv_own_mount(int i) {
    uint32_t a[4], b[4];
    if (dcv_stat_of(195, (long)dcv_src(i), a)) return 0;
    if (dcv_stat_of(195, (long)dcv_dst(i), b)) return 0;
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

static char dcv_apply_one(int i, int on, uint8_t *buf) {
    uint32_t h = 0;
    if (vfs_read(dcv_dst(i), buf, dcv_sz(i))) return 'r';
    h = fnv1a(buf, dcv_sz(i));
    if (on) {
        if (h == dcv_cor_fnv(i)) {
            if (!dcv_own_mount(i)) return 'f';
            ST->dcv_mask |= 1u << i;
            return 'a';
        }
        if (h != dcv_stk_fnv(i)) return 'x';
        if (scale_dcv_table(buf, i) || fnv1a(buf, dcv_sz(i)) != dcv_cor_fnv(i)) return 'v';
        if (vfs_write(dcv_src(i), buf, dcv_sz(i))) return 'w';
        if (sc5(21, (long)dcv_src(i), (long)dcv_dst(i), 0, 4096, 0) < 0) return 'e';
        if (vfs_read(dcv_dst(i), buf, dcv_sz(i)) || fnv1a(buf, dcv_sz(i)) != dcv_cor_fnv(i) || !dcv_own_mount(i)) {
            sc3(52, (long)dcv_dst(i), 2, 0);
            return 'v';
        }
        ST->dcv_mask |= 1u << i;
        return 'm';
    } else {
        if (h == dcv_stk_fnv(i)) { ST->dcv_mask &= ~(1u << i); return 's'; }
        if (h != dcv_cor_fnv(i)) return 'x';
        if (!dcv_own_mount(i)) return 'f';
        sc3(52, (long)dcv_dst(i), 2, 0);
        if (vfs_read(dcv_dst(i), buf, dcv_sz(i)) || fnv1a(buf, dcv_sz(i)) != dcv_stk_fnv(i)) return 'v';
        ST->dcv_mask &= ~(1u << i);
        return 'u';
    }
}

static void apply_dcv(int want_soft, char out[3]) {
    out[0] = out[1] = out[2] = 'o';
    long buf = sc6(192, 0, DCV_BUF_SZ, 3, 0x22, -1, 0);
    if (buf < 0 && buf > -4096) return;
    if (want_soft) {
        sc3(39, (long)"/tmp_bt/mods", 0755, 0);
        sc3(39, (long)"/tmp_bt/mods/cine422", 0755, 0);
    }
    for (int i = 0; i < 3; i++) out[i] = dcv_apply_one(i, want_soft, (uint8_t *)buf);
    sc3(91, buf, DCV_BUF_SZ, 0);
}

/* --- Entrypoints --- */

static void cine_run(int on, int reason) {
    lbuf_t l;
    l.n = 0;
    if (ST->magic != CINE_MAGIC) {
        ST->magic = CINE_MAGIC;
        ST->active = 0u;
        ST->apply_count = 0u;
        ST->dcv_mask = 0u;
    }

    uint8_t mode = ST->cfg[0] < 3u ? ST->cfg[0] : 0u;
    uint8_t tier = ST->cfg[1] < 4u ? ST->cfg[1] : 0u;
    uint8_t p100 = ST->cfg[2] < 4u ? ST->cfg[2] : 0u;
    uint8_t gop  = ST->cfg[3] < 3u ? ST->cfg[3] : 2u;
    uint8_t dcv  = ST->cfg[4] < 2u ? ST->cfg[4] : 1u;

    lb_str(&l, on ? "CINE_ON" : "CINE_OFF");
    lb_str(&l, " rsn="); lb_ch(&l, (char)('0' + (reason & 7)));
    lb_str(&l, " cfg=");
    lb_ch(&l, (char)('0' + mode)); lb_ch(&l, (char)('0' + tier));
    lb_ch(&l, (char)('0' + p100)); lb_ch(&l, (char)('0' + gop));
    lb_ch(&l, (char)('0' + dcv));

    long fd = sc3(5, (long)"/dev/mem", 2 | 0x101000, 0);
    if (fd < 0) {
        lb_str(&l, " st=open_err\n");
        lb_flush(&l);
        return;
    }
    if (!check_oril(fd)) {
        sc3(6, fd, 0, 0);
        lb_str(&l, " st=oril_err\n");
        lb_flush(&l);
        return;
    }
    if (preflight_video(fd) < 0) {
        sc3(6, fd, 0, 0);
        lb_str(&l, " st=preflight_err\n");
        lb_flush(&l);
        return;
    }
    if (apply_video(fd, on, mode, tier, p100, gop) < 0) {
        apply_video(fd, 0, 0u, 0u, 0u, 2u);
        sc3(6, fd, 0, 0);
        lb_str(&l, " st=write_err_rb\n");
        lb_flush(&l);
        return;
    }
    sc3(6, fd, 0, 0);

    char dcv_c[3];
    apply_dcv(on && dcv == 0u, dcv_c);

    ST->active = on ? 1u : 0u;
    ST->apply_count++;

    lb_str(&l, " st=ok dcv=");
    lb_ch(&l, dcv_c[0]); lb_ch(&l, dcv_c[1]); lb_ch(&l, dcv_c[2]);
    lb_str(&l, " cnt="); lb_hex(&l, ST->apply_count);
    lb_ch(&l, '\n');
    lb_flush(&l);
}

__attribute__((visibility("default"))) void cine_on(int reason) {
    cine_run(1, reason);
}

__attribute__((visibility("default"))) void cine_off(int reason) {
    cine_run(0, reason);
}

__attribute__((visibility("default"))) void cine_cfg(int reason) {
    if (ST->magic == CINE_MAGIC && ST->active) cine_run(1, reason);
}
'''


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    st_cine = STAGE / "cine422_a6600_20210810_v2.c"
    st_cine.write_text(CINE422_A6600_C, encoding="utf-8", newline="\n")

    # 1. Compile & audit Cine422_a6600_20210810.mod
    cine_obj = OUT / "cine422.o"
    cine_elf = OUT / "cine422.elf"
    cine_mod = OUT / "Cine422_a6600_20210810.mod"
    run([
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mno-unaligned-access",
        "-mfloat-abi=softfp",
        "-Xclang", "-target-feature", "-Xclang", "+no-movt", "-Os",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
        "-c", str(st_cine), "-o", str(cine_obj),
    ])
    audit_obj_relocs(cine_obj)
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD), str(cine_obj), "-o", str(cine_elf)])
    mod_elf_audit = audit_mod_elf(cine_elf)

    pack_res = subprocess.run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(cine_elf),
            "--name", "Cine422",
            "--on", "cine_on", "--off", "cine_off",
            "--bss", "128",
            "--submenu-bss-off", "4",
            "--submenu-cfg", "cine_cfg",
            "--submenu-item", "Video Mode:0:Stock 420|4K 10b 420|6K-1080 10b",
            "--submenu-item", "4K/6K Rate:0:Stock 100M|150 Mbps|200 Mbps|240 Mbps",
            "--submenu-item", "100p Mode:0:Stock 100M|10b 422 100M|10b 422 150M|420 150M",
            "--submenu-item", "GOP:2:Short no-B|Short|Stock",
            "--submenu-item", "Debayer:1:Soft 50%|Stock",
            "--out", str(cine_mod),
        ],
        cwd=LOADER_ROOT, capture_output=True, text=True,
    )
    if pack_res.returncode != 0:
        raise SystemExit(f"pack_mod_v2 failed: {pack_res.stdout}\n{pack_res.stderr}")
    pack_info = json.loads(pack_res.stdout)
    cine_bytes = cine_mod.read_bytes()
    cine_sha = sha256_bytes(cine_bytes)
    cine_info = parse_smod(cine_bytes)
    assert cine_info.name == "Cine422" and cine_info.hook_count == 0 and cine_info.lifecycle

    # 2. Verify pinned loader inputs + GyroLogV5 + Cine422 & package combo TAR
    verified: dict[str, dict[str, Any]] = {}
    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("Cine422_a6600_20210810.mod", (cine_mod, cine_sha, 0o600))
    ]
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        actual_sha = sha256_bytes(data)
        assert actual_sha == expected_sha, f"SHA-256 mismatch for {name}: {actual_sha} != {expected_sha}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": actual_sha}

    tar_path = OUT / "MLV2_DAILY_A6600_20210810.TAR"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, (src_path, _sha, mode) in all_members:
            data = src_path.read_bytes()
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = buf.getvalue()
    assert len(tar_bytes) < 512 * 1024
    tar_path.write_bytes(tar_bytes)
    tar_sha = sha256_bytes(tar_bytes)
    with tarfile.open(tar_path, "r:") as tf:
        members = tf.getnames()
    assert members == [
        "guard", "mlv2.req", "core.bin",
        "GyroLogV5_a6600_20210810.mod",
        "Cine422_a6600_20210810.mod",
    ]

    # 3. Stage LF-only launcher + proven BT-compatible ram_kit_a6600_usb.c & compile libJit
    launcher_raw = (MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8")
    launcher_bytes = pin_launcher_lf(launcher_raw, tar_sha)
    staged_launcher = STAGE / "ram_launch_daily_a6600_20210810_usb.sh"
    staged_launcher.write_bytes(launcher_bytes)
    assert b"\r" not in launcher_bytes

    blobs_h = (
        "/* Generated by build_daily_combo_20210810_kit.py for ILCE-6600 38114_05.2021081001. */\n"
        f"/* archive sha256: {tar_sha} */\n"
        f"/* launcher sha256: {sha256_bytes(launcher_bytes)} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes)
    )
    (STAGE / "ram_kit_blobs.h").write_text(blobs_h, encoding="ascii", newline="\n")
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")

    libjit_out = OUT / "libJit_daily_a6600_20210810.so"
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
        "-o", str(libjit_out),
    ])

    raw_so = libjit_out.read_bytes()
    assert len(raw_so) <= 32 * 1024
    assert tar_sha.encode("ascii") in raw_so

    with libjit_out.open("rb") as f:
        elf = ELFFile(f)
        hdr = elf.header
        assert hdr["e_type"] == "ET_DYN" and hdr["e_machine"] == "EM_ARM"
        assert (hdr["e_flags"] & 0x200) != 0 and (hdr["e_flags"] & 0x400) == 0
        dt_needed = [
            t.needed
            for sec in elf.iter_sections() if isinstance(sec, DynamicSection)
            for t in sec.iter_tags() if t.entry.d_tag == "DT_NEEDED"
        ]
        assert not dt_needed
        dynsym = elf.get_section_by_name(".dynsym")
        undef = [s.name for s in dynsym.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef
        text = elf.get_section_by_name(".text")
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md_a.skipdata = True
        neon_hits = sum(
            1 for ins in md_a.disasm(text.data(), text["sh_addr"])
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str)
        )
        assert neon_hits == 0

    chunk_bytes = 16000
    chunk_count = (len(tar_bytes) + chunk_bytes - 1) // chunk_bytes
    manifest = {
        "target": "ILCE-6600",
        "fw_build": "38114_05.2021081001",
        "kit": "daily_combo_20210810 (Cine422 6K-1080 + 100p + GyroLogV5)",
        "avcam_constants": {
            "ORIL_DATA_VA": hex(ORIL_DATA_VA),
            "ORIL_DATA_SZ": hex(ORIL_DATA_SZ),
            "CINE_ROW_BASE_PA": hex(AVC_ROW_BASE_PA),
            "CINE_CH_4K_BASE_PA": hex(CH_4K_BASE_PA),
            "CINE_CH_100P_BASE_PA": hex(CH_100P_BASE_PA),
            "CINE_CH_HD_BASE_PA": hex(CH_HD_BASE_PA),
            "SSYC_PAS": [hex(SSYC_B0_PA), hex(SSYC_F8_PA), hex(SSYC_11C_PA)],
            "SITE7_APL0_PA": hex(SITE7_APL0_PA),
            "SITE8_CHROMA_PA": hex(SITE8_CHROMA_PA),
            "SITE9_IBUFWIDTH_PA": hex(SITE9_IBUFWIDTH_PA),
        },
        "mod_elf_audit": mod_elf_audit,
        "pack_info": pack_info,
        "inputs": verified,
        "tar": {
            "path": str(tar_path),
            "bytes": len(tar_bytes),
            "sha256": tar_sha,
            "members": members,
            "chunk_bytes": chunk_bytes,
            "chunk_count": chunk_count,
        },
        "libjit": {
            "path": str(libjit_out),
            "bytes": len(raw_so),
            "sha256": sha256_bytes(raw_so),
            "launcher_bytes": len(launcher_bytes),
            "launcher_sha256": sha256_bytes(launcher_bytes),
            "pinned_tar_sha256_present": True,
            "dt_needed": dt_needed,
            "undef_dynsyms": undef,
            "neon_hits": neon_hits,
        },
    }
    (OUT / "daily_combo_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
