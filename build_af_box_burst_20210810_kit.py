#!/usr/bin/env python3
"""Offline builder for Sony ILCE-6600 (38114_05.2021081001) AfBoxBurst (SMOD v2 + TGT1 + SMNU).

Dual TGT1 hooks locked to ORIL_DATA_VA / ORIL_DATA_SZ (override via --scan-report):
  1. viewUnified2.so + 0x002e3f88 (IsAfAreaVisibleInStillMode, 12B: 80b500af71f646ea031f012b)
     PC-relative blx #0x15541c handled cleanly via indirect `blx ip` from TGT1 word_patch!
     Returns 1 when active so AF box stays visible in single & burst stills.
  2. libObj.so + 0x00793cf4 (swapBuffers, 12B: 90b583b0044602afd0f86811, resume +13)
     Pre-swap GLES2 hollow 4-edge box (4 glScissor + glClear calls) using the exact 10
     verified GLES2 prologues from build_gyrolog_v5_kit.py, full GL state save/restore,
     1-frame transparent clear on OFF, and fail-closed skip on any prologue mismatch.

MUTUAL EXCLUSION: Hooks libObj.so + 0x00793cf4 — do NOT load simultaneously with GyroLogV5!
"""
from __future__ import annotations

import argparse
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
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "af_box_burst_20210810"
OUT = PORT / "build" / "af_box_burst_20210810"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
STAGE_P1 = PORT / "stage" / "phase1_smoke"
LOADER_ROOT = ROOT / "prism-loader"
RESEARCH_ROOT = ROOT / "prism-research"
MOD_LD = PORT / "stage" / "mlv2" / "mod_v2.ld"

sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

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
}

DEFAULT_ORIL_VA = 0x6450E500
DEFAULT_ORIL_SZ = 0x000D103C
DEFAULT_STILL_VIS_OFF = 0x002E3F88
DEFAULT_CALLEE_OFF = 0x0015541C
DEFAULT_GLES_SWAP_OFF = 0x00793CF4
ORIG_STILL_VIS_HEX = "80b500af71f646ea031f012b"
ORIG_GLES_SWAP_HEX = "90b583b0044602afd0f86811"

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38, 43, 44, 47, 48}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(__aeabi_.*div.*|memcpy|memset|memmove|memcmp|strlen|strcmp)$")

TRAMP_S = r'''.syntax unified
.thumb
.section .text

/* Relocated IsAfAreaVisibleInStillMode trampoline (viewUnified2.so + 0x002e3f88):
 * Original 12 bytes:
 *   80b5      push {r7, lr}
 *   00af      add r7, sp, #0
 *   71f646ea  blx #0x15541c   (PC-relative! Replaced with indirect blx ip via TGT1 word_patch)
 *   031f      subs r3, r0, #4
 *   012b      cmp r3, #1
 * Continues at viewUnified2.so + 0x002e3f95 (preserving r0, r3, and APSR flags). */
.balign 4
.global afbox_orig_still_vis
.hidden afbox_orig_still_vis
.thumb_func
afbox_orig_still_vis:
    push {r7, lr}
    add r7, sp, #0
    ldr.w ip, afbox_callee_word
    blx ip
    subs r3, r0, #4
    cmp r3, #1
    ldr.w pc, afbox_resume_vis_word
.balign 4
.global afbox_callee_word
.hidden afbox_callee_word
afbox_callee_word:
    .word 0
.global afbox_resume_vis_word
.hidden afbox_resume_vis_word
afbox_resume_vis_word:
    .word 0

/* Pre-eglSwapBuffers trampoline (libObj.so + 0x00793cf4):
 * Original 12 bytes:
 *   90b5      push {r4, r7, lr}
 *   83b0      sub sp, #0xc
 *   0446      mov r4, r0
 *   02af      add r7, sp, #8
 *   d0f86811  ldr.w r1, [r0, #0x168]
 * Continues at libObj.so + 0x00793d01. */
.balign 4
.global afbox_orig_egl_swap
.hidden afbox_orig_egl_swap
.thumb_func
afbox_orig_egl_swap:
    push {r4, r7, lr}
    sub sp, #0xc
    mov r4, r0
    add r7, sp, #8
    ldr.w r1, [r0, #0x168]
    ldr.w pc, [pc, #0]
.global afbox_resume_swap_word
.hidden afbox_resume_swap_word
afbox_resume_swap_word:
    .word 0

.section .note.GNU-stack,"",%progbits
'''

AFBOX_C = r'''/* Sony ILCE-6600 AfBoxBurst (SMOD v2 + TGT1 + SMNU).
 *
 * Dual hook:
 *   1. viewUnified2.so IsAfAreaVisibleInStillMode -> returns 1 when active.
 *   2. libObj.so swapBuffers (0x00793cf4) -> hollow 4-edge GLES2 box with full state restore.
 *
 * Submenu cfg[0..2] at __smod_bss + 4:
 *   cfg[0] Mode     : 0=Box + Unlock, 1=Unlock Only
 *   cfg[1] Box Size : 0=Small, 1=Medium, 2=Large
 *   cfg[2] Color    : 0=Green, 1=White, 2=Cyan, 3=Yellow
 */
#include <stdint.h>

#define AFB_MAGIC               0x42584641u /* "AFXB" */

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

struct afb_state {
    uint32_t magic;
    uint8_t  cfg[8];         /* offset 4: Mode, Box Size, Color */
    volatile uint32_t active;
    volatile uint32_t vis_hits;
    volatile uint32_t gl_draws;
    volatile uint8_t  gles_state; /* 0=uninit, 1=ok, 2=sig_mismatch */
    volatile uint8_t  box_drawn;  /* 1 if last swap had a box drawn (for 1-frame clear) */
    uint8_t  pad[2];
    uint32_t last_bx;
    uint32_t last_by;
    uint32_t last_bw;
    uint32_t last_bh;
};

extern uint8_t __smod_bss[] __attribute__((visibility("hidden")));
#define ST ((struct afb_state *)__smod_bss)

extern uint32_t afbox_orig_still_vis(uint32_t obj) __attribute__((visibility("hidden")));
extern uint32_t afbox_orig_egl_swap(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3)
    __attribute__((visibility("hidden")));

__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t afbox_libobj_base = 0;

static int is_user_ptr(uint32_t p) {
    return (p >= 0x01000000u && p < 0xbf000000u && (p & 3u) == 0u);
}

static int gles_bind(gles_api_t *gl) {
    uint32_t base = afbox_libobj_base;
    if (!is_user_ptr(base)) return 0;
    if (ST->gles_state == 2u) return 0;
    if (ST->gles_state == 0u) {
        for (uint32_t i = 0u; i < 10u; i++) {
            const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)(base + GLES_SIGS[i].off);
            for (uint32_t j = 0u; j < 8u; j++) {
                if (p[j] != GLES_SIGS[i].sig[j]) {
                    ST->gles_state = 2u;
                    return 0;
                }
            }
        }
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

static void gl_edge(const gles_api_t *gl, uint32_t fb_h,
                    uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    if (w == 0u || h == 0u || y + h > fb_h) return;
    gl->scissor((int32_t)x, (int32_t)(fb_h - y - h), (int32_t)w, (int32_t)h);
    gl->clear(0x4000u);
}

static void draw_hollow_box(const gles_api_t *gl, uint32_t fb_w, uint32_t fb_h,
                            uint32_t bx, uint32_t by, uint32_t bw, uint32_t bh,
                            uint32_t r, uint32_t g, uint32_t b, uint32_t a) {
    (void)fb_w;
    const uint32_t t = 2u;
    gl->clear_color(r, g, b, a);
    gl_edge(gl, fb_h, bx, by, bw, t);                 /* top */
    gl_edge(gl, fb_h, bx, by + bh - t, bw, t);        /* bottom */
    gl_edge(gl, fb_h, bx, by, t, bh);                 /* left */
    gl_edge(gl, fb_h, bx + bw - t, by, t, bh);        /* right */
}

__attribute__((visibility("default"), used))
uint32_t afbox_still_vis_hook(uint32_t obj) {
    if (ST->magic == AFB_MAGIC && ST->active) {
        ST->vis_hits++;
        return 1u;
    }
    return afbox_orig_still_vis(obj);
}

__attribute__((visibility("default"), used))
uint32_t afbox_egl_swap_hook(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3) {
    int want_draw = (ST->magic == AFB_MAGIC && ST->active && ST->cfg[0] == 0u);
    int want_clr  = (!want_draw && ST->box_drawn != 0u);
    if (want_draw || want_clr) {
        gles_api_t gl;
        if (gles_bind(&gl)) {
            uint8_t  was_sc    = gl.is_enabled(0x0C11u);
            int32_t  old_sc[4] = {0, 0, 640, 480};
            int32_t  vp[4]     = {0, 0, 640, 480};
            uint32_t old_cl[4] = {0u, 0u, 0u, 0u};
            uint8_t  old_mk[4] = {1u, 1u, 1u, 1u};
            gl.get_iv(0x0C10u, old_sc);
            gl.get_iv(0x0BA2u, vp);
            gl.get_fv(0x0C22u, old_cl);
            gl.get_bv(0x0C23u, old_mk);

            uint32_t fb_w = (vp[2] >= 320 && vp[2] <= 1280) ? (uint32_t)vp[2] : 640u;
            uint32_t fb_h = (vp[3] >= 240 && vp[3] <= 1024) ? (uint32_t)vp[3] : 480u;

            gl.color_mask(1u, 1u, 1u, 1u);
            gl.enable(0x0C11u);

            if (want_draw) {
                uint32_t sz_idx = (ST->cfg[1] <= 2u) ? ST->cfg[1] : 1u;
                uint32_t bw = (sz_idx == 0u) ? 44u : ((sz_idx == 2u) ? 96u : 68u);
                uint32_t bh = bw;
                uint32_t bx = (fb_w - bw) >> 1;
                uint32_t by = (fb_h - bh) >> 1;
                /* Color float bits: 0=Green, 1=White, 2=Cyan, 3=Yellow */
                uint32_t r = 0x3DCCCCCDu, g = 0x3F800000u, b = 0x3E800000u;
                if (ST->cfg[2] == 1u)      { r = 0x3F800000u; g = 0x3F800000u; b = 0x3F800000u; }
                else if (ST->cfg[2] == 2u) { r = 0x00000000u; g = 0x3F800000u; b = 0x3F800000u; }
                else if (ST->cfg[2] == 3u) { r = 0x3F800000u; g = 0x3F800000u; b = 0x00000000u; }
                draw_hollow_box(&gl, fb_w, fb_h, bx, by, bw, bh, r, g, b, 0x3F800000u);
                ST->last_bx = bx; ST->last_by = by; ST->last_bw = bw; ST->last_bh = bh;
                ST->box_drawn = 1u;
            } else {
                draw_hollow_box(&gl, fb_w, fb_h, ST->last_bx, ST->last_by,
                                ST->last_bw, ST->last_bh, 0u, 0u, 0u, 0u);
                ST->box_drawn = 0u;
            }

            gl.scissor(old_sc[0], old_sc[1], old_sc[2], old_sc[3]);
            gl.clear_color(old_cl[0], old_cl[1], old_cl[2], old_cl[3]);
            gl.color_mask(old_mk[0], old_mk[1], old_mk[2], old_mk[3]);
            if (!was_sc) gl.disable(0x0C11u);
            ST->gl_draws++;
        }
    }
    return afbox_orig_egl_swap(a0, a1, a2, a3);
}

__attribute__((visibility("default"), used))
void afbox_on(int on) {
    (void)on;
    ST->magic = AFB_MAGIC;
    ST->active = 1u;
}

__attribute__((visibility("default"), used))
void afbox_off(int on) {
    (void)on;
    ST->active = 0u;
}

__attribute__((visibility("default"), used))
void afbox_cfg(int reason) {
    (void)reason;
}
'''


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_scan_report(path: Path | None) -> dict[str, str]:
    kv: dict[str, str] = {}
    if not path:
        return kv
    for ln in path.read_text(encoding="utf-8").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print("CMD FAILED:", " ".join(str(c) for c in cmd), file=sys.stderr)
        if res.stdout:
            print("STDOUT:\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("STDERR:\n" + res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)
    return res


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


def audit_elf(elf_path: Path) -> dict[str, Any]:
    bad_helpers: list[str] = []
    neon_hits: list[str] = []
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        if symtab:
            for s in symtab.iter_symbols():
                if s.name and BAD_HELPER_RE.match(s.name) and s["st_shndx"] == "SHN_UNDEF":
                    bad_helpers.append(s.name)
        md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        for sec in elf.iter_sections():
            if not (sec["sh_flags"] & 0x4):
                continue
            data = sec.data()
            base = sec["sh_addr"]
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
    assert not bad_helpers, f"Bad runtime helpers in {elf_path.name}: {bad_helpers}"
    assert not neon_hits, f"NEON hits in {elf_path.name}: {neon_hits[:10]}"
    return {"elf": elf_path.name, "bad_helpers": bad_helpers, "neon_hits": len(neon_hits)}


def pin_launcher_lf(raw_text: str, digest: str) -> bytes:
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    head, sep, body = text.partition("\nset -eu\n")
    assert sep
    return f"{head}\nset -- {digest}{sep}{body}".encode("ascii")


def c_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return f"static const unsigned char {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Build AfBoxBurst_a6600_20210810.mod")
    ap.add_argument("--scan-report", type=Path, help="Optional super_scan_report.txt path")
    ap.add_argument("--check", action="store_true", help="Verify built artifacts match manifest SHA-256")
    args = ap.parse_args()

    if args.check:
        mf = json.loads((OUT / "af_box_burst_20210810_manifest.json").read_text(encoding="utf-8"))
        for key in ("mod", "archive", "libjit"):
            p = Path(mf[key]["path"])
            assert sha256_bytes(p.read_bytes()) == mf[key]["sha256"], f"SHA mismatch on {key}"
        print("AF_BOX_BURST CHECK PASS.")
        return 0

    kv = parse_scan_report(args.scan_report)
    oril_va = int(kv.get("ORIL_DATA_VA", hex(DEFAULT_ORIL_VA)), 0)
    oril_sz = int(kv.get("ORIL_DATA_SZ", hex(DEFAULT_ORIL_SZ)), 0)
    still_vis_off = int(kv.get("AFBOX_STILL_VIS_OFF", hex(DEFAULT_STILL_VIS_OFF)), 0)
    callee_off = int(kv.get("AFBOX_CALLEE_OFF", hex(DEFAULT_CALLEE_OFF)), 0)
    swap_off = int(kv.get("GLES_SWAP_OFF", hex(DEFAULT_GLES_SWAP_OFF)), 0)

    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    (STAGE / "af_box_burst.c").write_text(AFBOX_C, encoding="ascii", newline="\n")
    (STAGE / "af_box_burst_trampoline.S").write_text(TRAMP_S, encoding="ascii", newline="\n")

    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Os", "-g0", "-fno-jump-tables",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
    ]
    run([*common, "-c", str(STAGE / "af_box_burst.c"), "-o", str(OUT / "afb.o")])
    run([*common, "-c", str(STAGE / "af_box_burst_trampoline.S"), "-o", str(OUT / "afb_tramp.o")])
    audit_obj_relocs(OUT / "afb.o")
    audit_obj_relocs(OUT / "afb_tramp.o")

    elf_out = OUT / "af_box_burst.elf"
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD),
         str(OUT / "afb.o"), str(OUT / "afb_tramp.o"), "-o", str(elf_out)])
    elf_audit = audit_elf(elf_out)

    targets_spec = {
        "targets": [
            {
                "oril_b8": oril_va,
                "oril_bc": oril_sz,
                "hooks": [
                    {
                        "lib": "viewUnified2.so",
                        "offset": still_vis_off,
                        "orig_hex": ORIG_STILL_VIS_HEX,
                        "handler_sym": "afbox_still_vis_hook",
                    },
                    {
                        "lib": "libObj.so",
                        "offset": swap_off,
                        "orig_hex": ORIG_GLES_SWAP_HEX,
                        "handler_sym": "afbox_egl_swap_hook",
                    },
                ],
                "word_patches": [
                    {"symbol": "afbox_callee_word", "lib": "viewUnified2.so", "value": callee_off},
                    {"symbol": "afbox_resume_vis_word", "lib": "viewUnified2.so", "value": still_vis_off + 13},
                    {"symbol": "afbox_resume_swap_word", "lib": "libObj.so", "value": swap_off + 13},
                    {"symbol": "afbox_libobj_base", "lib": "libObj.so", "value": 0},
                ],
            }
        ]
    }
    tgt_json = STAGE / "targets_a6600.json"
    tgt_json.write_text(json.dumps(targets_spec, indent=2) + "\n", encoding="utf-8")

    mod_out = OUT / "AfBoxBurst_a6600_20210810.mod"
    pack_res = run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(elf_out),
            "--name", "AF Box Burst",
            "--on", "afbox_on", "--off", "afbox_off",
            "--bss", "64",
            "--submenu-bss-off", "4",
            "--submenu-cfg", "afbox_cfg",
            "--targets-json", str(tgt_json),
            "--submenu-item", "Mode:0:Box + Unlock|Unlock Only",
            "--submenu-item", "Box Size:1:Small|Medium|Large",
            "--submenu-item", "Color:0:Green|White|Cyan|Yellow",
            "--out", str(mod_out),
        ],
        cwd=LOADER_ROOT,
    )
    pack_info = json.loads(pack_res.stdout)
    mod_bytes = mod_out.read_bytes()
    mod_sha = sha256_bytes(mod_bytes)
    smod_info = parse_smod(mod_bytes)
    assert smod_info.name == "AF Box Burst" and smod_info.lifecycle
    assert pack_info.get("submenu_items") == 3

    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("AfBoxBurst_a6600_20210810.mod", (mod_out, mod_sha, 0o600)),
    ]
    verified: dict[str, Any] = {}
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        assert sha256_bytes(data) == expected_sha, f"SHA mismatch for {name}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": expected_sha}

    tar_path = OUT / "MLV2_AFBOX_A6600_20210810.TAR"
    with tarfile.open(tar_path, "w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, (path, _sha, mode) in all_members:
            data = path.read_bytes()
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = tar_path.read_bytes()
    tar_sha = sha256_bytes(tar_bytes)

    launcher_bytes = pin_launcher_lf((MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8"), tar_sha)
    (STAGE / "ram_kit_blobs.h").write_text(
        f"/* Generated by build_af_box_burst_20210810_kit.py */\n/* archive sha256: {tar_sha} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes),
        encoding="ascii", newline="\n",
    )
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")
    libjit_so = OUT / "libJit_afbox_a6600_20210810.so"
    run([
        str(ZIG), "cc", "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-tree-vectorize",
        "-fPIC", "-shared", "-nostdlib", "-Wall", "-Wextra", "-Werror",
        "-Wl,-soname,libJit.so,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        "-s", "-I", str(STAGE), str(STAGE / "ram_kit_a6600_usb.c"), "-o", str(libjit_so),
    ])
    libjit_bytes = libjit_so.read_bytes()
    assert tar_sha.encode("ascii") in libjit_bytes

    manifest = {
        "target": "ILCE-6600 (38114_05.2021081001)",
        "oril": {"b8": hex(oril_va), "bc": hex(oril_sz)},
        "hooks": {
            "still_vis_off": hex(still_vis_off),
            "still_vis_callee_off": hex(callee_off),
            "gles_swap_off": hex(swap_off),
        },
        "mutual_exclusion": "Hooks libObj.so + 0x00793cf4 (swapBuffers) — do NOT load simultaneously with GyroLogV5!",
        "scan_report_used": str(args.scan_report) if args.scan_report else None,
        "status": "READY_FOR_SCAN_UPDATE" if not args.scan_report else "SCAN_VERIFIED_BUILD",
        "mod": {
            "path": str(mod_out), "bytes": len(mod_bytes), "sha256": mod_sha,
            "code_bytes": pack_info["code_bytes"], "bss_bytes": 64,
            "submenu_items": pack_info.get("submenu_items"),
            "audit": elf_audit,
        },
        "archive": {"path": str(tar_path), "bytes": len(tar_bytes), "sha256": tar_sha, "members": verified},
        "libjit": {"path": str(libjit_so), "bytes": len(libjit_bytes), "sha256": sha256_bytes(libjit_bytes)},
    }
    (OUT / "af_box_burst_20210810_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
