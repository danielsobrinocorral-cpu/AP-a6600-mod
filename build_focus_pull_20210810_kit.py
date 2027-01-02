#!/usr/bin/env python3
"""Offline builder for Sony ILCE-6600 (38114_05.2021081001) FocusPull (SMOD v2 + TGT1 + SMNU).

Zero-hook mathematically smoothed video focus pull using Python-generated 257-entry
inverse-CDF uint16_t timing tables (zero float, zero __aeabi_*div*):
  * Cinema S (quintic minimum-jerk: 10t^3 - 15t^4 + 6t^5)
  * Cosine S ((1 - cos(pi*t)) / 2)
  * Ease-Out (1 - (1 - t)^3)
  * Linear (t)

Monitors IMG_REC_FLAG_PA = 0x0450C492 (O_RDONLY) for "On Rec Start", or runs immediately.
Calls verified libObj.so MWF::ObjMsg / IssueCommandSync ARM PLT stubs via TGT1 word_patches.
Fail-closed runtime ORIL header check before issuing any lens command.

Builds:
  a6600_port/build/focus_pull_20210810/FocusPull_a6600_20210810.mod
  a6600_port/build/focus_pull_20210810/MLV2_FOCUSPULL_A6600_20210810.TAR
  a6600_port/build/focus_pull_20210810/libJit_focuspull_a6600_20210810.so
  a6600_port/build/focus_pull_20210810/focus_pull_20210810_manifest.json
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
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
STAGE = PORT / "stage" / "focus_pull_20210810"
OUT = PORT / "build" / "focus_pull_20210810"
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
        "b854d1f9ac8086150b0356e68a4168f30281d88acba6bfe166f2cc1ad02cc70b",
        0o600,
    ),
}

DEFAULT_ORIL_VA = 0x6450E500
DEFAULT_ORIL_SZ = 0x000D103C
DEFAULT_GET_OBJ_HANDLE = 0x0037C712
DEFAULT_OBJMSG_U32 = 0x001000C0
DEFAULT_OBJMSG0 = 0x00100058
DEFAULT_OBJMSG_DTOR = 0x000FF8C0
DEFAULT_ADD_PARAM = 0x00101E88
DEFAULT_PARAM_INT = 0x00100C10
DEFAULT_PARAM_DTOR = 0x000FF23C
DEFAULT_ISSUE_SYNC = 0x001007F8

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38, 43, 44, 47, 48}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(__aeabi_.*div.*|memcpy|memset|memmove|memcmp|strlen|strcmp)$")


def inv_cdf_table(fwd_fn, n: int = 256) -> list[int]:
    """Invert strictly increasing easing position s(t) on [0,1] -> t(s) quantized to uint16 [0..65535]."""
    out = [0]
    for i in range(1, n):
        target = i / n
        lo, hi = 0.0, 1.0
        for _ in range(48):
            mid = 0.5 * (lo + hi)
            if fwd_fn(mid) < target:
                lo = mid
            else:
                hi = mid
        out.append(int(round(0.5 * (lo + hi) * 65535.0)))
    out.append(65535)
    return out


def gen_easing_header() -> str:
    cinema_s = inv_cdf_table(lambda t: t * t * t * (10.0 - 15.0 * t + 6.0 * t * t))
    cosine_s = inv_cdf_table(lambda t: 0.5 * (1.0 - math.cos(math.pi * t)))
    ease_out = inv_cdf_table(lambda t: 1.0 - (1.0 - t) ** 3)
    linear = inv_cdf_table(lambda t: t)

    def fmt(name: str, arr: list[int]) -> str:
        rows = []
        for i in range(0, len(arr), 16):
            rows.append("    " + ", ".join(f"{v:5d}u" for v in arr[i : i + 16]) + ",")
        return f"static const uint16_t {name}[257] = {{\n" + "\n".join(rows) + "\n};\n"

    return (
        "/* Auto-generated 257-entry inverse-CDF easing tables (0..65535 normalized time). */\n"
        + fmt("FP_INV_CINEMA_S", cinema_s)
        + fmt("FP_INV_COSINE_S", cosine_s)
        + fmt("FP_INV_EASE_OUT", ease_out)
        + fmt("FP_INV_LINEAR", linear)
    )


FOCUS_PULL_C = r'''/* Sony ILCE-6600 FocusPull (zero-hook SMOD v2 + TGT1 + SMNU).
 *
 * Inverse-CDF minimum-jerk / cosine / ease-out / linear video focus pulls using
 * Sony MWF::ObjMsg command 0x3100/0x6530 (verified from libObj.so + 0x004b5fa0).
 *
 * Submenu cfg[0..5] at __smod_bss + 4:
 *   cfg[0] Direction  : 0=Far->Near, 1=Near->Far, 2=Ping-Pong F, 3=Ping-Pong N
 *   cfg[1] Pull Steps : 0=30, 1=60, 2=120, 3=240, 4=400
 *   cfg[2] Duration   : 0=3s, 1=6s, 2=10s, 3=20s, 4=40s
 *   cfg[3] Easing     : 0=Cinema S, 1=Cosine S, 2=Ease-Out, 3=Linear
 *   cfg[4] Trigger    : 0=On Rec Start, 1=Immediate
 *   cfg[5] Lead-In    : 0=0s, 1=1s, 2=2s, 3=5s
 */
#include <stdint.h>
#include "fp_tables.h"

#define FP_MAGIC            0x4C504346u /* "FCPL" */
#define FP_ORIL_PA          0x035C6000u
#define FP_REC_FLAG_PA      0x0450C492u

#define OBJID_CAMERA        8u
#define MSG_CAT_FOCUS       0x3100u
#define MSG_ID_STEP_FOCUS   0x6530u
#define PARAM_STEP_DIR      0x9c40u
#define STEP_NEAR           0x68cu
#define STEP_FAR            0x68du

#define SYS_exit            1
#define SYS_write           4
#define SYS_open            5
#define SYS_close           6
#define SYS_munmap          91
#define SYS_clone           120
#define SYS_nanosleep       162
#define SYS_mmap2           192

#define CLONE_VM            0x00000100
#define CLONE_FS            0x00000200
#define CLONE_FILES         0x00000400
#define CLONE_SIGHAND       0x00000800
#define CLONE_THREAD        0x00010000
#define CLONE_SYSVSEM       0x00040000
#define CLONE_FLAGS         (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)
#define WORKER_STACK_SZ     32768u

#define O_RDONLY            00000000
#define O_WRONLY            00000001
#define O_CREAT             00000100
#define O_APPEND            00002000

struct fp_timespec {
    int32_t tv_sec;
    int32_t tv_nsec;
};

struct fp_state {
    uint32_t magic;
    uint8_t  cfg[8];        /* offset 4: SMNU cfg[0..5] */
    volatile uint32_t active;
    volatile uint32_t running;
    uint32_t worker_stack_va;
    uint32_t pulls_done;
    uint32_t steps_issued;
    uint32_t last_oril_ok;
    uint32_t last_rc;
};

extern uint8_t __smod_bss[] __attribute__((visibility("hidden")));
#define FP_ST ((struct fp_state *)__smod_bss)

/* TGT1 word_patches: populated with live libObj.so base + offset by Mod Loader v2. */
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_oril_va_exp = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_oril_sz_exp = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_fn_get_obj_handle = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_fn_objmsg_u32 = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_fn_objmsg0 = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_fn_objmsg_dtor = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_fn_add_param = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_fn_param_int = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_fn_param_dtor = 0;
__attribute__((section(".text"), visibility("hidden"), used, aligned(4)))
volatile uint32_t fp_fn_issue_cmd_sync = 0;

static long sc2(long n, long a, long b) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r7) : "memory");
    return r0;
}
static long sc3(long n, long a, long b, long c) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}
static long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory");
    return r0;
}

static void fp_log(const char *msg) {
    uint32_t len = 0u;
    while (msg[len]) len++;
    long fd = sc3(SYS_open, (long)"/tmp_bt/mods/focus_pull.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        sc3(SYS_write, fd, (long)msg, (long)len);
        sc3(SYS_close, fd, 0, 0);
    }
}

static void fp_sleep_ms(uint32_t ms) {
    if (ms == 0u) return;
    struct fp_timespec ts;
    uint32_t sec = 0u;
    while (ms >= 1000u) { ms -= 1000u; sec++; }
    ts.tv_sec = (int32_t)sec;
    ts.tv_nsec = (int32_t)(ms * 1000000u);
    sc2(SYS_nanosleep, (long)&ts, 0);
}

static int fp_verify_oril(void) {
    long fd = sc3(SYS_open, (long)"/dev/mem", O_RDONLY, 0);
    if (fd < 0) return 0;
    long page = sc6(SYS_mmap2, 0, 4096, 1 /* PROT_READ */, 1 /* MAP_SHARED */, fd, (long)(FP_ORIL_PA >> 12));
    int ok = 0;
    if (!(page < 0 && page > -4096)) {
        volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)page;
        if (p[0xB8u / 4u] == fp_oril_va_exp && p[0xBCu / 4u] == fp_oril_sz_exp) ok = 1;
        sc3(SYS_munmap, page, 4096, 0);
    }
    sc3(SYS_close, fd, 0, 0);
    return ok;
}

static int fp_read_rec_flag(void) {
    long fd = sc3(SYS_open, (long)"/dev/mem", O_RDONLY, 0);
    if (fd < 0) return -1;
    long page = sc6(SYS_mmap2, 0, 4096, 1 /* PROT_READ */, 1 /* MAP_SHARED */, fd, (long)(FP_REC_FLAG_PA >> 12));
    int val = -1;
    if (!(page < 0 && page > -4096)) {
        volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)page;
        val = (int)p[FP_REC_FLAG_PA & 0xfffu];
        sc3(SYS_munmap, page, 4096, 0);
    }
    sc3(SYS_close, fd, 0, 0);
    return val;
}

static uint32_t fp_lerp_u(const uint16_t *tbl, uint32_t step_idx, uint32_t total_steps) {
    /* Map step_idx in [0..total_steps] to Q8 index in [0..256*256] using shift-only linear interp. */
    if (step_idx == 0u) return 0u;
    if (step_idx >= total_steps) return 65535u;
    /* Avoid __aeabi_uidiv: use repeated subtraction (total_steps <= 400). */
    uint32_t num = step_idx << 16;
    uint32_t q = 0u;
    uint32_t bit = 1u << 16;
    uint32_t d = total_steps << 16;
    while (bit != 0u) {
        if (num >= d) { num -= d; q |= bit; }
        d >>= 1;
        bit >>= 1;
    }
    uint32_t idx = q >> 8;
    uint32_t frac = q & 0xFFu;
    if (idx >= 256u) return tbl[256];
    uint32_t a = tbl[idx];
    uint32_t b = tbl[idx + 1u];
    return a + (((b - a) * frac) >> 8);
}

static const uint16_t *fp_pick_table(uint8_t mode) {
    if (mode == 1u) return FP_INV_COSINE_S;
    if (mode == 2u) return FP_INV_EASE_OUT;
    if (mode == 3u) return FP_INV_LINEAR;
    return FP_INV_CINEMA_S;
}

static uint32_t fp_issue_one_step(uint32_t dir_code) {
    if (!fp_fn_get_obj_handle || !fp_fn_objmsg_u32 || !fp_fn_objmsg0 ||
        !fp_fn_objmsg_dtor || !fp_fn_add_param || !fp_fn_param_int ||
        !fp_fn_param_dtor || !fp_fn_issue_cmd_sync) {
        return 0xDEAD0001u;
    }
    void *(*get_handle)(uint32_t) = (void *)(uintptr_t)fp_fn_get_obj_handle;
    void (*msg_u32)(void *, uint32_t, uint32_t) = (void *)(uintptr_t)fp_fn_objmsg_u32;
    void (*msg0)(void *) = (void *)(uintptr_t)fp_fn_objmsg0;
    void (*msg_dtor)(void *) = (void *)(uintptr_t)fp_fn_objmsg_dtor;
    void (*add_param)(void *, uint32_t, const void *) = (void *)(uintptr_t)fp_fn_add_param;
    void (*param_int)(void *, int32_t) = (void *)(uintptr_t)fp_fn_param_int;
    void (*param_dtor)(void *) = (void *)(uintptr_t)fp_fn_param_dtor;
    uint32_t (*issue_sync)(void *, void *, void *) = (void *)(uintptr_t)fp_fn_issue_cmd_sync;

    void *handle = get_handle(OBJID_CAMERA);
    if (!handle) return 0xDEAD0002u;

    uint32_t msg[32];
    uint32_t resp[32];
    uint32_t prm[16];
    for (int i = 0; i < 32; i++) { msg[i] = 0u; resp[i] = 0u; }
    for (int i = 0; i < 16; i++) prm[i] = 0u;

    msg_u32(msg, MSG_CAT_FOCUS, MSG_ID_STEP_FOCUS);
    msg0(resp);
    param_int(prm, (int32_t)dir_code);
    add_param(msg, PARAM_STEP_DIR, prm);
    param_dtor(prm);
    uint32_t rc = issue_sync(handle, msg, resp);
    msg_dtor(resp);
    msg_dtor(msg);
    return rc;
}

static void fp_run_pass(struct fp_state *s, uint32_t dir_code, uint32_t steps,
                        uint32_t dur_ms, const uint16_t *tbl) {
    uint32_t prev_t_ms = 0u;
    for (uint32_t i = 1u; i <= steps && s->active; i++) {
        uint32_t u = fp_lerp_u(tbl, i, steps);
        uint32_t t_ms = (uint32_t)((((uint64_t)dur_ms) * (uint64_t)u) >> 16);
        uint32_t dt_ms = (t_ms > prev_t_ms) ? (t_ms - prev_t_ms) : 0u;
        prev_t_ms = t_ms;
        if (dt_ms > 0u) fp_sleep_ms(dt_ms);
        if (!s->active) break;
        s->last_rc = fp_issue_one_step(dir_code);
        s->steps_issued++;
    }
}

__attribute__((visibility("default"), used))
uint32_t fp_run_pull(void) {
    struct fp_state *s = FP_ST;
    if (!fp_verify_oril()) {
        s->last_oril_ok = 0u;
        fp_log("FP_ORIL_FAIL\n");
        return 0u;
    }
    s->last_oril_ok = 1u;

    static const uint16_t STEPS_LUT[5] = { 30u, 60u, 120u, 240u, 400u };
    static const uint16_t DUR_MS_LUT[5] = { 3000u, 6000u, 10000u, 20000u, 40000u };
    static const uint16_t LEAD_MS_LUT[4] = { 0u, 1000u, 2000u, 5000u };

    uint8_t dir_cfg = s->cfg[0] <= 3u ? s->cfg[0] : 0u;
    uint32_t steps = STEPS_LUT[s->cfg[1] <= 4u ? s->cfg[1] : 1u];
    uint32_t dur_ms = DUR_MS_LUT[s->cfg[2] <= 4u ? s->cfg[2] : 1u];
    const uint16_t *tbl = fp_pick_table(s->cfg[3] <= 3u ? s->cfg[3] : 0u);
    uint8_t trig = s->cfg[4] <= 1u ? s->cfg[4] : 0u;
    uint32_t lead_ms = LEAD_MS_LUT[s->cfg[5] <= 3u ? s->cfg[5] : 0u];

    if (trig == 0u) {
        /* Wait briefly (up to 300 x 100ms = 30s) for recording flag rising edge. */
        int prev = fp_read_rec_flag();
        int started = 0;
        for (uint32_t w = 0u; w < 300u && s->active; w++) {
            int cur = fp_read_rec_flag();
            if (cur > 0 && prev == 0) { started = 1; break; }
            prev = cur;
            fp_sleep_ms(100u);
        }
        if (!started) {
            fp_log("FP_ABORT_NO_REC\n");
            return 0u;
        }
    }

    if (lead_ms > 0u && s->active) fp_sleep_ms(lead_ms);
    if (!s->active) { fp_log("FP_ABORT\n"); return 0u; }

    fp_log("FP_START\n");
    uint32_t d1 = (dir_cfg == 0u || dir_cfg == 2u) ? STEP_NEAR : STEP_FAR;
    uint32_t d2 = (d1 == STEP_NEAR) ? STEP_FAR : STEP_NEAR;
    fp_run_pass(s, d1, steps, dur_ms, tbl);
    if (s->active && (dir_cfg == 2u || dir_cfg == 3u)) {
        fp_sleep_ms(500u);
        fp_run_pass(s, d2, steps, dur_ms, tbl);
    }
    s->pulls_done++;
    fp_log("FP_DONE\n");
    return s->steps_issued;
}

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

static void fp_worker_entry(void) {
    struct fp_state *s = FP_ST;
    s->running = 1u;
    (void)fp_run_pull();
    s->running = 0u;
}

__attribute__((visibility("default"), used))
void fp_on(int on) {
    (void)on;
    struct fp_state *s = FP_ST;
    s->magic = FP_MAGIC;
    s->active = 1u;
    fp_log("FP_ON\n");
    if (s->running) return;
    if (!s->worker_stack_va) {
        long st = sc6(SYS_mmap2, 0, WORKER_STACK_SZ, 3 /* PROT_READ|PROT_WRITE */,
                      0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
        if (st < 0 && st > -4096) {
            fp_log("FP_STACK_FAIL\n");
            return;
        }
        s->worker_stack_va = (uint32_t)st;
    }
    uint32_t top = (s->worker_stack_va + WORKER_STACK_SZ) & ~15u;
    (void)spawn_worker_thread(fp_worker_entry, top);
}

__attribute__((visibility("default"), used))
void fp_off(int on) {
    (void)on;
    struct fp_state *s = FP_ST;
    s->active = 0u;
    s->magic = 0u;
    fp_log("FP_OFF\n");
}

__attribute__((visibility("default"), used))
void fp_cfg(int reason) {
    (void)reason;
    fp_log("FP_CFG\n");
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
    ap = argparse.ArgumentParser(description="Build FocusPull_a6600_20210810.mod")
    ap.add_argument("--scan-report", type=Path, help="Optional super_scan_report.txt path")
    ap.add_argument("--check", action="store_true", help="Verify built artifacts match manifest SHA-256")
    args = ap.parse_args()

    if args.check:
        mf = json.loads((OUT / "focus_pull_20210810_manifest.json").read_text(encoding="utf-8"))
        for key in ("mod", "archive", "libjit"):
            p = Path(mf[key]["path"])
            assert sha256_bytes(p.read_bytes()) == mf[key]["sha256"], f"SHA mismatch on {key}"
        print("FOCUS_PULL CHECK PASS.")
        return 0

    kv = parse_scan_report(args.scan_report)
    oril_va = int(kv.get("ORIL_DATA_VA", hex(DEFAULT_ORIL_VA)), 0)
    oril_sz = int(kv.get("ORIL_DATA_SZ", hex(DEFAULT_ORIL_SZ)), 0)
    objmsg_u32 = int(kv.get("FP_OBJMSG_U32_OFF", hex(DEFAULT_OBJMSG_U32)), 0)
    objmsg0 = int(kv.get("FP_OBJMSG0_OFF", hex(DEFAULT_OBJMSG0)), 0)
    param_int = int(kv.get("FP_PARAMINT_OFF", hex(DEFAULT_PARAM_INT)), 0)
    add_param = int(kv.get("FP_ADDPARAM_OFF", hex(DEFAULT_ADD_PARAM)), 0)
    param_dtor = int(kv.get("FP_DTOR_PARAM_OFF", hex(DEFAULT_PARAM_DTOR)), 0)

    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    (STAGE / "fp_tables.h").write_text(gen_easing_header(), encoding="ascii", newline="\n")
    c_src = FOCUS_PULL_C.replace(
        "volatile uint32_t fp_oril_va_exp = 0;",
        f"volatile uint32_t fp_oril_va_exp = {oril_va:#x}u;",
    ).replace(
        "volatile uint32_t fp_oril_sz_exp = 0;",
        f"volatile uint32_t fp_oril_sz_exp = {oril_sz:#x}u;",
    )
    (STAGE / "focus_pull.c").write_text(c_src, encoding="ascii", newline="\n")

    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Os", "-g0", "-fno-jump-tables",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
        "-I", str(STAGE),
    ]
    run([*common, "-c", str(STAGE / "focus_pull.c"), "-o", str(OUT / "fp.o")])
    audit_obj_relocs(OUT / "fp.o")

    elf_out = OUT / "focus_pull.elf"
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD), str(OUT / "fp.o"), "-o", str(elf_out)])
    elf_audit = audit_elf(elf_out)

    targets_spec = {
        "targets": [
            {
                "oril_b8": oril_va,
                "oril_bc": oril_sz,
                "hooks": [],
                "word_patches": [
                    {"symbol": "fp_fn_get_obj_handle", "lib": "libObj.so", "value": DEFAULT_GET_OBJ_HANDLE | 1},
                    {"symbol": "fp_fn_objmsg_u32", "lib": "libObj.so", "value": objmsg_u32},
                    {"symbol": "fp_fn_objmsg0", "lib": "libObj.so", "value": objmsg0},
                    {"symbol": "fp_fn_objmsg_dtor", "lib": "libObj.so", "value": DEFAULT_OBJMSG_DTOR},
                    {"symbol": "fp_fn_add_param", "lib": "libObj.so", "value": add_param},
                    {"symbol": "fp_fn_param_int", "lib": "libObj.so", "value": param_int},
                    {"symbol": "fp_fn_param_dtor", "lib": "libObj.so", "value": param_dtor},
                    {"symbol": "fp_fn_issue_cmd_sync", "lib": "libObj.so", "value": DEFAULT_ISSUE_SYNC},
                ],
            }
        ]
    }
    tgt_json = STAGE / "targets_a6600.json"
    tgt_json.write_text(json.dumps(targets_spec, indent=2) + "\n", encoding="utf-8")

    mod_out = OUT / "FocusPull_a6600_20210810.mod"
    pack_res = run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(elf_out),
            "--name", "Focus Pull",
            "--on", "fp_on", "--off", "fp_off",
            "--bss", "64",
            "--submenu-bss-off", "4",
            "--submenu-cfg", "fp_cfg",
            "--targets-json", str(tgt_json),
            "--submenu-item", "Direction:0:Far -> Near|Near -> Far|Ping-Pong F|Ping-Pong N",
            "--submenu-item", "Pull Steps:1:30|60|120|240|400",
            "--submenu-item", "Duration:1:3 s|6 s|10 s|20 s|40 s",
            "--submenu-item", "Easing:0:Cinema S|Cosine S|Ease-Out|Linear",
            "--submenu-item", "Trigger:0:On Rec Start|Immediate",
            "--submenu-item", "Lead-In:0:0 s|1 s|2 s|5 s",
            "--out", str(mod_out),
        ],
        cwd=LOADER_ROOT,
    )
    pack_info = json.loads(pack_res.stdout)
    mod_bytes = mod_out.read_bytes()
    mod_sha = sha256_bytes(mod_bytes)
    smod_info = parse_smod(mod_bytes)
    assert smod_info.name == "Focus Pull" and smod_info.lifecycle
    assert pack_info.get("submenu_items") == 6

    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("FocusPull_a6600_20210810.mod", (mod_out, mod_sha, 0o600)),
    ]
    verified: dict[str, Any] = {}
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        assert sha256_bytes(data) == expected_sha, f"SHA mismatch for {name}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": expected_sha}

    tar_path = OUT / "MLV2_FOCUSPULL_A6600_20210810.TAR"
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
        f"/* Generated by build_focus_pull_20210810_kit.py */\n/* archive sha256: {tar_sha} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes),
        encoding="ascii", newline="\n",
    )
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")
    libjit_so = OUT / "libJit_focuspull_a6600_20210810.so"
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
        "scan_report_used": str(args.scan_report) if args.scan_report else None,
        "status": "READY_FOR_SCAN_UPDATE" if not args.scan_report else "SCAN_VERIFIED_BUILD",
        "mod": {
            "path": str(mod_out), "bytes": len(mod_bytes), "sha256": mod_sha,
            "code_bytes": pack_info["code_bytes"], "bss_bytes": 64,
            "hooks": 0, "submenu_items": pack_info.get("submenu_items"),
            "audit": elf_audit,
        },
        "archive": {"path": str(tar_path), "bytes": len(tar_bytes), "sha256": tar_sha, "members": verified},
        "libjit": {"path": str(libjit_so), "bytes": len(libjit_bytes), "sha256": sha256_bytes(libjit_bytes)},
    }
    (OUT / "focus_pull_20210810_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
