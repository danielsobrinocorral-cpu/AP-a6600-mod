#!/usr/bin/env python3
"""Unicorn ARM Thumb verifier for AfBoxBurst_a6600_20210810.mod (4 checks)."""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
OUT = ROOT / "a6600_port" / "build" / "af_box_burst_20210810"
ELF_PATH = OUT / "af_box_burst.elf"
sys.path.insert(0, str(ROOT / "prism-loader"))
from tools.research.pack_mod import extract_elf_text  # noqa: E402

CODE_BASE = 0x10000000
LIBOBJ_BASE = 0x20000000
VIEWU2_BASE = 0x30000000
STACK_TOP = 0x40040000
STOP_ADDR = 0x70000000

GLES_SIGS = {
    0x0076A490: ("enable",       bytes.fromhex("2de9f04700af0546")),
    0x0076A700: ("disable",      bytes.fromhex("2de9f04700af0546")),
    0x00767E80: ("is_enabled",   bytes.fromhex("2de9f04700af0546")),
    0x00767470: ("scissor",      bytes.fromhex("2de9f04f85b002af")),
    0x0076B960: ("clear_color",  bytes.fromhex("2de9f04f85b002af")),
    0x0076BA00: ("clear",        bytes.fromhex("2de9f04700af0546")),
    0x0076B7A0: ("color_mask",   bytes.fromhex("2de9f04f85b002af")),
    0x00768DD0: ("get_iv",       bytes.fromhex("2de9f04700af0e46")),
    0x007690D0: ("get_fv",       bytes.fromhex("2de9f04700af0e46")),
    0x007693E0: ("get_bv",       bytes.fromhex("2de9f04700af0e46")),
}


def get_sym(name: str) -> int:
    with ELF_PATH.open("rb") as f:
        elf = ELFFile(f)
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s.name == name:
                return s["st_value"]
    raise KeyError(name)


def main() -> int:
    mf = json.loads((OUT / "af_box_burst_20210810_manifest.json").read_text(encoding="utf-8"))
    still_vis_off = int(mf["hooks"]["still_vis_off"], 16)
    callee_off = int(mf["hooks"]["still_vis_callee_off"], 16)
    swap_off = int(mf["hooks"]["gles_swap_off"], 16)

    _, code, _ = extract_elf_text(ELF_PATH.read_bytes(), expected_code_addr=0)
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(CODE_BASE, 0x100000, UC_PROT_ALL)
    mu.mem_map(LIBOBJ_BASE + 0x760000, 0x40000, UC_PROT_ALL)
    mu.mem_map(VIEWU2_BASE + (callee_off & ~0xFFF), 0x2000, UC_PROT_ALL)
    mu.mem_map(VIEWU2_BASE + (still_vis_off & ~0xFFF), 0x2000, UC_PROT_ALL)
    mu.mem_map(STACK_TOP - 0x40000, 0x40000, UC_PROT_ALL)
    mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)
    mu.mem_write(CODE_BASE, code)

    # Patch TGT1 word_patches
    mu.mem_write(CODE_BASE + (get_sym("afbox_callee_word") & ~1), struct.pack("<I", VIEWU2_BASE + callee_off))
    mu.mem_write(CODE_BASE + (get_sym("afbox_resume_vis_word") & ~1), struct.pack("<I", VIEWU2_BASE + still_vis_off + 13))
    mu.mem_write(CODE_BASE + (get_sym("afbox_resume_swap_word") & ~1), struct.pack("<I", LIBOBJ_BASE + swap_off + 13))
    mu.mem_write(CODE_BASE + (get_sym("afbox_libobj_base") & ~1), struct.pack("<I", LIBOBJ_BASE))

    # Real viewUnified2.so resume tail stub: at still_vis_off+12 just pop {r7, pc} with r0=0!
    mu.mem_write(VIEWU2_BASE + still_vis_off + 12, bytes.fromhex("002080bd"))
    # Callee (ARM): bx lr (1eff2fe1) intercepted by hook_code to return 0
    mu.mem_write(VIEWU2_BASE + callee_off, bytes.fromhex("1eff2fe1"))
    # swapBuffers resume: add sp,#0xc; pop {r4,r7,pc} (03b090bd) with r0=0x55
    mu.mem_write(LIBOBJ_BASE + swap_off + 12, bytes.fromhex("552003b090bd"))

    for off, (_nm, sig) in GLES_SIGS.items():
        mu.mem_write(LIBOBJ_BASE + off, sig)

    gl_clears: list[tuple[int, int, int, int, int]] = []
    gl_scissors: list[tuple[int, int, int, int]] = []
    gl_calls: list[str] = []
    last_cl = (0, 0, 0, 0)
    last_sc = (0, 0, 640, 480)
    callee_hits = 0

    def hook_callee(uc: Uc, _addr: int, _sz: int, _u: object) -> None:
        nonlocal callee_hits
        callee_hits += 1
        uc.reg_write(UC_ARM_REG_R0, 2)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_callee, begin=VIEWU2_BASE + callee_off, end=VIEWU2_BASE + callee_off)

    def hook_gl(uc: Uc, addr: int, _sz: int, _u: object) -> None:
        nonlocal last_cl, last_sc
        off = addr - LIBOBJ_BASE
        if off not in GLES_SIGS:
            return
        name = GLES_SIGS[off][0]
        gl_calls.append(name)
        if name == "is_enabled":
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif name == "get_iv":
            pname = uc.reg_read(UC_ARM_REG_R0)
            ptr = uc.reg_read(UC_ARM_REG_R1)
            vals = (10, 20, 300, 200) if pname == 0x0C10 else (0, 0, 640, 480)
            uc.mem_write(ptr, struct.pack("<4i", *vals))
        elif name == "get_fv":
            uc.mem_write(uc.reg_read(UC_ARM_REG_R1), struct.pack("<4I", 1, 2, 3, 4))
        elif name == "get_bv":
            uc.mem_write(uc.reg_read(UC_ARM_REG_R1), bytes([1, 1, 0, 1]))
        elif name == "scissor":
            last_sc = (uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1),
                       uc.reg_read(UC_ARM_REG_R2), uc.reg_read(UC_ARM_REG_R3))
            gl_scissors.append(last_sc)
        elif name == "clear_color":
            last_cl = (uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1),
                       uc.reg_read(UC_ARM_REG_R2), uc.reg_read(UC_ARM_REG_R3))
        elif name == "clear":
            gl_clears.append((*last_sc, last_cl[3]))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_gl, begin=LIBOBJ_BASE + 0x767000, end=LIBOBJ_BASE + 0x76C000)

    bss_va = CODE_BASE + get_sym("__smod_bss")
    fn_on = CODE_BASE + (get_sym("afbox_on") | 1)
    fn_off = CODE_BASE + (get_sym("afbox_off") | 1)
    fn_vis = CODE_BASE + (get_sym("afbox_still_vis_hook") | 1)
    fn_swap = CODE_BASE + (get_sym("afbox_egl_swap_hook") | 1)

    def call(fn: int, a0: int = 0) -> int:
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
        mu.reg_write(UC_ARM_REG_R0, a0)
        mu.emu_start(fn, STOP_ADDR)
        assert mu.reg_read(UC_ARM_REG_SP) == STACK_TOP, "SP imbalance!"
        return mu.reg_read(UC_ARM_REG_R0)

    # 1. IsAfAreaVisibleInStillMode returns 1 when ON, delegates via indirect blx when OFF
    mu.mem_write(bss_va + 4, bytes([0, 1, 0]))  # Box + Unlock, Medium, Green
    call(fn_on, 1)
    assert call(fn_vis, 0x1234) == 1
    assert callee_hits == 0
    call(fn_off, 0)
    assert call(fn_vis, 0x1234) == 0
    assert callee_hits == 1
    print("  [PASS] 1/4 IsAfAreaVisibleInStillMode returns 1 ON, delegates via indirect blx OFF")

    # 2. GLES2 hollow 4-edge box draws 4 clears, restores caller state
    mu.mem_map(0x1000, 0x1000, UC_PROT_ALL)
    gl_clears.clear(); gl_calls.clear(); gl_scissors.clear()
    call(fn_on, 1)
    assert call(fn_swap, 0x1000) == 0x55
    assert len(gl_clears) == 4, f"Expected 4 edge clears, got {len(gl_clears)}"
    assert gl_scissors[-1] == (10, 20, 300, 200), f"Scissor not restored: {gl_scissors[-1]}"
    assert last_cl == (1, 2, 3, 4), f"Clear color not restored: {last_cl}"
    assert gl_calls[-1] == "disable", f"Scissor test not disabled: {gl_calls[-3:]}"
    print("  [PASS] 2/4 Hollow 4-edge GLES2 box draws & restores exact GL state")

    # 3. 1-frame transparent clear on OFF (4 clears alpha=0), then 0 calls next frame
    gl_clears.clear(); gl_calls.clear()
    call(fn_off, 0)
    assert call(fn_swap, 0x1000) == 0x55
    assert len(gl_clears) == 4 and all(c[4] == 0 for c in gl_clears), gl_clears
    gl_clears.clear(); gl_calls.clear()
    assert call(fn_swap, 0x1000) == 0x55
    assert len(gl_calls) == 0
    print("  [PASS] 3/4 1-frame transparent clear on OFF, then idle (0 GL calls)")

    # 4. Bad GLES prologue fails closed (0 GL calls, still calls orig swap)
    mu.mem_write(CODE_BASE + get_sym("afbox_gles_state") if False else bss_va + 24, bytes([0]))
    mu.mem_write(LIBOBJ_BASE + 0x76A490, b"\x00" * 8)
    gl_calls.clear()
    call(fn_on, 1)
    assert call(fn_swap, 0x1000) == 0x55
    assert len(gl_calls) == 0
    print("  [PASS] 4/4 Bad GLES prologue fails closed (0 GL calls)")

    print("ALL 4/4 AF_BOX_BURST UNICORN CHECKS PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
