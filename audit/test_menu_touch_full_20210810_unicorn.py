#!/usr/bin/env python3
"""Unicorn ARM Thumb verifier for MenuTouchFull_a6600_20210810.mod (SMOD v2 + TGT1)."""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_SP,
)

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
OUT = ROOT / "a6600_port" / "build" / "menu_touch_full_20210810"
ELF_PATH = OUT / "menu_touch_full.elf"
MOD_PATH = OUT / "MenuTouchFull_a6600_20210810.mod"
RESEARCH_ROOT = ROOT / "prism-research"
sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

CODE_BASE = 0x10000000
LIBOBJ_BASE = 0x20000000
VIEWU2_BASE = 0x30000000
CAUTION_BASE = 0x38000000
STACK_TOP = 0x40040000
STOP_ADDR = 0x70000000


def get_sym(elf_path: Path, name: str) -> int:
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        for s in symtab.iter_symbols():
            if s.name == name:
                return s["st_value"]
    raise KeyError(name)


def main() -> int:
    mf = json.loads((OUT / "menu_touch_full_20210810_manifest.json").read_text(encoding="utf-8"))
    mod_bytes = MOD_PATH.read_bytes()
    smod = parse_smod(mod_bytes)
    assert smod.name == "Menu Touch Full"
    assert smod.bss_size == 648
    assert b"TGT1" in mod_bytes, "Missing TGT1 trailer"

    code_bytes = int(mf["mod"]["code_bytes"])
    sys.path.insert(0, str(ROOT / "prism-loader"))
    from tools.research.pack_mod import extract_elf_text
    _, code, _ = extract_elf_text(ELF_PATH.read_bytes(), expected_code_addr=0)
    assert len(code) == code_bytes
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(CODE_BASE, 0x100000, UC_PROT_ALL)
    mu.mem_map(LIBOBJ_BASE + 0x5F2000, 0x2000, UC_PROT_ALL)
    mu.mem_map(STACK_TOP - 0x40000, 0x40000, UC_PROT_ALL)
    mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)
    mu.mem_write(CODE_BASE, code)
    # Place bx lr stubs at resume addresses (+12)
    rel_off = int(mf["hooks"]["rel"], 16)
    prs_off = int(mf["hooks"]["prs"], 16)
    # At resume_rel (+12), pop {r4..r10, lr} and sub? Just check r8/r9/r2 and unwind SP+0x20+8*4 -> bx lr!
    # Thumb sequence: add sp, #0x20 (08b0); pop.w {r4..r10, lr} (bde8 f047); bx lr (7047)
    stub = bytes.fromhex("08b0bde8f0477047")
    mu.mem_write(LIBOBJ_BASE + rel_off + 12, stub)
    mu.mem_write(LIBOBJ_BASE + prs_off + 12, stub)

    # Apply TGT1 word_patches manually
    def patch_w(sym: str, val: int) -> None:
        va = CODE_BASE + (get_sym(ELF_PATH, sym) & ~1)
        mu.mem_write(va, struct.pack("<I", val))

    patch_w("mt_base_libobj", LIBOBJ_BASE)
    patch_w("mt_base_viewu2", VIEWU2_BASE)
    patch_w("mt_base_caution", CAUTION_BASE)
    patch_w("mt_resume_rel_word", LIBOBJ_BASE + rel_off + 13)
    patch_w("mt_resume_prs_word", LIBOBJ_BASE + prs_off + 13)

    # 1. Test mt_life(1) -> magic == MTF2, enabled == 2, then mt_life(0) -> magic == 0, enabled == 0
    mt_life = CODE_BASE + (get_sym(ELF_PATH, "mt_life") | 1)
    bss_va = CODE_BASE + ((len(code) + 3) & ~3)  # check exact __smod_bss symbol!
    bss_va = CODE_BASE + get_sym(ELF_PATH, "__smod_bss")

    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
    mu.reg_write(UC_ARM_REG_R0, 1)
    mu.emu_start(mt_life, STOP_ADDR)
    magic_on = struct.unpack("<I", mu.mem_read(bss_va, 4))[0]
    assert magic_on == 0x4D544632, f"Expected MTF2 magic, got {magic_on:#x}"
    print("  [PASS] 1/3 mt_life(1) publishes MTF2 magic")

    # 2. Test both relocated trampolines directly (SP balance & r8/r9/r2 entering resume)
    for lbl, sym, reg_chk, resume_va in [
        ("mt_original_release", "mt_original_release", UC_ARM_REG_R8, LIBOBJ_BASE + rel_off + 12),
        ("mt_original_press", "mt_original_press", UC_ARM_REG_R9, LIBOBJ_BASE + prs_off + 12),
    ]:
        seen = {}

        def _cap(uc: Uc, _addr: int, _sz: int, _u: object, r=reg_chk, s=seen) -> None:
            s["reg"] = uc.reg_read(r)
            s["r2"] = uc.reg_read(UC_ARM_REG_R2)
            s["sp"] = uc.reg_read(UC_ARM_REG_SP)

        hh = mu.hook_add(UC_HOOK_CODE, _cap, begin=resume_va, end=resume_va)
        entry = CODE_BASE + (get_sym(ELF_PATH, sym) | 1)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
        mu.reg_write(UC_ARM_REG_R0, 0x1234)
        mu.reg_write(UC_ARM_REG_R1, 0x5678)
        mu.reg_write(reg_chk, 0)
        mu.reg_write(UC_ARM_REG_R2, 0)
        mu.emu_start(entry, STOP_ADDR)
        mu.hook_del(hh)
        assert mu.reg_read(UC_ARM_REG_SP) == STACK_TOP, f"{lbl} SP imbalanced!"
        assert seen.get("reg") == 0x14, f"{lbl} did not load 0x14 at resume: {seen}"
        assert seen.get("r2") == 1, f"{lbl} did not load r2=1 at resume: {seen}"
        assert seen.get("sp") == STACK_TOP - 0x40, f"{lbl} frame size wrong: {seen}"
    print("  [PASS] 2/3 Both relocated trampolines preserve SP & replay exact prologue")

    # 3. Test mt_life(0) clears magic cleanly
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
    mu.reg_write(UC_ARM_REG_R0, 0)
    mu.emu_start(mt_life, STOP_ADDR)
    magic_off = struct.unpack("<I", mu.mem_read(bss_va, 4))[0]
    assert magic_off == 0, f"Expected magic=0 on OFF, got {magic_off:#x}"
    print("  [PASS] 3/3 mt_life(0) clears MTF2 magic")

    print("ALL 3/3 MENU_TOUCH_FULL UNICORN CHECKS PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
