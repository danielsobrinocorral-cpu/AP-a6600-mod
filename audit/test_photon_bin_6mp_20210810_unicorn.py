#!/usr/bin/env python3
"""Unicorn ARM Thumb verifier for PhotonBin6MP_a6600_20210810.mod."""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
OUT = ROOT / "a6600_port" / "build" / "photon_bin_6mp_20210810"
ELF_PATH = OUT / "photon_bin_6mp.elf"
MOD_PATH = OUT / "PhotonBin6MP_a6600_20210810.mod"
sys.path.insert(0, str(ROOT / "prism-loader"))
from tools.research.pack_mod import extract_elf_text  # noqa: E402

CODE_BASE = 0x10000000
LIBOBJ_BASE = 0x20000000
DEV_MEM_BASE = 0x30000000
STACK_TOP = 0x40040000
STOP_ADDR = 0x70000000

STOCK_MCONV = bytes.fromhex("b8f1000f03d0")
HCG_MCONV = bytes.fromhex("b8f1000f00bf")
LCG_MCONV = bytes.fromhex("4ff0000803e0")
STOCK_SIL = struct.pack("<H", 0xB9F2)
STOCK_BULB = struct.pack("<H", 0xE019)
PATCH_NOP = struct.pack("<H", 0xBF00)


def get_sym(name: str) -> int:
    with ELF_PATH.open("rb") as f:
        elf = ELFFile(f)
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s.name == name:
                return s["st_value"]
    raise KeyError(name)


def main() -> int:
    mf = json.loads((OUT / "photon_bin_6mp_20210810_manifest.json").read_text(encoding="utf-8"))
    oril_va = int(mf["oril"]["b8"], 16)
    oril_sz = int(mf["oril"]["bc"], 16)
    main_mc = int(mf["sites"]["main_mconv_pa"], 16)
    zaf_mc = int(mf["sites"]["zaf_mconv_pa"], 16)
    h2h_sil = int(mf["sites"]["h2h_silent_pa"], 16)
    h2h_bulb = int(mf["sites"]["h2h_bulb_pa"], 16)
    make_raw = int(mf["sites"]["make_raw_off"], 16)

    _, code, _ = extract_elf_text(ELF_PATH.read_bytes(), expected_code_addr=0)
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(CODE_BASE, 0x100000, UC_PROT_ALL)
    mu.mem_map(LIBOBJ_BASE + (make_raw & ~0xFFF), 0x2000, UC_PROT_ALL)
    mu.mem_map(DEV_MEM_BASE, 0x1000000, UC_PROT_ALL)  # maps synthetic PA offsets (pa - 0x03500000)
    mu.mem_map(STACK_TOP - 0x40000, 0x40000, UC_PROT_ALL)
    mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)
    mu.mem_write(CODE_BASE, code)

    # Patch pb_resume_make_raw_word
    mu.mem_write(CODE_BASE + (get_sym("pb_resume_make_raw_word") & ~1),
                 struct.pack("<I", LIBOBJ_BASE + make_raw + 13))

    def pa_va(pa: int) -> int:
        return DEV_MEM_BASE + (pa - 0x03500000)

    def reset_stock_mem(bad_oril: bool = False) -> None:
        mu.mem_write(pa_va(0x035C6000) + 0xB8, struct.pack("<II", oril_va ^ (1 if bad_oril else 0), oril_sz))
        mu.mem_write(pa_va(main_mc), STOCK_MCONV)
        mu.mem_write(pa_va(zaf_mc), STOCK_MCONV)
        mu.mem_write(pa_va(h2h_sil), STOCK_SIL)
        mu.mem_write(pa_va(h2h_bulb), STOCK_BULB)

    def read_cstr(addr: int) -> str:
        out = bytearray()
        while True:
            b = mu.mem_read(addr, 1)[0]
            if b == 0:
                break
            out.append(b)
            addr += 1
        return out.decode("ascii", errors="replace")

    fds: dict[int, str] = {}
    next_fd = 3

    def hook_intr(uc: Uc, intno: int, _u: object) -> None:
        nonlocal next_fd
        assert intno == 2
        nr = uc.reg_read(UC_ARM_REG_R7)
        if nr == 5:  # open
            path = read_cstr(uc.reg_read(UC_ARM_REG_R0))
            fd = next_fd
            next_fd += 1
            fds[fd] = path
            uc.reg_write(UC_ARM_REG_R0, fd)
        elif nr == 4:  # write
            uc.reg_write(UC_ARM_REG_R0, uc.reg_read(UC_ARM_REG_R2))
        elif nr == 6:  # close
            fds.pop(uc.reg_read(UC_ARM_REG_R0), None)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 192:  # mmap2
            pgoff = uc.reg_read(UC_ARM_REG_R5)
            pa = pgoff << 12
            uc.reg_write(UC_ARM_REG_R0, pa_va(pa))
        elif nr == 91:  # munmap
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise AssertionError(f"Unexpected syscall {nr}")

    mu.hook_add(UC_HOOK_INTR, hook_intr)

    bss_va = CODE_BASE + get_sym("__smod_bss")
    pb_on = CODE_BASE + (get_sym("pb_on") | 1)
    pb_cfg = CODE_BASE + (get_sym("pb_cfg") | 1)
    pb_off = CODE_BASE + (get_sym("pb_off") | 1)

    def call(fn: int, arg: int) -> None:
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
        mu.reg_write(UC_ARM_REG_R0, arg)
        mu.emu_start(fn, STOP_ADDR)

    # 1. Force HCG + Bulb/Silent on ON
    reset_stock_mem(bad_oril=False)
    mu.mem_write(bss_va + 4, bytes([0, 0, 0, 0, 0, 0]))
    call(pb_on, 1)
    assert bytes(mu.mem_read(pa_va(main_mc), 6)) == HCG_MCONV
    assert bytes(mu.mem_read(pa_va(zaf_mc), 6)) == HCG_MCONV
    assert bytes(mu.mem_read(pa_va(h2h_sil), 2)) == PATCH_NOP
    assert bytes(mu.mem_read(pa_va(h2h_bulb), 2)) == PATCH_NOP
    print("  [PASS] 1/4 pb_on(1) patches Force HCG + 14b 1H2H cleanly")

    # 2. Live cfg switch -> Force LCG + Stock 1H2H
    mu.mem_write(bss_va + 4, bytes([0, 0, 0, 0, 2, 1]))
    call(pb_cfg, 2)
    assert bytes(mu.mem_read(pa_va(main_mc), 6)) == LCG_MCONV
    assert bytes(mu.mem_read(pa_va(zaf_mc), 6)) == LCG_MCONV
    assert bytes(mu.mem_read(pa_va(h2h_sil), 2)) == STOCK_SIL
    assert bytes(mu.mem_read(pa_va(h2h_bulb), 2)) == STOCK_BULB
    print("  [PASS] 2/4 pb_cfg() switches to Force LCG + restores 1H2H")

    # 3. pb_off(0) bit-exact restore to stock
    call(pb_off, 0)
    assert bytes(mu.mem_read(pa_va(main_mc), 6)) == STOCK_MCONV
    assert bytes(mu.mem_read(pa_va(zaf_mc), 6)) == STOCK_MCONV
    assert bytes(mu.mem_read(pa_va(h2h_sil), 2)) == STOCK_SIL
    assert bytes(mu.mem_read(pa_va(h2h_bulb), 2)) == STOCK_BULB
    print("  [PASS] 3/4 pb_off(0) restores every byte bit-exact to stock")

    # 4. Fail-closed ORIL mismatch -> zero writes!
    reset_stock_mem(bad_oril=True)
    mu.mem_write(bss_va + 4, bytes([0, 0, 0, 0, 0, 0]))
    call(pb_on, 1)
    assert bytes(mu.mem_read(pa_va(main_mc), 6)) == STOCK_MCONV
    assert bytes(mu.mem_read(pa_va(zaf_mc), 6)) == STOCK_MCONV
    assert bytes(mu.mem_read(pa_va(h2h_sil), 2)) == STOCK_SIL
    assert bytes(mu.mem_read(pa_va(h2h_bulb), 2)) == STOCK_BULB
    print("  [PASS] 4/4 Fail-closed ORIL mismatch writes ZERO bytes")

    print("ALL 4/4 PHOTON_BIN_6MP UNICORN CHECKS PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
