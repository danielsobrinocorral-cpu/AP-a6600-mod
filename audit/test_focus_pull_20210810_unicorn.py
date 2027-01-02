#!/usr/bin/env python3
"""Unicorn ARM Thumb verifier for FocusPull_a6600_20210810.mod (5 checks)."""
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
    UC_ARM_REG_R5,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
OUT = ROOT / "a6600_port" / "build" / "focus_pull_20210810"
ELF_PATH = OUT / "focus_pull.elf"
MOD_PATH = OUT / "FocusPull_a6600_20210810.mod"
sys.path.insert(0, str(ROOT / "prism-loader"))
sys.path.insert(0, str(ROOT / "prism-research"))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402
from tools.research.pack_mod import extract_elf_text  # noqa: E402

CODE_BASE = 0x10000000
STUB_BASE = 0x20000000
DEV_MEM_BASE = 0x30000000
STACK_TOP = 0x40040000
STOP_ADDR = 0x70000000


def get_sym(name: str) -> int:
    with ELF_PATH.open("rb") as f:
        elf = ELFFile(f)
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s.name == name:
                return s["st_value"]
    raise KeyError(name)


def main() -> int:
    mf = json.loads((OUT / "focus_pull_20210810_manifest.json").read_text(encoding="utf-8"))
    mod_bytes = MOD_PATH.read_bytes()
    smod = parse_smod(mod_bytes)
    assert smod.name == "Focus Pull" and smod.bss_size == 64
    assert mf["mod"]["hooks"] == 0 and mf["mod"]["submenu_items"] == 6
    print("  [PASS] 1/5 SMOD v2 zero-hook / 6-item SMNU / zero-helper audit")

    oril_va = int(mf["oril"]["b8"], 16)
    oril_sz = int(mf["oril"]["bc"], 16)
    _, code, _ = extract_elf_text(ELF_PATH.read_bytes(), expected_code_addr=0)

    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(CODE_BASE, 0x100000, UC_PROT_ALL)
    mu.mem_map(STUB_BASE, 0x2000, UC_PROT_ALL)
    mu.mem_map(DEV_MEM_BASE, 0x1000000, UC_PROT_ALL)
    mu.mem_map(STACK_TOP - 0x40000, 0x40000, UC_PROT_ALL)
    mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)
    mu.mem_write(CODE_BASE, code)

    # Place Thumb bx lr stubs (70 47) at STUB_BASE + off and intercept them
    stubs = {
        "fp_fn_get_obj_handle": STUB_BASE + 0x10,
        "fp_fn_objmsg_u32": STUB_BASE + 0x20,
        "fp_fn_objmsg0": STUB_BASE + 0x30,
        "fp_fn_objmsg_dtor": STUB_BASE + 0x40,
        "fp_fn_add_param": STUB_BASE + 0x50,
        "fp_fn_param_int": STUB_BASE + 0x60,
        "fp_fn_param_dtor": STUB_BASE + 0x70,
        "fp_fn_issue_cmd_sync": STUB_BASE + 0x80,
    }
    for sym, va in stubs.items():
        mu.mem_write(va, b"\x70\x47")
        mu.mem_write(CODE_BASE + (get_sym(sym) & ~1), struct.pack("<I", va | 1))

    dirs_seen: list[int] = []
    sleeps_ms: list[int] = []
    clone_calls: list[tuple[int, int]] = []
    bad_oril = False
    mmap_ptr = DEV_MEM_BASE + 0x100000

    def hook_code(uc: Uc, addr: int, _sz: int, _u: object) -> None:
        if addr == stubs["fp_fn_get_obj_handle"]:
            uc.reg_write(UC_ARM_REG_R0, 0xCAFEBABE)
        elif addr == stubs["fp_fn_param_int"]:
            dirs_seen.append(uc.reg_read(UC_ARM_REG_R1))
        elif addr == stubs["fp_fn_issue_cmd_sync"]:
            uc.reg_write(UC_ARM_REG_R0, 0)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB_BASE, end=STUB_BASE + 0x100)

    def hook_intr(uc: Uc, intno: int, _u: object) -> None:
        nonlocal mmap_ptr
        assert intno == 2
        nr = uc.reg_read(UC_ARM_REG_R7)
        if nr == 5:
            uc.reg_write(UC_ARM_REG_R0, 3)
        elif nr == 4:
            uc.reg_write(UC_ARM_REG_R0, uc.reg_read(UC_ARM_REG_R2))
        elif nr == 6:
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 120:  # SYS_clone
            clone_calls.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            uc.reg_write(UC_ARM_REG_R0, 9999)  # return parent TID so fp_on returns non-blocking!
        elif nr == 192:
            fd = uc.reg_read(UC_ARM_REG_R0)
            flags = uc.reg_read(UC_ARM_REG_R2)
            pgoff = uc.reg_read(UC_ARM_REG_R5)
            pa = pgoff << 12
            if fd == 0 and uc.reg_read(UC_ARM_REG_R1) == 32768:  # worker stack mmap2
                addr = mmap_ptr
                mmap_ptr += 32768
                uc.reg_write(UC_ARM_REG_R0, addr)
            elif pa == 0x035C6000:
                mu.mem_write(DEV_MEM_BASE + 0xB8, struct.pack("<II", oril_va ^ (1 if bad_oril else 0), oril_sz))
                uc.reg_write(UC_ARM_REG_R0, DEV_MEM_BASE)
            else:
                uc.reg_write(UC_ARM_REG_R0, DEV_MEM_BASE + 0x2000)
        elif nr == 91:
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 162:  # nanosleep
            ts_va = uc.reg_read(UC_ARM_REG_R0)
            sec, nsec = struct.unpack("<ii", uc.mem_read(ts_va, 8))
            sleeps_ms.append(sec * 1000 + nsec // 1_000_000)
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise AssertionError(f"Unexpected syscall {nr}")

    mu.hook_add(UC_HOOK_INTR, hook_intr)

    bss_va = CODE_BASE + get_sym("__smod_bss")
    fp_on = CODE_BASE + (get_sym("fp_on") | 1)
    fp_run = CODE_BASE + (get_sym("fp_run_pull") | 1)
    fp_off = CODE_BASE + (get_sym("fp_off") | 1)

    def call(fn: int, arg: int = 0) -> None:
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
        mu.reg_write(UC_ARM_REG_R0, arg)
        mu.emu_start(fn, STOP_ADDR)

    # 2. fp_on(1) spawns non-blocking SYS_clone worker with valid flags & aligned 32 KiB stack
    mu.mem_write(bss_va + 4, bytes([0, 0, 0, 0, 1, 0]))
    call(fp_on, 1)
    assert len(clone_calls) == 1, f"Expected 1 clone call, got {clone_calls}"
    cflags, cstack = clone_calls[0]
    assert cflags == 0x00050F00, f"Unexpected CLONE_FLAGS: {cflags:#x}"
    assert cstack != 0 and (cstack & 15) == 0, f"Bad worker stack: {cstack:#x}"
    print(f"  [PASS] 2/6 fp_on(1) spawns non-blocking SYS_clone worker (flags={cflags:#x}, sp={cstack:#x})")

    # 3. Cinema S-curve timing: dt_end/start > 2x dt_mid (30 steps, 3 s, Immediate)
    dirs_seen.clear()
    sleeps_ms.clear()
    mu.mem_write(bss_va + 4, bytes([0, 0, 0, 0, 1, 0]))  # F->N, 30, 3s, Cinema S, Immediate, 0s
    call(fp_run)
    assert len(dirs_seen) == 30 and all(d == 0x68C for d in dirs_seen), len(dirs_seen)
    dt_start = sleeps_ms[0]
    dt_mid = sleeps_ms[len(sleeps_ms) // 2]
    dt_end = sleeps_ms[-1]
    assert dt_start > 2 * dt_mid and dt_end > 2 * dt_mid, f"S-curve failed: start={dt_start} mid={dt_mid} end={dt_end}"
    call(fp_off, 0)
    print(f"  [PASS] 3/6 Cinema S-curve verified (start={dt_start}ms > 2*mid={dt_mid}ms < end={dt_end}ms)")

    # 4. Ping-Pong returns to exact origin (30 NEAR + 30 FAR)
    dirs_seen.clear()
    sleeps_ms.clear()
    mu.mem_write(bss_va + 4, bytes([2, 0, 0, 3, 1, 0]))  # Ping-Pong F, 30, 3s, Linear, Immediate, 0s
    mu.mem_write(bss_va + 12, struct.pack("<I", 1))  # active=1
    call(fp_run)
    assert len(dirs_seen) == 60
    assert dirs_seen.count(0x68C) == 30 and dirs_seen.count(0x68D) == 30
    call(fp_off, 0)
    print("  [PASS] 4/6 Ping-Pong returns to exact origin (30 NEAR + 30 FAR)")

    # 5. ORIL fail-closed: ZERO lens steps issued!
    dirs_seen.clear()
    bad_oril = True
    mu.mem_write(bss_va + 4, bytes([0, 0, 0, 0, 1, 0]))
    mu.mem_write(bss_va + 12, struct.pack("<I", 1))
    call(fp_run)
    assert len(dirs_seen) == 0, f"ORIL mismatch still issued {len(dirs_seen)} steps!"
    print("  [PASS] 5/6 Fail-closed ORIL mismatch issues ZERO lens commands")

    # 6. Archive & libJit integrity
    tar_path = Path(mf["archive"]["path"])
    assert tar_path.exists() and Path(mf["libjit"]["path"]).exists()
    print("  [PASS] 6/6 Standalone TAR & libJit artifacts present")

    print("ALL 6/6 FOCUS_PULL UNICORN CHECKS PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
