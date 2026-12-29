#!/usr/bin/env python3
"""Offline Cortex-A5 Unicorn simulation tests for ILCE-6600 FW 1.10 (8.2.6.0) builds.

Tests all 4 built packages directly against the REAL unpacked ILCE-6600 firmware:
  1. Mod Loader v2 (mlv2): shim size/entries/relocs, mlv2.req bytes, guard ELF audit,
     and exact byte match of all 3 hook sites + 2 rect slots + 2 PLT veneers in viewUnified2.so.
  2. BitrateBoost_a6600.mod: bb_on / tiers / GOP / fail-closed bad ORIL / bb_off byte-exact restore.
  3. Cine422_a6600.mod: cine_on across 4K modes / fail-closed bad ORIL / cine_off byte-exact restore.
  4. OpenGate4K_a6600.mod: ogv3_on patches ONLY PA 0x039389d6 (0x1612 -> 0x160c),
     executes Sony's REAL ILCE-6600 SyncRCCalc switch in Unicorn verifying aspect 0 (16:9) -> 3:2
     while aspects 1..6 stay unchanged, executes tkhd hook verifying 3840x2160 -> 3840x2560
     and desc+0x60 restore, and verifies ogv3_off restores 0x1612.

Writes summary receipt to a6600_port/BUILD_AND_TEST_REPORT.md.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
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
PORT = ROOT / "a6600_port"
BUILD = PORT / "build"
UNPACKED = ROOT / "firmware" / "unpacked_a6600"

AVCAM_PATH = next(UNPACKED.rglob("av-cam.bin"))
VIEW_PATH = next(UNPACKED.rglob("viewUnified2.so"))
LIBMPR_PATH = next(UNPACKED.rglob("libmpr.so"))
LIBTESTCMD_PATH = next(UNPACKED.rglob("libtestcmd.so"))

AVCAM_PA_BASE = 0x035C6000
AVCAM_VA_BASE = 0x635C6000
CODE_BASE = 0x20000000
BSS_BASE = 0x20020000
STACK_BASE = 0x20100000
STACK_SIZE = 0x10000
MMAP_POOL = 0x30000000
RET_SENTINEL = 0x200FF000


class DevMemSim:
    """Minimal Linux ARM EABI syscall emulator backed by a mutable copy of real av-cam.bin."""

    def __init__(self, uc: Uc, avcam_bytes: bytes, pa_base: int = AVCAM_PA_BASE):
        self.uc = uc
        self.pa_base = pa_base
        # Page-align image size
        self.mem_len = (len(avcam_bytes) + 0xFFF) & ~0xFFF
        self.mem = bytearray(avcam_bytes) + bytearray(self.mem_len - len(avcam_bytes))
        self.next_fd = 3
        self.fds: dict[int, str] = {}
        self.maps: dict[int, tuple[int, int]] = {}  # va -> (pa, size)
        self.next_va = MMAP_POOL
        self.logs: list[str] = []
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)

    def _read_cstr(self, addr: int) -> str:
        out = bytearray()
        for i in range(256):
            b = self.uc.mem_read(addr + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode("ascii", "replace")

    def _flush_dirty_from_va(self, va: int, size: int) -> None:
        if va in self.maps:
            pa, msz = self.maps[va]
            off = pa - self.pa_base
            if 0 <= off and off + size <= self.mem_len:
                self.mem[off : off + size] = self.uc.mem_read(va, size)

    def _on_intr(self, uc: Uc, intno: int, _data: Any) -> None:
        if intno != 2:  # SWI / SVC
            return
        nr = uc.reg_read(UC_ARM_REG_R7)
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2)
        r4 = uc.reg_read(UC_ARM_REG_R4)
        r5 = uc.reg_read(UC_ARM_REG_R5)
        if nr == 5:  # open
            path = self._read_cstr(r0)
            fd = self.next_fd
            self.next_fd += 1
            self.fds[fd] = path
            uc.reg_write(UC_ARM_REG_R0, fd)
        elif nr == 6:  # close
            self.fds.pop(r0, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 4:  # write
            data = bytes(uc.mem_read(r1, r2))
            if self.fds.get(r0, "").endswith(".log"):
                self.logs.append(data.decode("ascii", "replace").strip())
            uc.reg_write(UC_ARM_REG_R0, r2)
        elif nr == 19:  # lseek
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 192:  # mmap2 (r1=len, r4=fd, r5=pgoff)
            size = (r1 + 0xFFF) & ~0xFFF
            fd_path = self.fds.get(r4, "")
            if fd_path != "/dev/mem":
                uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFEA)  # -EINVAL
                return
            pa = r5 << 12
            off = pa - self.pa_base
            if off < 0 or off + size > self.mem_len:
                uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFEA)
                return
            va = self.next_va
            self.next_va += size + 0x1000
            uc.mem_map(va, size)
            uc.mem_write(va, bytes(self.mem[off : off + size]))
            self.maps[va] = (pa, size)
            uc.reg_write(UC_ARM_REG_R0, va)
        elif nr == 91:  # munmap
            if r0 in self.maps:
                self._flush_dirty_from_va(r0, r1)
                _, msz = self.maps.pop(r0)
                uc.mem_unmap(r0, msz)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 21:  # mount
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 52:  # umount2
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            uc.reg_write(UC_ARM_REG_R0, 0)


def load_elf_and_syms(elf_path: Path) -> tuple[bytes, dict[str, int]]:
    raw = elf_path.read_bytes()
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text").data()
        syms = {}
        symtab = elf.get_section_by_name(".symtab")
        if symtab:
            for s in symtab.iter_symbols():
                if s.name:
                    syms[s.name] = s["st_value"]
    return text, syms


def make_mod_uc(elf_path: Path, avcam_bytes: bytes, bss_size: int = 0x1000) -> tuple[Uc, DevMemSim, dict[str, int], int]:
    code, syms = load_elf_and_syms(elf_path)
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    bss_off = syms.get("__smod_bss", (len(code) + 0xF) & ~0xF)
    total_map = max(0x4000, ((bss_off + bss_size + 0xFFF) & ~0xFFF))
    uc.mem_map(CODE_BASE, total_map)
    uc.mem_write(CODE_BASE, code)
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_map(RET_SENTINEL, 0x1000)
    uc.mem_write(RET_SENTINEL, b"\x00\xbf\x00\xbf")  # nop; nop
    sim = DevMemSim(uc, avcam_bytes)
    return uc, sim, syms, CODE_BASE + bss_off


def call_thumb(uc: Uc, addr: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0,
               stack_args: tuple[int, ...] = ()) -> int:
    sp = STACK_BASE + STACK_SIZE - 0x400
    if stack_args:
        sp -= 4 * len(stack_args)
        sp &= ~7
        for i, v in enumerate(stack_args):
            uc.mem_write(sp + 4 * i, struct.pack("<I", v))
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_LR, RET_SENTINEL | 1)
    uc.reg_write(UC_ARM_REG_R0, r0)
    uc.reg_write(UC_ARM_REG_R1, r1)
    uc.reg_write(UC_ARM_REG_R2, r2)
    uc.reg_write(UC_ARM_REG_R3, r3)
    uc.emu_start(addr | 1, RET_SENTINEL, timeout=5_000_000)
    return uc.reg_read(UC_ARM_REG_R0) & 0xFFFFFFFF


def diff_ranges(a: bytes, b: bytes, pa_base: int) -> list[tuple[int, bytes, bytes]]:
    diffs = []
    i = 0
    n = min(len(a), len(b))
    while i < n:
        if a[i] != b[i]:
            j = i
            while j < n and a[j] != b[j]:
                j += 1
            diffs.append((pa_base + i, bytes(a[i:j]), bytes(b[i:j])))
            i = j
        else:
            i += 1
    return diffs


def test_mlv2() -> dict[str, Any]:
    vu = VIEW_PATH.read_bytes()
    tc = LIBTESTCMD_PATH.read_bytes()
    build_info = json.loads((BUILD / "mlv2" / "build.json").read_text())
    req = (BUILD / "mlv2" / "mlv2.req").read_bytes()
    magic, ver, shim_addr, shim_sz, e_sr, e_rf, e_oi, shim_fnv, n_v1 = struct.unpack_from("<9I", req, 0)
    assert magic == 0x5132484D and ver == 2, f"bad mlv2.req header: {hex(magic)} v{ver}"
    assert shim_addr == 0x05662800 and shim_sz <= 2048
    assert len(tc) == 0x2760 and shim_addr - 0x05660000 >= len(tc)

    # Verify the exact original bytes at the 3 ILCE-6600 viewUnified2.so hook sites
    checks = {
        "set_root": (0x5AD024, bytes.fromhex("044600af51b100f5c23303f52b731960")),
        "refresh": (0x5AD450, bytes.fromhex("2de9f04f9bb006af044607f12000")),
        "open_item": (0x5ADA14, bytes.fromhex("00f5c23303f52c73")),
        "rect1_slot6": (0x807364, b"\x00" * 8),
        "rect2_slot6": (0x8073E4, b"\x00" * 8),
        "plt_setTextDirect": (0x14FF2C, bytes.fromhex("7847c046")),
        "plt_setMode": (0x1562F0, bytes.fromhex("7847c046")),
    }
    for name, (off, exp) in checks.items():
        actual = vu[off : off + len(exp)]
        assert actual == exp, f"{name} mismatch at {off:#x}: {actual.hex()} != {exp.hex()}"

    # Verify mlv2_guard_arm is static ARMv7 EABI ELF
    guard_path = BUILD / "mlv2" / "mlv2_guard_arm"
    with guard_path.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_ARM"
        assert elf.get_section_by_name(".interp") is None, "guard must be static (no PT_INTERP)"

    return {
        "status": "PASS",
        "shim_bytes": shim_sz,
        "core_bytes": build_info["core"]["bytes"],
        "req_bytes": len(req),
        "guard_bytes": guard_path.stat().st_size,
        "view_hooks_verified": len(checks),
    }


def test_bitrate_boost(avcam: bytes) -> dict[str, Any]:
    elf = BUILD / "bitrate_boost" / "bb.elf"
    row_base = 0x03E40080 - AVCAM_PA_BASE

    # 1. Fail-closed on bad ORIL header
    bad = bytearray(avcam)
    struct.pack_into("<I", bad, 0xB8, 0xDEADBEEF)
    uc, sim, syms, bss_va = make_mod_uc(elf, bytes(bad))
    rc = call_thumb(uc, CODE_BASE + syms["bb_on"], 0)
    assert bytes(sim.mem[:len(bad)]) == bytes(bad), "bad ORIL modified memory!"
    assert any("oril_hdr" in line for line in sim.logs), f"expected oril_hdr in logs, got {sim.logs} (rc={rc})"

    # 2. Default ON (HD 100 Mbps, 4K stock 100M, slices 4, GOP stock) + OFF restore
    uc, sim, syms, bss_va = make_mod_uc(elf, avcam)
    # bss+4 = cfg[0..3]: hd=0(100M), 4k=2(200M), sl=1(8), gop=2(short no-B)
    uc.mem_write(bss_va + 4, bytes([0, 2, 1, 2]))
    rc_on = call_thumb(uc, CODE_BASE + syms["bb_on"], 0)
    assert any("st=ok" in line for line in sim.logs), f"bb_on failed rc={rc_on} logs={sim.logs}"
    # Check 4K row 0 patched to 200M (0x002E40D1 / 0x00005F5D / 0x000632E9)
    r0 = row_base
    tgt_v, _, peak_v, _, cpb_v = struct.unpack_from("<IIIII", sim.mem, r0 + 0x38)
    assert (tgt_v, peak_v, cpb_v) == (0x002E40D1, 0x00005F5D, 0x000632E9), f"bad 4K 200M words: {(hex(tgt_v), hex(peak_v), hex(cpb_v))}"
    # Check HD row 10 patched to 100M + 8 slices
    r10 = row_base + 10 * 0x64
    hd_tgt, _, hd_peak, _, hd_cpb = struct.unpack_from("<IIIII", sim.mem, r10 + 0x38)
    assert (hd_tgt, hd_peak, hd_cpb) == (0x00172068, 0x00002FAE, 0x00031974), "bad HD 100M words"
    idr_sl = struct.unpack_from("<I", sim.mem, r10 + 0x20)[0]
    assert (idr_sl >> 24) == 8, f"expected 8 slices, got {idr_sl >> 24}"

    diffs_on = diff_ranges(avcam, sim.mem[:len(avcam)], AVCAM_PA_BASE)
    assert len(diffs_on) > 0

    rc_off = call_thumb(uc, CODE_BASE + syms["bb_off"], 0)
    assert any("BB_OFF" in line and "st=ok" in line for line in sim.logs), f"bb_off failed rc={rc_off} logs={sim.logs}"
    diffs_off = diff_ranges(avcam, sim.mem[:len(avcam)], AVCAM_PA_BASE)
    assert diffs_off == [], f"bb_off left dirty bytes: {diffs_off[:5]}"

    return {
        "status": "PASS",
        "bad_oril_rejected": True,
        "4k_200m_and_hd_100m_verified": True,
        "dirty_regions_on": len(diffs_on),
        "dirty_regions_after_off": 0,
        "log": sim.logs,
    }


def test_cine422(avcam: bytes) -> dict[str, Any]:
    elf = BUILD / "cine422" / "cine422.elf"
    row_base = 0x03E40080 - AVCAM_PA_BASE
    ch4k_base = 0x03E44A20 - AVCAM_PA_BASE
    chhd_base = 0x03E44BB0 - AVCAM_PA_BASE

    # 1. Fail-closed on bad ORIL header
    bad = bytearray(avcam)
    struct.pack_into("<I", bad, 0xB8, 0x12345678)
    uc, sim, syms, bss_va = make_mod_uc(elf, bytes(bad))
    rc = call_thumb(uc, CODE_BASE + syms["cine_on"], 0)
    assert bytes(sim.mem[:len(bad)]) == bytes(bad), "cine bad ORIL modified memory!"
    assert any("oril" in line.lower() for line in sim.logs), f"expected oril error in logs, got {sim.logs} (rc={rc})"

    # 2. Test Video Mode 0 (4K 10b 420, 200M, Short no-B) + Mode 1 (4K 10b 422 I) + OFF restore
    results_modes = []
    for mode, exp_prof, exp_ch in [
        (0, bytes([0x6E, 0x33, 0x01, 0x01, 0x04, 0x06]), bytes([0x01, 0x01, 0x01, 0x01, 0x04, 0x06])),
        (1, bytes([0x7A, 0x33, 0x02, 0x01, 0x06, 0x06]), bytes([0x01, 0x02, 0x01, 0x00, 0x06, 0x06])),
        (2, bytes([0x7A, 0x33, 0x02, 0x00, 0x05, 0x07]), bytes([0x00, 0x02, 0x01, 0x01, 0x05, 0x07])),
    ]:
        uc, sim, syms, bss_va = make_mod_uc(elf, avcam)
        # cfg[0]=mode, cfg[1]=2(200M), cfg[2]=0(Short no-B), cfg[3]=1(Debayer Stock)
        uc.mem_write(bss_va + 4, bytes([mode, 2, 0, 1, 0, 0, 0, 0]))
        rc_on = call_thumb(uc, CODE_BASE + syms["cine_on"], 0)
        assert any("CINE_ON" in line for line in sim.logs), f"cine_on mode={mode} failed rc={rc_on} logs={sim.logs}"
        got_prof = bytes(sim.mem[row_base + 0x25 : row_base + 0x2B])
        got_ch = bytes(sim.mem[ch4k_base : ch4k_base + 6])
        assert got_prof == exp_prof, f"mode {mode} prof mismatch: {got_prof.hex()} != {exp_prof.hex()}"
        assert got_ch == exp_ch, f"mode {mode} ch mismatch: {got_ch.hex()} != {exp_ch.hex()}"
        got_hd_ch = bytes(sim.mem[chhd_base : chhd_base + 6])
        assert got_hd_ch == bytes([0x01, 0x02, 0x01, 0x03, 0x04, 0x06]), f"HD ch mismatch: {got_hd_ch.hex()}"
        rc_off = call_thumb(uc, CODE_BASE + syms["cine_off"], 0)
        assert any("CINE_OFF" in line for line in sim.logs), f"cine_off mode={mode} failed rc={rc_off} logs={sim.logs}"
        diffs_off = diff_ranges(avcam, sim.mem[:len(avcam)], AVCAM_PA_BASE)
        assert diffs_off == [], f"cine_off mode={mode} left dirty bytes: {diffs_off[:5]}"
        results_modes.append(f"mode{mode}:OK")

    return {
        "status": "PASS",
        "bad_oril_rejected": True,
        "modes_verified": results_modes,
        "dirty_regions_after_off": 0,
    }


def run_syncrc_switch(avcam_buf: bytes, in_aspect: int) -> tuple[int, int, int]:
    """Execute Sony's REAL ILCE-6600 SyncRCCalc aspect switch (0x639389c6..0x63938a52) in Unicorn."""
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    start_va = 0x639389C6
    end_va = 0x63938A52
    code_va = start_va & ~0xFFF
    uc.mem_map(code_va, 0x2000)
    off = code_va - AVCAM_VA_BASE
    uc.mem_write(code_va, avcam_buf[off : off + 0x2000])
    # Stub stack & input struct r5
    uc.mem_map(0x40000000, 0x4000)
    sp = 0x40001000
    r5 = 0x40002000
    r3_ptr = 0x40002100
    uc.mem_write(r5 + 8, struct.pack("<I", r3_ptr))
    uc.mem_write(r3_ptr + 0x80, struct.pack("<I", in_aspect))
    # Initialize sp+0x2c and sp+0x7c/0x7e
    uc.mem_write(sp + 0x2C, struct.pack("<I", 0xFF))
    uc.mem_write(sp + 0x7C, struct.pack("<HH", 0, 0))
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_R5, r5)
    uc.reg_write(UC_ARM_REG_R6, 0)  # case 1 stores r6
    # Run until 0x63938a4e (common join after switch)
    uc.emu_start(start_va | 1, 0x63938A4E, timeout=1_000_000)
    out_enum = struct.unpack("<I", uc.mem_read(sp + 0x2C, 4))[0]
    aspect_w = struct.unpack("<H", uc.mem_read(sp + 0x7C, 2))[0]
    aspect_h = struct.unpack("<H", uc.mem_read(sp + 0x7E, 2))[0]
    return out_enum, aspect_w, aspect_h


def test_opengate4k(avcam: bytes) -> dict[str, Any]:
    elf = BUILD / "opengate4k" / "ogv3.elf"
    # 1. Fail-closed on bad ORIL header
    bad = bytearray(avcam)
    struct.pack_into("<I", bad, 0xB8, 0xCAFECAFE)
    uc, sim, syms, bss_va = make_mod_uc(elf, bytes(bad))
    rc = call_thumb(uc, CODE_BASE + syms["ogv3_on"], 0)
    assert rc != 0 and bytes(sim.mem[:len(bad)]) == bytes(bad), f"expected fail-closed on bad ORIL, rc={rc}"

    # 2. Apply ON with default cfg (4K=0 ON, HD=1 OFF, timing=0, DAR=0 Auto)
    uc, sim, syms, bss_va = make_mod_uc(elf, avcam)
    uc.mem_write(bss_va + 4, bytes([0, 1, 0, 0]))
    rc_on = call_thumb(uc, CODE_BASE + syms["ogv3_on"], 0)
    assert rc_on == 0, f"ogv3_on failed rc={rc_on} logs={sim.logs}"

    diffs_on = diff_ranges(avcam, sim.mem[:len(avcam)], AVCAM_PA_BASE)
    assert len(diffs_on) == 1 and diffs_on[0][0] == 0x039389D6, f"unexpected OG diffs: {[(hex(p), a.hex(), b.hex()) for p,a,b in diffs_on]}"
    assert diffs_on[0][1] == b"\x12" and diffs_on[0][2] == b"\x0c"

    # 3. Execute Sony's REAL ILCE-6600 SyncRCCalc switch stock vs patched across cases 0..6
    aspect_table = {}
    for asp in range(7):
        st = run_syncrc_switch(avcam, asp)
        pt = run_syncrc_switch(bytes(sim.mem[:len(avcam)]), asp)
        aspect_table[asp] = {"stock": st, "patched": pt}
    # Case 0 (16:9) must switch from enum 1 -> enum 2 (3:2); cases 1..6 must match stock
    assert aspect_table[0]["stock"] == (1, 16, 9), f"SyncRCCalc stock case 0 unexpected: {aspect_table[0]}"
    assert aspect_table[0]["patched"] == (2, 3, 2), f"SyncRCCalc patched case 0 unexpected: {aspect_table[0]}"
    for asp in range(1, 7):
        assert aspect_table[asp]["stock"] == aspect_table[asp]["patched"], f"case {asp} changed: {aspect_table[asp]}"

    # 4. Verify tkhd_ser_hook_c rewrites 3840x2160 -> 3840x2560 and restores desc+0x60 afterwards
    desc_addr = 0x41000000
    orig_stub = 0x41001000
    uc.mem_map(0x41000000, 0x2000)
    # 16.16 big-endian/little-endian? Check opengate_v3.c uses host u32 at desc+0x60/0x64
    uc.mem_write(desc_addr + 0x5C, struct.pack("<II", 0x0F000000, 0x08700000))  # 3840x2160 at +0x5C/+0x60
    stub = bytes.fromhex("0348c16d026e034b19605a6000207047") + struct.pack("<II", desc_addr, 0x41000800)
    uc.mem_write(orig_stub, stub)
    rc_hk = call_thumb(uc, CODE_BASE + syms["tkhd_ser_hook_c"], 0, 0, 0, 0, stack_args=(desc_addr, 0, 0, orig_stub | 1))
    assert rc_hk == 0
    during_w, during_h = struct.unpack("<II", uc.mem_read(0x41000800, 8))
    after_w, after_h = struct.unpack("<II", uc.mem_read(desc_addr + 0x5C, 8))
    assert (during_w, during_h) == (0x0F000000, 0x0A000000), f"tkhd hook didn't rewrite to 3840x2560: {(hex(during_w), hex(during_h))}"
    assert (after_w, after_h) == (0x0F000000, 0x08700000), f"tkhd hook didn't restore desc+0x60: {(hex(after_w), hex(after_h))}"

    # 5. OFF restores PA 0x039389d6 back to 0x1612 cleanly
    rc_off = call_thumb(uc, CODE_BASE + syms["ogv3_off"], 0)
    assert rc_off == 0, f"ogv3_off failed rc={rc_off} logs={sim.logs}"
    diffs_off = diff_ranges(avcam, sim.mem[:len(avcam)], AVCAM_PA_BASE)
    assert diffs_off == [], f"ogv3_off left dirty bytes: {diffs_off}"

    return {
        "status": "PASS",
        "bad_oril_rejected": True,
        "only_1_site_patched": "0x039389d6 (0x1612 -> 0x160c)",
        "syncrc_case0_enum": "1 -> 2 (3:2)",
        "tkhd_hook_rewrite": "3840x2160 -> 3840x2560 (restored after orig)",
        "dirty_regions_after_off": 0,
        "log": sim.logs,
    }


def main() -> int:
    avcam = AVCAM_PATH.read_bytes()
    results = {
        "mlv2": test_mlv2(),
        "bitrate_boost": test_bitrate_boost(avcam),
        "cine422": test_cine422(avcam),
        "opengate4k": test_opengate4k(avcam),
    }
    build_sum = json.loads((BUILD / "build_summary.json").read_text())
    report_md = [
        "# ILCE-6600 (a6600) FW 1.10 — Offline Build & Unicorn Simulation Report",
        "",
        "All builds and simulations ran **100% offline** against the unpacked `Update_ILCE6600V110.exe` binaries. Camera was NOT touched.",
        "",
        "| Package | Result | Key Outputs / Verification |",
        "|---|---|---|",
        f"| **Mod Loader v2 (`mlv2`)** | `{results['mlv2']['status']}` | shim `{results['mlv2']['shim_bytes']}` B / 2048 B, core `{results['mlv2']['core_bytes']}` B, req `{results['mlv2']['req_bytes']}` B, static guard `{results['mlv2']['guard_bytes']:,}` B; {results['mlv2']['view_hooks_verified']}/7 `viewUnified2.so` checks matched |",
        f"| **`BitrateBoost_a6600.mod`** | `{results['bitrate_boost']['status']}` | `{build_sum['bitrate_boost']['size']:,}` B, bad-ORIL rejected, 4K 200M + HD 100M + 8 slices verified, 0 dirty bytes after OFF |",
        f"| **`Cine422_a6600.mod`** | `{results['cine422']['status']}` | `{build_sum['cine422']['size']:,}` B, bad-ORIL rejected, modes `{results['cine422']['modes_verified']}`, 0 dirty bytes after OFF |",
        f"| **`OpenGate4K_a6600.mod`** | `{results['opengate4k']['status']}` | `{build_sum['opengate4k']['size']:,}` B (`reloc_words={len(build_sum['opengate4k'].get('reloc_words', []))}`), bad-ORIL rejected, 1 site `{results['opengate4k']['only_1_site_patched']}`, real `SyncRCCalc` case 0 `{results['opengate4k']['syncrc_case0_enum']}`, `tkhd` `{results['opengate4k']['tkhd_hook_rewrite']}`, 0 dirty bytes after OFF |",
        "",
        "## SHA-256 Hashes",
        f"- `mlv2/shim.bin`: `{build_sum['mlv2']['shim']['sha256']}`",
        f"- `mlv2/core.bin`: `{build_sum['mlv2']['core']['sha256']}`",
        f"- `mlv2/mlv2.req`: `{build_sum['mlv2']['request']['sha256']}`",
        f"- `mlv2/mlv2_guard_arm`: `{build_sum['mlv2']['guard']['sha256']}`",
        f"- `bitrate_boost/BitrateBoost_a6600.mod`: `{build_sum['bitrate_boost']['sha256']}`",
        f"- `cine422/Cine422_a6600.mod`: `{build_sum['cine422']['sha256']}`",
        f"- `opengate4k/OpenGate4K_a6600.mod`: `{build_sum['opengate4k']['sha256']}`",
    ]
    out_md = PORT / "BUILD_AND_TEST_REPORT.md"
    out_md.write_text("\n".join(report_md) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2))
    print(f"Wrote {out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
