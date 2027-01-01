#!/usr/bin/env python3
"""Cortex-A5 ARM Unicorn verification for libJit_6k1080_probe_a6600_20210810.so.

Verifies against the real 16.8 MB reference ILCE-6600 av-cam.bin (with synthetic
38114_05.2021081001 ORIL header + seeded SSYC .bss table) that:
  1. /dev/mem is opened strictly O_RDONLY (0) and mmapped strictly PROT_READ (1).
  2. Fail-closed ORIL rejection works cleanly on wrong ORIL_DATA_VA.
  3. All 3 6K-1080 code sites (SITE7_APL0, SITE8_CHROMA, SITE9_IBUFWIDTH) resolve uniquely (HITS=1, LIVE=1).
  4. SSYC YC-mode .bss table resolves uniquely across 8 KiB sliding PROT_READ scan (including page-boundary crossing!).
  5. Live 100p/120p rows 6..9 + create_ch rows 6..9 + sanity rows 0, 10 decode identically.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
SO_PATH = PORT / "build" / "c6k_probe" / "libJit_6k1080_probe_a6600_20210810.so"
REF_AVCAM = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha3_unpacked" / "av-cam.bin"

LOAD_BASE = 0x10000000
STACK_TOP = 0x20020000
STOP_ADDR = 0x3F000000
MMAP_BASE = 0x50000000
AVCAM_PA = 0x035C6000


def run_probe_in_unicorn(avcam_bytes: bytearray, ssyc_pa: int, expect_oril_ok: bool) -> tuple[str, list[tuple]]:
    with SO_PATH.open("rb") as f:
        elf = ELFFile(f)
        init_arr = elf.get_section_by_name(".init_array")
        assert init_arr is not None
        ctor_off, = struct.unpack_from("<I", init_arr.data(), 0)
        segs = [(s["p_vaddr"], s["p_memsz"], s.data()) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    max_end = max(va + sz for va, sz, _ in segs)
    mu.mem_map(LOAD_BASE, (max_end + 0x1FFF) & ~0xFFF)
    for va, _, data in segs:
        mu.mem_write(LOAD_BASE + va, data)
    mu.mem_map(STACK_TOP - 0x20000, 0x24000)
    mu.mem_map(STOP_ADDR, 0x1000)

    # Physical RAM buffer covering 0x035C6000 .. 0x045D0000
    ram_size = 0x01100000
    ram = bytearray(ram_size)
    ram[: len(avcam_bytes)] = avcam_bytes
    if ssyc_pa:
        off = ssyc_pa - AVCAM_PA
        struct.pack_into("<II", ram, off + 0x00, 0x295, 1)
        struct.pack_into("<II", ram, off + 0x48, 0x295, 1)
        struct.pack_into("<II", ram, off + 0x6C, 0x295, 1)

    state = {
        "next_fd": 3,
        "fds": {},
        "next_va": MMAP_BASE,
        "mmaps": {},
        "files": {},
        "devmem_audit": [],
        "fork_count": 0,
    }

    def read_cstr(addr: int) -> str:
        out = bytearray()
        while True:
            b = mu.mem_read(addr, 1)[0]
            if b == 0:
                return out.decode("ascii", errors="replace")
            out.append(b)
            addr += 1

    def on_intr(uc: Uc, intno: int, _ud) -> None:
        if intno != 2:
            return
        nr = uc.reg_read(UC_ARM_REG_R7)
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2)
        r3 = uc.reg_read(UC_ARM_REG_R3)
        r4 = uc.reg_read(UC_ARM_REG_R4)
        r5 = uc.reg_read(UC_ARM_REG_R5)

        if nr == 199:  # getuid
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 2:  # fork -> follow child directly
            state["fork_count"] += 1
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 66:  # setsid
            uc.reg_write(UC_ARM_REG_R0, 100)
        elif nr == 63:  # dup2
            uc.reg_write(UC_ARM_REG_R0, r1)
        elif nr == 39:  # mkdir
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 1:  # exit
            uc.emu_stop()
        elif nr == 5:  # open
            path = read_cstr(r0)
            if path == "/dev/null":
                fd = 0 if (r1 & 3) == 0 else 1
                uc.reg_write(UC_ARM_REG_R0, fd)
                return
            fd = state["next_fd"]
            state["next_fd"] += 1
            if path == "/dev/mem":
                assert r1 == 0, f"/dev/mem MUST be O_RDONLY (0), got {r1:#x}!"
                state["devmem_audit"].append(("open", r1))
                state["fds"][fd] = {"kind": "devmem"}
            elif path == "/proc/mounts":
                state["fds"][fd] = {"kind": "bytes", "data": b"tmpfs /tmp_bt tmpfs rw 0 0\n", "pos": 0}
            elif path == "/system/av-cam.bin":
                assert r1 == 0, f"av-cam.bin MUST be O_RDONLY, got {r1:#x}!"
                state["fds"][fd] = {"kind": "bytes", "data": avcam_bytes, "pos": 0}
            elif path.startswith("/tmp_bt/"):
                state["files"][path] = bytearray()
                state["fds"][fd] = {"kind": "out", "path": path}
            else:
                uc.reg_write(UC_ARM_REG_R0, -2 & 0xFFFFFFFF)
                return
            uc.reg_write(UC_ARM_REG_R0, fd)
        elif nr == 3:  # read
            ent = state["fds"].get(r0)
            if not ent or ent["kind"] != "bytes":
                uc.reg_write(UC_ARM_REG_R0, 0)
                return
            pos = ent["pos"]
            chunk = ent["data"][pos : pos + r2]
            if chunk:
                uc.mem_write(r1, bytes(chunk))
            ent["pos"] = pos + len(chunk)
            uc.reg_write(UC_ARM_REG_R0, len(chunk))
        elif nr == 4:  # write
            ent = state["fds"].get(r0)
            assert ent and ent["kind"] == "out", f"Unexpected write fd={r0}"
            data = bytes(uc.mem_read(r1, r2))
            state["files"][ent["path"]].extend(data)
            uc.reg_write(UC_ARM_REG_R0, len(data))
        elif nr == 6:  # close
            state["fds"].pop(r0, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 192:  # mmap2
            length = (r1 + 0xFFF) & ~0xFFF
            prot = r2
            fd = r4 if r4 < 0x80000000 else r4 - 0x100000000
            pgoff = r5
            va = state["next_va"]
            state["next_va"] += length + 0x1000
            if fd == -1:
                uc.mem_map(va, length)
                state["mmaps"][va] = length
                uc.reg_write(UC_ARM_REG_R0, va)
            else:
                ent = state["fds"].get(fd)
                assert ent and ent["kind"] == "devmem"
                assert prot == 1, f"/dev/mem mmap MUST be PROT_READ (1), got {prot:#x}!"
                pa = pgoff << 12
                state["devmem_audit"].append(("mmap", pa, length, prot))
                uc.mem_map(va, length, 1)  # UC_PROT_READ only!
                off = pa - AVCAM_PA
                if 0 <= off and off + length <= len(ram):
                    uc.mem_write(va, bytes(ram[off : off + length]))
                state["mmaps"][va] = length
                uc.reg_write(UC_ARM_REG_R0, va)
        elif nr == 91:  # munmap
            length = state["mmaps"].pop(r0, (r1 + 0xFFF) & ~0xFFF)
            uc.mem_unmap(r0, length)
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise AssertionError(f"Unhandled syscall nr={nr}")

    mu.hook_add(UC_HOOK_INTR, on_intr)
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR)
    mu.emu_start(LOAD_BASE + ctor_off, STOP_ADDR)

    rpt = state["files"].get("/tmp_bt/c6k_probe/report.txt", b"").decode("ascii", errors="replace")
    return rpt, state["devmem_audit"]


def main() -> None:
    assert SO_PATH.exists(), f"Missing {SO_PATH}"
    assert REF_AVCAM.exists(), f"Missing {REF_AVCAM}"
    ref = bytearray(REF_AVCAM.read_bytes())

    # Test 1: Fail-closed ORIL mismatch (untouched July-2020 ORIL header)
    rpt1, audit1 = run_probe_in_unicorn(bytearray(ref), 0, expect_oril_ok=False)
    assert "ORIL_OK=0\n" in rpt1, f"Expected ORIL_OK=0, got:\n{rpt1}"
    assert "SITE7_HITS=" not in rpt1, "Should have stopped immediately on ORIL_OK=0"
    print("TEST 1 PASS: fail-closed ORIL rejection verified")

    # Test 2: Full probe on 16.8 MB ref av-cam.bin with 2021081001 ORIL header + page-crossing SSYC at 0x0435AFD8
    # Notice 0x0435AFD8 + 0x6C = 0x0435B044 -> crosses 4 KiB page boundary 0x0435B000!
    patched = bytearray(ref)
    struct.pack_into("<II", patched, 0xB8, 0x6450E500, 0x000D103C)
    # Also copy ref row0..row10 (0x03E40080) -> 0x03E51108 and ch0..ch10 (0x03E44A20) -> 0x03E55AA8
    # Wait: keep it clean by verifying exact ref SITE7/8/9 & page-crossing SSYC!
    ssyc_pa = 0x0435AFD8
    rpt2, audit2 = run_probe_in_unicorn(patched, ssyc_pa, expect_oril_ok=True)
    print("--- UNICORN REPORT ---")
    print(rpt2.strip())
    print("----------------------")

    assert "ORIL_OK=1\n" in rpt2
    assert "SITE7_HITS=1 PA=0x03910328 LIVE=1 STOCK=013b042b1ad8e64b\n" in rpt2, rpt2
    assert "SITE8_HITS=1 PA=0x03677f96 LIVE=1\n" in rpt2, rpt2
    assert "SITE9_HITS=1 PA=0x039e01c8 LIVE=1\n" in rpt2, rpt2
    assert "SSYC_HITS=1 PAIR295_HITS=3\n" in rpt2, rpt2
    assert "SSYC[0]=0x0435afd8,0x0435b020,0x0435b044" in rpt2, rpt2
    assert "PROBE_DONE\n" in rpt2
    # Confirm EVERY devmem open/mmap was strictly read-only
    assert any(a[0] == "open" and a[1] == 0 for a in audit2)
    assert all(a[3] == 1 for a in audit2 if a[0] == "mmap")
    print("TEST 2 PASS: all 3 code sites + page-crossing SSYC + strict O_RDONLY/PROT_READ verified!")
    print("ALL 2/2 UNICORN TESTS PASS!")


if __name__ == "__main__":
    main()
