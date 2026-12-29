#!/usr/bin/env python3
"""Offline Unicorn end-to-end test & strict read-only /dev/mem audit for Phase-1 Gyro+Hall Logger.

Tests THREE critical behaviors on the real compiled ARM ELF binaries:
  1. Guarded 20210810 build (placeholder 0x0 addresses) fails closed with exit=10 (ERR=UNSCANNED_GUARD)
     and NEVER opens /dev/mem.
  2. ORIL mismatch guard: wrong ORIL_DATA_VA in /dev/mem -> fails closed with exit=13
     (ERR=ORIL_MISMATCH) and writes zero .gcsv files.
  3. Full live-capture simulation (12 ticks @ 500 Hz):
     - Enforces O_RDONLY on /dev/mem and PROT_READ ONLY on /dev/mem mmap2 (zero writes possible!).
     - Verifies sched_setaffinity pins to CPU 3 (mask 0x08).
     - Feeds dynamic big-endian raw gyro (rx, ry, rz) + factory 3x3 matrix + advancing IBIS Hall
       ring buffer (idx 0..11) + SteadyShot=1 + flen=50mm.
     - Validates exact Gyroflow v1.3 .gcsv output and companion capture_hall.csv row-by-row!
"""
from __future__ import annotations

import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_INTR, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.arm_const import (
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
BUILD_DIR = ROOT / "a6600_port" / "build" / "gyro_logger"
GUARDED_ELF = BUILD_DIR / "gyro_logger_a6600_20210810_GUARDED.elf"
TEST_ELF = BUILD_DIR / "gyro_logger_a6600_unicorn_test.elf"

STACK_BASE = 0x50000000
STACK_SIZE = 0x00100000
MMAP_CURSOR_START = 0x60000000

AVCAM_PA = 0x035C6000
GYRO_PA = 0x043C28C4
IBIS_PA = 0x040F4948
SEQ_PA = 0x0442AB54
IBIS_STRIDE = 0x2A8

O_ACCMODE = 3
O_WRONLY = 1
O_RDWR = 2
O_CREAT = 0o100
O_TRUNC = 0o1000

# Factory 3x3 test matrix: gx = +ry, gy = -rx, gz = +rz
TEST_MATRIX = [0, 1, 0, -1, 0, 0, 0, 0, 1]


def read_cstr(uc: Uc, addr: int) -> str:
    out = bytearray()
    for i in range(512):
        b = uc.mem_read(addr + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("utf-8", "replace")


def run_elf(elf_path: Path, *, oril_data_va: int = 0x644F7A00, oril_data_sz: int = 0x000CF70C) -> dict:
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(STACK_BASE, STACK_SIZE)

    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        entry = elf.header["e_entry"]
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                vaddr = seg["p_vaddr"]
                memsz = seg["p_memsz"]
                page = vaddr & ~0xFFF
                end = ((vaddr + memsz + 0xFFF) & ~0xFFF)
                uc.mem_map(page, end - page)
                uc.mem_write(vaddr, seg.data())

    # Backing synthetic physical pages (page-aligned)
    phys_pages: dict[int, bytearray] = {}

    def get_page(pa: int) -> bytearray:
        pg = pa & ~0xFFF
        if pg not in phys_pages:
            phys_pages[pg] = bytearray(4096)
        return phys_pages[pg]

    def write_phys(pa: int, data: bytes) -> None:
        for i, b in enumerate(data):
            p = pa + i
            get_page(p)[p & 0xFFF] = b

    # Populate ORIL header
    write_phys(AVCAM_PA + 0x04, struct.pack("<I", 0x4C49524F))
    write_phys(AVCAM_PA + 0xB8, struct.pack("<I", oril_data_va))
    write_phys(AVCAM_PA + 0xBC, struct.pack("<I", oril_data_sz))

    # Populate factory 3x3 gyro matrix
    write_phys(GYRO_PA + 0xBD, struct.pack("<9b", *TEST_MATRIX))

    # Populate seq_ctx (SteadyShot Movie ON = 1, Manual focal length = 50 mm)
    write_phys(SEQ_PA + 0x788, struct.pack("<I", 1))
    write_phys(SEQ_PA + 0x790, struct.pack("<H", 50))

    state = {
        "cpu_mask": None,
        "devmem_opened": False,
        "devmem_maps": [],  # (va, pa_base, length)
        "next_fd": 3,
        "fds": {},
        "written": {},
        "mmap_cursor": MMAP_CURSOR_START,
        "tick": 0,
        "time_ns": 10_000_000_000,  # 10.0 s monotonic base
        "exit_code": None,
        "error": None,
    }

    def update_live_sensors(tick: int) -> None:
        """Update synthetic gyro + IBIS Hall ring buffer in both phys_pages and mapped RO VAs."""
        rx = 100 + tick * 10
        ry = -200 + tick * 5
        rz = 50 - tick * 3
        # Big-endian in raw struct (+0x91..+0x96 -> low byte at +0x91, high byte at +0x92)
        raw_gyro = struct.pack("<hhh", rx, ry, rz)
        write_phys(GYRO_PA + 0x91, raw_gyro)

        idx0 = tick % 16
        idx1 = (tick + 3) % 16
        hall0 = 1000 + tick * 25
        hall1 = -500 - tick * 15
        write_phys(IBIS_PA + 0x2A0, struct.pack("<H", idx0))
        write_phys(IBIS_PA + 0x194 + idx0 * 4, struct.pack("<i", hall0))
        write_phys(IBIS_PA + IBIS_STRIDE + 0x2A0, struct.pack("<H", idx1))
        write_phys(IBIS_PA + IBIS_STRIDE + 0x194 + idx1 * 4, struct.pack("<i", hall1))

        # Mirror updated pages into Unicorn's mapped RO /dev/mem windows
        for va, pa_base, length in state["devmem_maps"]:
            for off in range(0, length, 4096):
                pg = pa_base + off
                if pg in phys_pages:
                    uc.mem_write(va + off, bytes(phys_pages[pg]))

    update_live_sensors(0)

    def handle_intr(uc: Uc, intno: int, _user_data) -> None:
        if intno != 2:
            state["error"] = f"Unexpected intno={intno}"
            uc.emu_stop()
            return
        nr = uc.reg_read(UC_ARM_REG_R7)
        a0 = uc.reg_read(UC_ARM_REG_R0)
        a1 = uc.reg_read(UC_ARM_REG_R1)
        a2 = uc.reg_read(UC_ARM_REG_R2)
        a3 = uc.reg_read(UC_ARM_REG_R3)
        a4 = uc.reg_read(UC_ARM_REG_R4)
        a5 = uc.reg_read(UC_ARM_REG_R5)

        try:
            if nr == 39:  # mkdir
                path = read_cstr(uc, a0)
                assert path == "/tmp_bt/gyro", f"Unexpected mkdir: {path!r}"
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 241:  # sched_setaffinity
                mask = struct.unpack("<I", uc.mem_read(a2, 4))[0]
                state["cpu_mask"] = mask
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 5:  # open
                path = read_cstr(uc, a0)
                flags = a1
                acc = flags & O_ACCMODE
                is_write = (acc in (O_WRONLY, O_RDWR)) or bool(flags & (O_CREAT | O_TRUNC))
                if path == "/dev/mem":
                    assert not is_write, "FORBIDDEN: /dev/mem MUST be opened O_RDONLY!"
                    state["devmem_opened"] = True
                    fd = state["next_fd"]
                    state["next_fd"] += 1
                    state["fds"][fd] = {"path": path, "kind": "devmem"}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                elif path.startswith("/tmp_bt/gyro/"):
                    assert is_write
                    fd = state["next_fd"]
                    state["next_fd"] += 1
                    state["written"][path] = bytearray()
                    state["fds"][fd] = {"path": path, "kind": "write"}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                else:
                    raise AssertionError(f"Unexpected open path: {path!r}")
            elif nr == 6:  # close
                state["fds"].pop(a0, None)
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 33:  # access(STOP_FLAG_PATH, 0)
                path = read_cstr(uc, a0)
                assert path == "/tmp_bt/gyro_stop"
                uc.reg_write(UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)  # not present
            elif nr == 4:  # write
                info = state["fds"].get(a0)
                assert info is not None and info["kind"] == "write"
                state["written"][info["path"]].extend(bytes(uc.mem_read(a1, a2)))
                uc.reg_write(UC_ARM_REG_R0, a2)
            elif nr == 192:  # mmap2(addr, len, prot, flags, fd, pgoff)
                length = ((a1 + 4095) // 4096) * 4096
                prot = a2
                fd = a4 if a4 < 0x80000000 else -1
                addr = state["mmap_cursor"]
                state["mmap_cursor"] += length + 0x1000
                if fd >= 0:
                    info = state["fds"].get(fd)
                    assert info is not None and info["kind"] == "devmem"
                    # STRICT hardware read-only enforcement!
                    assert prot == 1, f"FORBIDDEN: /dev/mem mmap prot={prot} (MUST be PROT_READ=1)!"
                    uc.mem_map(addr, length, UC_PROT_READ)
                    pa_base = a5 << 12
                    state["devmem_maps"].append((addr, pa_base, length))
                    for off in range(0, length, 4096):
                        pg = pa_base + off
                        if pg in phys_pages:
                            uc.mem_write(addr + off, bytes(phys_pages[pg]))
                else:
                    uc.mem_map(addr, length, UC_PROT_READ | UC_PROT_WRITE)
                uc.reg_write(UC_ARM_REG_R0, addr)
            elif nr == 91:  # munmap
                state["devmem_maps"] = [m for m in state["devmem_maps"] if m[0] != a0]
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 263:  # clock_gettime
                sec = state["time_ns"] // 1_000_000_000
                nsec = state["time_ns"] % 1_000_000_000
                uc.mem_write(a1, struct.pack("<II", sec, nsec))
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 162:  # nanosleep
                req_s, req_ns = struct.unpack("<II", uc.mem_read(a0, 8))
                state["time_ns"] += req_s * 1_000_000_000 + req_ns
                state["tick"] += 1
                update_live_sensors(state["tick"])
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 1:  # exit
                state["exit_code"] = a0
                uc.emu_stop()
            else:
                raise AssertionError(f"Unexpected syscall nr={nr}")
        except Exception as exc:
            state["error"] = repr(exc)
            uc.emu_stop()

    uc.hook_add(UC_HOOK_INTR, handle_intr)
    uc.reg_write(UC_ARM_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
    uc.emu_start(entry, 0)
    return state


def main() -> None:
    # Test 1: Guarded 20210810 build fails closed without even opening /dev/mem
    st1 = run_elf(GUARDED_ELF)
    assert st1["error"] is None, st1["error"]
    assert st1["exit_code"] == 10, f"Expected exit 10, got {st1['exit_code']}"
    assert not st1["devmem_opened"], "Guarded build must NOT open /dev/mem!"
    assert st1["written"]["/tmp_bt/gyro/status.txt"].decode() == "ERR=UNSCANNED_GUARD\n"
    print("[PASS] 1/3 Guarded 20210810 placeholder build fails closed (exit=10, zero /dev/mem access)")

    # Test 2: ORIL mismatch fails closed without writing .gcsv
    st2 = run_elf(TEST_ELF, oril_data_va=0x6450E500)
    assert st2["error"] is None, st2["error"]
    assert st2["exit_code"] == 13, f"Expected exit 13, got {st2['exit_code']}"
    assert "/tmp_bt/gyro/capture.gcsv" not in st2["written"]
    assert st2["written"]["/tmp_bt/gyro/status.txt"].decode() == "ERR=ORIL_MISMATCH\n"
    print("[PASS] 2/3 ORIL mismatch guard fails closed (exit=13, zero .gcsv written)")

    # Test 3: Live 12-tick capture @ 500 Hz with strict PROT_READ /dev/mem + CPU-3 pinning
    st3 = run_elf(TEST_ELF)
    assert st3["error"] is None, st3["error"]
    assert st3["exit_code"] == 0, f"Expected exit 0, got {st3['exit_code']}"
    assert st3["cpu_mask"] == 0x08, f"Expected CPU-3 mask 0x08, got {st3['cpu_mask']!r}"

    gcsv = st3["written"]["/tmp_bt/gyro/capture.gcsv"].decode("ascii")
    hall = st3["written"]["/tmp_bt/gyro/capture_hall.csv"].decode("ascii")
    status = st3["written"]["/tmp_bt/gyro/status.txt"].decode("ascii")

    assert status == "OK\nSAMPLES=12\nMATRIX=0,1,0,-1,0,0,0,0,1\n", f"Bad status:\n{status}"

    g_lines = gcsv.strip().splitlines()
    assert g_lines[:7] == [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,XYZ",
        "tscale,0.000001",
        "gscale,0.001065264",
        "t,gx,gy,gz",
    ]
    assert len(g_lines) == 7 + 12
    for tick in range(12):
        rx = 100 + tick * 10
        ry = -200 + tick * 5
        rz = 50 - tick * 3
        exp_gx, exp_gy, exp_gz = ry, -rx, rz
        assert g_lines[7 + tick] == f"{tick * 2000},{exp_gx},{exp_gy},{exp_gz}", (
            f"Tick {tick} GCSV mismatch: {g_lines[7 + tick]}"
        )

    h_lines = hall.strip().splitlines()
    assert h_lines[0] == "t_us,gx,gy,gz,hall_x,hall_y,ss_on,flen_mm"
    assert len(h_lines) == 1 + 12
    for tick in range(12):
        rx = 100 + tick * 10
        ry = -200 + tick * 5
        rz = 50 - tick * 3
        exp_gx, exp_gy, exp_gz = ry, -rx, rz
        exp_h0 = 1000 + tick * 25
        exp_h1 = -500 - tick * 15
        assert h_lines[1 + tick] == f"{tick * 2000},{exp_gx},{exp_gy},{exp_gz},{exp_h0},{exp_h1},1,50", (
            f"Tick {tick} Hall mismatch: {h_lines[1 + tick]}"
        )

    print("[PASS] 3/3 Live 500 Hz capture (CPU-3 pinned, PROT_READ /dev/mem, 12/12 GCSV + Hall rows exact)")
    print("\n--- SAMPLE GYROFLOW .GCSV OUTPUT ---")
    print("\n".join(g_lines[:11]))
    print("...")
    print("\n--- SAMPLE COMPANION HALL CSV OUTPUT ---")
    print("\n".join(h_lines[:5]))
    print("...")
    print("\nALL UNICORN GYRO LOGGER TESTS PASSED (3/3)!")


if __name__ == "__main__":
    main()
