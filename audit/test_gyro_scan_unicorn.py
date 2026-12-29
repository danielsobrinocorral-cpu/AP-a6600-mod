#!/usr/bin/env python3
"""Offline Unicorn end-to-end test & strict syscall audit for libJit_scan_gyro_a6600.so.

Runs the real compiled ARM ELF constructor inside Unicorn against the REAL unpacked
July 2020 ILCE-6600 av-cam.bin (16,825,940 B), verifying:
  1. Zero writes outside /dev/null and /tmp_bt/scan/gyro_report.txt.
  2. Zero access to /dev/mem, /setting, /etc, or /mnt.
  3. Zero execve or ptrace calls.
  4. Handles BOTH /tmp_bt already mounted rw tmpfs AND unmounted.
  5. Exact match against all 4 ground-truth July 2020 ILCE-6600 RAM addresses:
     - GYRO_STRUCT_PA=043c28c4
     - IBIS_AXIS_BASE_PA=040f4948
     - IBIS_COMMON_PA=04338ba8
     - SEQ_CTX_PA=0442ab54
"""
from __future__ import annotations

import struct
import time
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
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
SO_PATH = ROOT / "a6600_port" / "build" / "gyro_scan" / "libJit_scan_gyro_a6600.so"
FW_DEV = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
AVCAM_PATH = FW_DEV / "nflasha3_unpacked" / "av-cam.bin"
USR_DIR = FW_DEV / "nflasha15_unpacked"

LOAD_BASE = 0x40000000
STACK_BASE = 0x50000000
STACK_SIZE = 0x00100000
MMAP_CURSOR_START = 0x60000000
SENTINEL_LR = 0x7FFFF000

O_ACCMODE = 3
O_WRONLY = 1
O_RDWR = 2
O_CREAT = 0o100
O_TRUNC = 0o1000

SYS_NAMES = {
    1: "exit", 2: "fork", 3: "read", 4: "write", 5: "open", 6: "close",
    11: "execve", 21: "mount", 26: "ptrace", 39: "mkdir", 63: "dup2",
    66: "setsid", 91: "munmap", 114: "wait4", 180: "pread64", 192: "mmap2",
    199: "getuid",
}


def read_cstr(uc: Uc, addr: int) -> str:
    out = bytearray()
    for i in range(512):
        b = uc.mem_read(addr + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("utf-8", "replace")


def run_case(name: str, mounts_text: str, expect_mount: bool) -> str:
    t0 = time.monotonic()
    avcam_bytes = AVCAM_PATH.read_bytes()
    virtual_ro_files: dict[str, bytes] = {
        "/proc/mounts": mounts_text.encode("utf-8"),
        "/version.txt": b"38114_02.2020071501\n",
        "/system/av-cam.bin": avcam_bytes,
        "/usr/bin/im.elf": (USR_DIR / "bin" / "im.elf").read_bytes(),
        "/usr/lib/libmpr.so": (USR_DIR / "lib" / "libmpr.so").read_bytes(),
        "/usr/lib/libInfraFsys.so": (USR_DIR / "lib" / "libInfraFsys.so").read_bytes(),
    }

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(LOAD_BASE, 0x00100000)
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_map(SENTINEL_LR & ~0xFFF, 0x1000)
    uc.mem_write(SENTINEL_LR, b"\x00\x00\x00\xea")

    with SO_PATH.open("rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                uc.mem_write(LOAD_BASE + seg["p_vaddr"], seg.data())
        init_arr = elf.get_section_by_name(".init_array")
        assert init_arr is not None and init_arr["sh_size"] >= 4
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_REL":
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] == 23:  # R_ARM_RELATIVE
                        addr = LOAD_BASE + rel["r_offset"]
                        cur = struct.unpack("<I", uc.mem_read(addr, 4))[0]
                        uc.mem_write(addr, struct.pack("<I", (cur + LOAD_BASE) & 0xFFFFFFFF))
        init_fn = struct.unpack("<I", uc.mem_read(LOAD_BASE + init_arr["sh_addr"], 4))[0]

    state = {
        "forks": 0,
        "mounts": 0,
        "mkdirs": [],
        "opens": [],
        "syscalls": set(),
        "next_fd": 3,
        "fds": {},
        "written": {},
        "mmap_cursor": MMAP_CURSOR_START,
        "exit_code": None,
        "error": None,
    }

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
        state["syscalls"].add(SYS_NAMES.get(nr, f"sys_{nr}"))

        try:
            if nr in (11, 26):
                raise AssertionError(f"FORBIDDEN syscall {SYS_NAMES[nr]}")
            elif nr == 199:  # getuid
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 2:  # fork
                state["forks"] += 1
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 66:  # setsid
                uc.reg_write(UC_ARM_REG_R0, 1234)
            elif nr == 114:  # wait4
                uc.reg_write(UC_ARM_REG_R0, a0)
            elif nr == 6:  # close
                state["fds"].pop(a0, None)
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 63:  # dup2
                if a0 in state["fds"]:
                    state["fds"][a1] = state["fds"][a0]
                uc.reg_write(UC_ARM_REG_R0, a1)
            elif nr == 39:  # mkdir
                path = read_cstr(uc, a0)
                assert path == "/tmp_bt/scan", f"Unexpected mkdir path: {path!r}"
                state["mkdirs"].append(path)
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 21:  # mount
                src = read_cstr(uc, a0)
                tgt = read_cstr(uc, a1)
                fstype = read_cstr(uc, a2)
                assert tgt == "/tmp_bt" and fstype == "tmpfs", f"Unexpected mount: {src} -> {tgt} ({fstype})"
                state["mounts"] += 1
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 5:  # open
                path = read_cstr(uc, a0)
                flags = a1
                acc = flags & O_ACCMODE
                is_write = (acc in (O_WRONLY, O_RDWR)) or bool(flags & (O_CREAT | O_TRUNC))
                for bad_prefix in ("/dev/mem", "/setting", "/etc", "/mnt"):
                    assert not path.startswith(bad_prefix), f"FORBIDDEN open path: {path!r}"
                if is_write:
                    assert path in ("/dev/null", "/tmp_bt/scan/gyro_report.txt"), f"FORBIDDEN write open: {path!r}"
                state["opens"].append((path, is_write))

                if path == "/dev/null":
                    fd = 0 if 0 not in state["fds"] else 1
                    state["fds"][fd] = {"path": path, "kind": "null", "pos": 0}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                elif path == "/tmp_bt/scan/gyro_report.txt":
                    assert is_write
                    fd = state["next_fd"]
                    state["next_fd"] += 1
                    state["written"][path] = bytearray()
                    state["fds"][fd] = {"path": path, "kind": "write", "pos": 0}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                elif path in virtual_ro_files:
                    assert not is_write
                    fd = state["next_fd"]
                    state["next_fd"] += 1
                    state["fds"][fd] = {"path": path, "kind": "ro", "data": virtual_ro_files[path], "pos": 0}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                else:
                    uc.reg_write(UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)
            elif nr == 3:  # read
                info = state["fds"].get(a0)
                if not info or info["kind"] != "ro":
                    uc.reg_write(UC_ARM_REG_R0, 0)
                else:
                    data = info["data"]
                    pos = info["pos"]
                    chunk = data[pos : pos + a2]
                    if chunk:
                        uc.mem_write(a1, chunk)
                        info["pos"] += len(chunk)
                    uc.reg_write(UC_ARM_REG_R0, len(chunk))
            elif nr == 180:  # pread64(fd, buf, count, pad, off_lo, off_hi)
                info = state["fds"].get(a0)
                assert info is not None and info["kind"] == "ro", f"Bad pread64 fd={a0}"
                off = a4 | (a5 << 32)
                chunk = info["data"][off : off + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                uc.reg_write(UC_ARM_REG_R0, len(chunk))
            elif nr == 4:  # write
                info = state["fds"].get(a0)
                assert info is not None and info["kind"] in ("null", "write"), f"Bad write fd={a0}"
                if info["kind"] == "write":
                    state["written"][info["path"]].extend(bytes(uc.mem_read(a1, a2)))
                uc.reg_write(UC_ARM_REG_R0, a2)
            elif nr == 192:  # mmap2
                length = ((a1 + 4095) // 4096) * 4096
                addr = state["mmap_cursor"]
                state["mmap_cursor"] += length + 0x1000
                uc.mem_map(addr, length)
                uc.reg_write(UC_ARM_REG_R0, addr)
            elif nr == 91:  # munmap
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
    uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
    uc.emu_start(init_fn, SENTINEL_LR)

    elapsed = time.monotonic() - t0
    assert state["error"] is None, f"[{name}] sandbox/runtime error: {state['error']}"
    assert state["exit_code"] == 0, f"[{name}] expected exit 0, got {state['exit_code']}"
    assert state["forks"] == 2
    assert state["mounts"] == (1 if expect_mount else 0)
    assert "/tmp_bt/scan/gyro_report.txt" in state["written"]
    report = state["written"]["/tmp_bt/scan/gyro_report.txt"].decode("ascii")
    assert report.rstrip().endswith("GYRO_SCAN_DONE"), f"Missing GYRO_SCAN_DONE:\n{report}"
    assert "execve" not in state["syscalls"] and "ptrace" not in state["syscalls"]
    print(f"[PASS] {name} ({elapsed:.2f}s, report={len(report)} B, mounts={state['mounts']}, syscalls={sorted(state['syscalls'])})")
    return report


def main() -> None:
    mounts_bt = "rootfs / rootfs rw 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=1024k 0 0\n"
    report1 = run_case("rw_tmpfs_already_mounted", mounts_bt, expect_mount=False)

    expected_lines = [
        "A6600_GYRO_SCAN_V1",
        "VERSION=38114_02.2020071501",
        "AVCAM_SIZE=16825940",
        "ORIL_DATA_VA=644f7a00",
        "ORIL_DATA_SZ=000cf70c",
        "GYRO_HITS=1",
        "GYRO_FUNC_OFF=004b3870",
        "GYRO_STRUCT_VA=643c28c4",
        "GYRO_STRUCT_PA=043c28c4",
        "IBIS_AXIS_HITS=1",
        "IBIS_AXIS_FUNC_OFF=002e0b00",
        "IBIS_AXIS_BASE_VA=640f4948",
        "IBIS_AXIS_BASE_PA=040f4948",
        "IBIS_COMMON_VA=64338ba8",
        "IBIS_COMMON_PA=04338ba8",
        "SEQ_HITS=2",
        "SEQ_GETTER_OFF=00634840",
        "SEQ_CTX_VA=6442ab54",
        "SEQ_CTX_PA=0442ab54",
        "RING_HITS=1",
        "RING_16X10_VA=6443831a",
        "RING_16X10_PA=0443831a",
        "MCU_HITS=1",
        "MCU_PKT_VA=640d24a0",
        "MCU_PKT_PA=040d24a0",
        "GYRO_SCAN_DONE",
    ]
    lines = set(report1.splitlines())
    for exp in expected_lines:
        assert exp in lines, f"Missing expected line {exp!r} in report:\n{report1}"

    mounts_empty = "rootfs / rootfs rw 0 0\n"
    report2 = run_case("tmp_bt_unmounted", mounts_empty, expect_mount=True)
    assert report1 == report2, "Mismatch between mounted and unmounted gyro scan reports!"

    print("\n--- SAMPLE GYRO SCAN REPORT (July 2020 ILCE-6600 Ground Truth) ---")
    print(report1.rstrip())
    print("\nALL UNICORN GYRO SCAN TESTS PASSED!")


if __name__ == "__main__":
    main()
