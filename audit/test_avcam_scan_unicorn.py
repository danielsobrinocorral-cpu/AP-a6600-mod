#!/usr/bin/env python3
"""Offline Unicorn end-to-end test & strict syscall audit for libJit_scan_a6600.so.

Runs the real compiled ARM ELF constructor inside Unicorn against the REAL unpacked
July 2020 ILCE-6600 av-cam.bin (16,825,940 B) and DCV tables, verifying:
  1. Zero writes outside /dev/null and /tmp_bt/scan/report.txt.
  2. Zero access to /dev/mem, /setting, /etc, or /mnt.
  3. Zero execve or ptrace calls.
  4. Handles BOTH /tmp_bt already mounted rw tmpfs (no mount syscall) AND unmounted (mounts tmpfs).
  5. Exact match against all known July 2020 ILCE-6600 ground-truth addresses and DCV FNV-1a hashes.
"""
from __future__ import annotations

import struct
import sys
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
SO_PATH = ROOT / "a6600_port" / "build" / "avcam_scan" / "libJit_scan_a6600.so"
FW_ROOT = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
AVCAM_PATH = FW_ROOT / "nflasha3_unpacked" / "av-cam.bin"
SABIN_DIR = FW_ROOT / "nflasha15_unpacked" / "sabin"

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
    66: "setsid", 91: "munmap", 114: "wait4", 192: "mmap2", 199: "getuid",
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
    raw_so = SO_PATH.read_bytes()
    avcam_bytes = AVCAM_PATH.read_bytes()
    virtual_ro_files: dict[str, bytes] = {
        "/proc/mounts": mounts_text.encode("utf-8"),
        "/version.txt": b"38114_02.2020071501\n",
        "/system/av-cam.bin": avcam_bytes,
        "/usr/sabin/dcv_psf_table_movie.bin": (SABIN_DIR / "dcv_psf_table_movie.bin").read_bytes(),
        "/usr/sabin/dcv_psf_table_movie_4k.bin": (SABIN_DIR / "dcv_psf_table_movie_4k.bin").read_bytes(),
        "/usr/sabin/dcv_psf_table_movie_bayer.bin": (SABIN_DIR / "dcv_psf_table_movie_bayer.bin").read_bytes(),
    }

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(LOAD_BASE, 0x00100000)
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_map(SENTINEL_LR & ~0xFFF, 0x1000)
    uc.mem_write(SENTINEL_LR, b"\x00\x00\x00\xea")  # self loop safety

    init_fn = None
    with SO_PATH.open("rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                uc.mem_write(LOAD_BASE + seg["p_vaddr"], seg.data())
        init_arr = elf.get_section_by_name(".init_array")
        assert init_arr is not None and init_arr["sh_size"] >= 4
        init_off = struct.unpack_from("<I", init_arr.data(), 0)[0]
        # Relocate relative to LOAD_BASE
        init_fn = LOAD_BASE + init_off
        # Apply R_ARM_RELATIVE relocations if any
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_REL":
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] == 23:  # R_ARM_RELATIVE
                        addr = LOAD_BASE + rel["r_offset"]
                        cur = struct.unpack("<I", uc.mem_read(addr, 4))[0]
                        uc.mem_write(addr, struct.pack("<I", (cur + LOAD_BASE) & 0xFFFFFFFF))
        # Re-read relocated init_fn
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
        if intno != 2:  # ARM SVC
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
            if nr in (11, 26):  # execve, ptrace
                raise AssertionError(f"FORBIDDEN syscall {SYS_NAMES[nr]}")
            elif nr == 199:  # getuid
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 2:  # fork -> always take child path to reach grandchild scanner body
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
                    assert path in ("/dev/null", "/tmp_bt/scan/report.txt"), f"FORBIDDEN write open: {path!r}"
                state["opens"].append((path, is_write))

                if path == "/dev/null":
                    fd = 0 if 0 not in state["fds"] else 1
                    state["fds"][fd] = {"path": path, "kind": "null", "pos": 0}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                elif path == "/tmp_bt/scan/report.txt":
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
                    uc.reg_write(UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)  # -ENOENT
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
    assert state["forks"] == 2, f"[{name}] expected double-fork (2), got {state['forks']}"
    assert state["mounts"] == (1 if expect_mount else 0), (
        f"[{name}] expected mounts={1 if expect_mount else 0}, got {state['mounts']}"
    )
    assert "/tmp_bt/scan/report.txt" in state["written"], f"[{name}] report.txt not written!"
    report = state["written"]["/tmp_bt/scan/report.txt"].decode("ascii")
    assert len(report) < 16384, f"[{name}] report too large: {len(report)} B"
    assert report.rstrip().endswith("SCAN_DONE"), f"[{name}] missing SCAN_DONE:\n{report}"
    assert "execve" not in state["syscalls"] and "ptrace" not in state["syscalls"]
    print(f"[PASS] {name} ({elapsed:.2f}s, report={len(report)} B, mounts={state['mounts']}, syscalls={sorted(state['syscalls'])})")
    return report


def main() -> None:
    # Case 1: Realistic ILCE-6600 /proc/mounts with rw tmpfs already mounted at /tmp_bt
    mounts_bt = (
        "rootfs / rootfs rw 0 0\n"
        "tmpfs /tmp_bt tmpfs rw,relatime,size=1024k 0 0\n"
    )
    report1 = run_case("rw_tmpfs_already_mounted", mounts_bt, expect_mount=False)

    # Verify exact known July 2020 ground-truth values
    expected_lines = [
        "VERSION=38114_02.2020071501",
        "AVCAM_SIZE=16825940",
        "ORIL_H0=ea00000a",
        "ORIL_H1=4c49524f",
        "ORIL_H2=00000004",
        "ORIL_H3=635c6044",
        "ORIL_DATA_VA=644f7a00",
        "ORIL_DATA_SZ=000cf70c",
        "ROW_BASE_HITS=1",
        "ROW_BASE_PA=03e40080",
        "CH_4K_AT_REL_OK=1",
        "CH_4K_BASE_PA=03e44a20",
        "CH_HD_BASE_PA=03e44bb0",
        "DCV0=10728:c895f1e0",
        "DCV1=10728:f7a5de6e",
        "DCV2=18288:3075f916",
        "SCAN_DONE",
    ]
    lines = set(report1.splitlines())
    for exp in expected_lines:
        assert exp in lines, f"Missing expected line {exp!r} in report:\n{report1}"

    # Case 2: /tmp_bt unmounted -> mounts tmpfs cleanly and produces byte-identical report
    mounts_empty = "rootfs / rootfs rw 0 0\n"
    report2 = run_case("tmp_bt_unmounted", mounts_empty, expect_mount=True)
    assert report1 == report2, "Mismatch between mounted and unmounted scan reports!"

    print("\n--- SAMPLE REPORT (July 2020 ILCE-6600 Ground Truth) ---")
    print(report1.rstrip())
    print("\nALL UNICORN SCAN TESTS PASSED!")


if __name__ == "__main__":
    main()
