#!/usr/bin/env python3
"""Offline Unicorn strict sandbox test for libJit_split_gyro.so."""
from __future__ import annotations

import struct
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
SO_PATH = ROOT / "a6600_port" / "build" / "gyro_split" / "libJit_split_gyro.so"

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
MARKER = b"GYROPRT\n"


def read_cstr(uc: Uc, addr: int) -> str:
    out = bytearray()
    for i in range(512):
        b = uc.mem_read(addr + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("utf-8", "replace")


def main() -> None:
    fake_gcsv = bytes((i * 37 + 13) & 0xFF for i in range(46000))
    fake_hall = bytes((i * 19 + 7) & 0xFF for i in range(19000))
    ro_files = {
        "/proc/mounts": b"rootfs / rootfs rw 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=1024k 0 0\n",
        "/tmp_bt/gyro/capture.gcsv": fake_gcsv,
        "/tmp_bt/gyro/capture_hall.csv": fake_hall,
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
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_REL":
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] == 23:
                        addr = LOAD_BASE + rel["r_offset"]
                        cur = struct.unpack("<I", uc.mem_read(addr, 4))[0]
                        uc.mem_write(addr, struct.pack("<I", (cur + LOAD_BASE) & 0xFFFFFFFF))
        init_fn = struct.unpack("<I", uc.mem_read(LOAD_BASE + init_arr["sh_addr"], 4))[0]

    state = {
        "forks": 0, "mounts": 0, "next_fd": 3, "fds": {}, "written": {},
        "mmap_cursor": MMAP_CURSOR_START, "exit_code": None, "error": None,
    }

    def handle_intr(uc: Uc, intno: int, _ud) -> None:
        if intno != 2:
            state["error"] = f"intno={intno}"; uc.emu_stop(); return
        nr = uc.reg_read(UC_ARM_REG_R7)
        a0, a1, a2, _a3, _a4, _a5 = (uc.reg_read(r) for r in (
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5
        ))
        try:
            if nr in (11, 26):
                raise AssertionError(f"FORBIDDEN syscall {nr}")
            elif nr == 199: uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 2: state["forks"] += 1; uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 66: uc.reg_write(UC_ARM_REG_R0, 1234)
            elif nr == 114: uc.reg_write(UC_ARM_REG_R0, a0)
            elif nr == 6: state["fds"].pop(a0, None); uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 63:
                if a0 in state["fds"]: state["fds"][a1] = state["fds"][a0]
                uc.reg_write(UC_ARM_REG_R0, a1)
            elif nr == 39:
                assert read_cstr(uc, a0) == "/tmp_bt/gyro"
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 21:
                state["mounts"] += 1; uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 5:
                path = read_cstr(uc, a0)
                is_write = ((a1 & O_ACCMODE) in (O_WRONLY, O_RDWR)) or bool(a1 & (O_CREAT | O_TRUNC))
                for bad in ("/dev/mem", "/setting", "/etc", "/mnt"):
                    assert not path.startswith(bad), f"FORBIDDEN path {path!r}"
                if path == "/dev/null":
                    fd = 0 if 0 not in state["fds"] else 1
                    state["fds"][fd] = {"kind": "null"}; uc.reg_write(UC_ARM_REG_R0, fd)
                elif is_write:
                    assert path.startswith("/tmp_bt/gyro/"), f"FORBIDDEN write {path!r}"
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["written"][path] = bytearray()
                    state["fds"][fd] = {"kind": "write", "path": path}; uc.reg_write(UC_ARM_REG_R0, fd)
                elif path in ro_files:
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["fds"][fd] = {"kind": "ro", "data": ro_files[path], "pos": 0}; uc.reg_write(UC_ARM_REG_R0, fd)
                else:
                    raise AssertionError(f"Unexpected open {path!r}")
            elif nr == 3:
                info = state["fds"][a0]
                # Simulate short reads (e.g. max 5000 B per read) to verify read loop!
                chunk = info["data"][info["pos"] : info["pos"] + min(a2, 5000)]
                if chunk: uc.mem_write(a1, chunk); info["pos"] += len(chunk)
                uc.reg_write(UC_ARM_REG_R0, len(chunk))
            elif nr == 4:
                info = state["fds"][a0]
                if info["kind"] == "write":
                    state["written"][info["path"]].extend(bytes(uc.mem_read(a1, a2)))
                uc.reg_write(UC_ARM_REG_R0, a2)
            elif nr == 192:
                length = ((a1 + 4095) // 4096) * 4096
                addr = state["mmap_cursor"]; state["mmap_cursor"] += length + 0x1000
                uc.mem_map(addr, length)
                uc.reg_write(UC_ARM_REG_R0, addr)
            elif nr == 91:
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 1:
                state["exit_code"] = a0; uc.emu_stop()
            else:
                raise AssertionError(f"Unexpected syscall {nr}")
        except Exception as exc:
            state["error"] = repr(exc); uc.emu_stop()

    uc.hook_add(UC_HOOK_INTR, handle_intr)
    uc.reg_write(UC_ARM_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
    uc.emu_start(init_fn, SENTINEL_LR)

    assert state["error"] is None, state["error"]
    assert state["exit_code"] == 0 and state["forks"] == 2 and state["mounts"] == 0
    idx_txt = state["written"]["/tmp_bt/gyro/split_idx.txt"].decode("ascii")
    assert idx_txt == "SPLIT_V1\nG_PARTS=4\nG_BYTES=46000\nH_PARTS=2\nH_BYTES=19000\nSPLIT_DONE\n", idx_txt

    # Reassemble and verify byte-exact equality + chunk size limit
    g_out = bytearray()
    for i in range(4):
        raw_p = bytes(state["written"][f"/tmp_bt/gyro/g{i}.p"])
        assert len(raw_p) <= 12296 and raw_p.startswith(MARKER)
        g_out.extend(raw_p[len(MARKER):])
    assert bytes(g_out) == fake_gcsv

    h_out = bytearray()
    for i in range(2):
        raw_p = bytes(state["written"][f"/tmp_bt/gyro/h{i}.p"])
        assert len(raw_p) <= 12296 and raw_p.startswith(MARKER)
        h_out.extend(raw_p[len(MARKER):])
    assert bytes(h_out) == fake_hall

    print("[PASS] split_idx.txt exact (G_PARTS=4, G_BYTES=46000, H_PARTS=2, H_BYTES=19000)")
    print("[PASS] Byte-identical reassembly of 46,000 B gcsv + 19,000 B hall (all chunks <= 12,296 B, short-read safe)")
    print("ALL UNICORN GYRO SPLIT TESTS PASSED!")


if __name__ == "__main__":
    main()
