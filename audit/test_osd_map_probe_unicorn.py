#!/usr/bin/env python3
"""Unicorn ARM CPU emulator test suite for the 100% read-only ILCE-6600 OSD Map Watcher.

Verifies:
  1. Dynamic im.elf PID discovery via /proc/<pid>/comm (finds PID 149 without hardcoding).
  2. Strictly O_RDONLY + PROT_READ /dev/mem access (refuses any writable open/mmap!).
  3. Captures distinct snapshots across Menu (0x96000) -> Live View (0x81000) -> Movie REC (rec=1)
     and skips duplicate identical ticks cleanly.
  4. Exits cleanly with STATE=OK_DONE + PROBE_DONE on stop.flag, report strictly <= 11 KiB.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path
from typing import Any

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

PORT = Path(r"C:\Users\danie\Downloads\a6600-mod\a6600_port")
UNI_SO = PORT / "build" / "osd_probe" / "libJit_osd_probe_a6600_unicorn_test.so"

BASE = 0x10000000
STACK = 0x20000000
HEAP = 0x30000000
DEVMEM = 0x40000000
RET = 0x0000FFF0


def run_probe_unicorn() -> str:
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    with UNI_SO.open("rb") as f:
        elf = ELFFile(f)
        max_end = 0
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                max_end = max(max_end, seg["p_vaddr"] + seg["p_memsz"])
        map_sz = (max_end + 0xFFF) & ~0xFFF
        mu.mem_map(BASE, map_sz)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                mu.mem_write(BASE + seg["p_vaddr"], seg.data())
        dynsym = elf.get_section_by_name(".dynsym")
        entry = None
        for s in dynsym.iter_symbols():
            if s.name == "osd_probe_entry":
                entry = BASE + s["st_value"]
                break
        assert entry is not None

    mu.mem_map(STACK, 0x20000)
    mu.mem_map(0x0000F000, 0x2000)
    mu.mem_write(RET, b"\xfe\xff\xff\xea")

    maps_phases = [
        # Phase 0: Menu (640x480 0x96000)
        "05d18000-06f00000 r-xp 00000000 b3:01 10 /usr/lib/libObj.so\n"
        "51000000-51096000 rw-s 23a80000 00:05 99 /dev/stream\n"
        "51100000-51196000 rw-s 23b16000 00:05 99 /dev/stream\n",
        # Phase 1: Same Menu (should NOT emit duplicate SNAP!)
        "05d18000-06f00000 r-xp 00000000 b3:01 10 /usr/lib/libObj.so\n"
        "51000000-51096000 rw-s 23a80000 00:05 99 /dev/stream\n"
        "51100000-51196000 rw-s 23b16000 00:05 99 /dev/stream\n",
        # Phase 2: Live View (0x81000)
        "05d18000-06f00000 r-xp 00000000 b3:01 10 /usr/lib/libObj.so\n"
        "52000000-52081000 rw-s 23c30000 00:05 99 /dev/stream\n"
        "52100000-52181000 rw-s 23cb0000 00:05 99 /dev/stream\n",
        # Phase 3: Movie REC active (rec=1, same 0x81000 -> MUST emit SNAP because REC changed!)
        "05d18000-06f00000 r-xp 00000000 b3:01 10 /usr/lib/libObj.so\n"
        "52000000-52081000 rw-s 23c30000 00:05 99 /dev/stream\n"
        "52100000-52181000 rw-s 23cb0000 00:05 99 /dev/stream\n",
    ]
    rec_phases = [0, 0, 0, 1]
    tick = [0]
    clock_ns = [1_000_000_000]
    stop_flag = [False]
    files: dict[str, bytearray] = {}
    fds: dict[int, dict[str, Any]] = {}
    next_fd = [10]
    heap_p = [HEAP]
    dm_pages: dict[int, int] = {}
    dm_next = [DEVMEM]

    def rstr(addr: int) -> str:
        raw = bytes(mu.mem_read(addr, 256))
        z = raw.find(b"\x00")
        return (raw[:z] if z >= 0 else raw).decode("ascii", "replace")

    def sync_dm() -> None:
        if 0x035C6000 in dm_pages:
            b = dm_pages[0x035C6000]
            mu.mem_write(b + 0x04, struct.pack("<I", 0x4C49524F))
            mu.mem_write(b + 0xB8, struct.pack("<I", 0x6450E500))
            mu.mem_write(b + 0xBC, struct.pack("<I", 0x000D103C))
        if 0x0450C000 in dm_pages:
            idx = min(tick[0], len(rec_phases) - 1)
            mu.mem_write(dm_pages[0x0450C000] + 0x492, bytes([rec_phases[idx]]))

    def hook_intr(uc: Uc, intno: int, user_data: Any) -> None:
        nr = uc.reg_read(UC_ARM_REG_R7)
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2)
        r4 = uc.reg_read(UC_ARM_REG_R4)
        r5 = uc.reg_read(UC_ARM_REG_R5)

        if nr == 5:  # open
            path = rstr(r0)
            if path == "/proc/mounts":
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = {"k": "r", "d": b"tmpfs /tmp_bt tmpfs rw 0 0\n", "p": 0}
                uc.reg_write(UC_ARM_REG_R0, fd)
            elif path == "/proc/149/comm":
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = {"k": "r", "d": b"im.elf\n", "p": 0}
                uc.reg_write(UC_ARM_REG_R0, fd)
            elif path == "/proc/149/maps":
                idx = min(tick[0], len(maps_phases) - 1)
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = {"k": "r", "d": maps_phases[idx].encode("ascii"), "p": 0}
                uc.reg_write(UC_ARM_REG_R0, fd)
            elif path == "/dev/mem":
                assert r1 == 0, f"/dev/mem MUST be O_RDONLY (0), got {r1:#x}!"
                fd = next_fd[0]; next_fd[0] += 1
                fds[fd] = {"k": "dm"}
                uc.reg_write(UC_ARM_REG_R0, fd)
            elif path == "/tmp_bt/osd_probe/stop.flag":
                if stop_flag[0]:
                    fd = next_fd[0]; next_fd[0] += 1
                    fds[fd] = {"k": "r", "d": b"1\n", "p": 0}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                else:
                    uc.reg_write(UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)
            elif path.startswith("/tmp_bt/osd_probe/"):
                fd = next_fd[0]; next_fd[0] += 1
                files[path] = bytearray()
                fds[fd] = {"k": "w", "path": path}
                uc.reg_write(UC_ARM_REG_R0, fd)
            else:
                uc.reg_write(UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)
        elif nr == 3:  # read
            f = fds[r0]
            chunk = f["d"][f["p"] : f["p"] + r2]
            f["p"] += len(chunk)
            if chunk:
                uc.mem_write(r1, chunk)
            uc.reg_write(UC_ARM_REG_R0, len(chunk))
        elif nr == 4:  # write
            f = fds[r0]
            data = bytes(uc.mem_read(r1, r2))
            files[f["path"]].extend(data)
            uc.reg_write(UC_ARM_REG_R0, len(data))
        elif nr == 6:  # close
            fds.pop(r0, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr in (10, 39, 91):  # unlink, mkdir, munmap
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 192:  # mmap2
            ln = (r1 + 0xFFF) & ~0xFFF
            if r4 == 0xFFFFFFFF:
                addr = heap_p[0]; heap_p[0] += ln + 0x1000
                uc.mem_map(addr, ln)
                uc.reg_write(UC_ARM_REG_R0, addr)
            else:
                assert r2 == 1, f"/dev/mem mmap MUST be PROT_READ (1), got {r2:#x}!"
                pa = r5 << 12
                if pa not in dm_pages:
                    addr = dm_next[0]; dm_next[0] += 0x2000
                    uc.mem_map(addr, 0x1000)
                    dm_pages[pa] = addr
                sync_dm()
                uc.reg_write(UC_ARM_REG_R0, dm_pages[pa])
        elif nr == 263:  # clock_gettime
            uc.mem_write(r1, struct.pack("<II", clock_ns[0] // 1_000_000_000, clock_ns[0] % 1_000_000_000))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 162:  # nanosleep
            clock_ns[0] += 500_000_000
            tick[0] += 1
            if tick[0] >= 4:
                stop_flag[0] = True
            sync_dm()
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise RuntimeError(f"Unhandled syscall {nr}")

    mu.hook_add(UC_HOOK_INTR, hook_intr)
    mu.reg_write(UC_ARM_REG_SP, STACK + 0x1F000)
    mu.reg_write(UC_ARM_REG_LR, RET)
    mu.emu_start(entry, RET, count=5_000_000)
    return files["/tmp_bt/osd_probe/report.txt"].decode("ascii", "replace")


def main() -> int:
    rep = run_probe_unicorn()
    assert rep.startswith("STATE=OK_DONE\n"), rep
    assert "IM_PID=149\n" in rep, rep
    assert "REC_FLAG_OK=1\n" in rep, rep
    assert "TOTAL_SNAPS=3\n" in rep, f"Expected exactly 3 unique snapshots (skipping dup tick), got:\n{rep}"
    assert "sz=00096000" in rep and "sz=00081000" in rep and "REC=1" in rep, rep
    assert "PROBE_DONE\n" in rep and len(rep) <= 11264, rep
    print("[PASS 1/1] 100% Read-Only OSD Map Watcher Unicorn test PASS (IM_PID=149, 3 unique snaps, 0 display writes!)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
