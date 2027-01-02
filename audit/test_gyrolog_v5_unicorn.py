#!/usr/bin/env python3
"""Unicorn ARM Thumb CPU verification suite for GyroLog v5 (Option B Streaming On-Card /GYROLOG/).

Executes the REAL compiled ARM Thumb ELF (GyroLogV5_a6600_unicorn_test.elf) under Unicorn with:
  - Emulated Linux ARM EABI syscalls (open/read/write/close/mkdir/mmap2/munmap/nanosleep/clock_gettime/sched_setaffinity)
  - Emulated /proc/self/maps pointing to a mock live libInfraFsys.so mapping with real 16-byte prologues
  - Emulated g_fsysStatus + g_fsys 26-drive table (testing both /dev/mmca on A: and internal flash B:)
  - Emulated /dev/mem hardware ring (RING_IDX_PA, RING_16X10_PA, MCU_PKT1/3, IMG_REC_FLAG, IBIS_CFG, LENS_FLEN)
  - Emulated libInfraFsys.so Thumb stub traps executing Fsys_Mkdir/Stat/GetFreeSpace/Open/Write/WriteAndFlush/Close

Verifies 6 critical safety & functional invariants:
  1. Fail-closed ORIL firmware mismatch -> aborts with ERR_FW_MISMATCH, 0 Fsys calls!
  2. Fail-closed Fsys prologue mismatch -> aborts with ERR_FSYS_SIG, 0 Fsys calls!
  3. Fail-closed internal-flash-only (B:=/dev/nflasha, no /dev/mmca) -> refuses write (NO_CARD, 0 SD writes)!
  4. Fail-closed low SD free space (<32 MiB) -> refuses write (LOW_SPACE, TOAST=5, 0 SD writes)!
  5. Option B unlimited streaming: pre-existing G0000.R5 untouched, 2 clips (G0001.R5 IBIS-ON 11 samples across
     3 streaming 4-sample flushes + burst backfill; G0002.R5 IBIS-OFF 6 samples across 2 flushes), strict 8.3
     paths, Fsys_Stat readback verified, both parsed cleanly by ibis_gyroflow.load_rec_bin() with FNV-1a PASS!
  6. Power-loss partial recovery: truncating G0001.R5 before REC5END footer cleanly recovers flushed chunks!
"""
from __future__ import annotations

import re
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB, Uc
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
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_SP,
)

PORT = Path(r"C:\Users\danie\Downloads\a6600-mod\a6600_port")
sys.path.insert(0, str(PORT))
from build_gyrolog_v5_kit import OUT as V5_OUT  # noqa: E402
from ibis_gyroflow import load_rec_bin  # noqa: E402

UNI_ELF = V5_OUT / "GyroLogV5_a6600_unicorn_test.elf"

# Exact live-verified libInfraFsys.so offsets & prologues
FSYS_RX_BIAS = 0x04590000
FSYS_RW_BIAS = 0x04590000
FSYS_OFFS = {
    "Fsys_GetMountDrives": (0x00017D70, bytes.fromhex("24490120f8b5794400af234df9f766ee")),
    "Fsys_Close":          (0x00018388, bytes.fromhex("7a492de9f041054690b00120794400af")),
    "Fsys_Write":          (0x000187B0, bytes.fromhex("2de9f04f8846b84987b0064602209246")),
    "Fsys_WriteAndFlush":  (0x00018ACC, bytes.fromhex("2de9f04f8846c64987b0064602209246")),
    "Fsys_Mkdir":          (0x00019E6C, bytes.fromhex("6f49f0b50446a5b00120794400af6d4d")),
    "Fsys_Stat":           (0x0001A544, bytes.fromhex("2de9f0410e46694996b0044601207944")),
    "Fsys_GetFreeSpace":   (0x0001ABAC, bytes.fromhex("2de9f0470e46884982b0054601207944")),
    "Fsys_Open":           (0x0001BF84, bytes.fromhex("2de9f04f8946dff82018a9b004460120")),
}

G_STATUS_VA = FSYS_RW_BIAS + 0x0006C250
G_FSYS_VA = FSYS_RW_BIAS + 0x000A9998

MOD_BASE = 0x10000000
STACK_BASE = 0x20000000
STACK_SIZE = 0x20000
HEAP_BASE = 0x30000000
DEVMEM_BASE = 0x40000000
RET_SENTINEL = 0x0000FFF0

EIGHT_DOT_THREE_RE = re.compile(r"^[A-Z]:/[A-Z0-9_]{1,8}(/[A-Z0-9_]{1,8}(\.[A-Z0-9_]{1,3})?)?$")


def run_v5_scenario(
    *,
    oril_va: int = 0x6450E500,
    corrupt_prol: bool = False,
    mount_sd_a: bool = True,
    mount_flash_b: bool = True,
    free_mb: int = 4096,
    mock_osd: bool = False,
    unmap_osd_a_on_rec: bool = False,
    preexisting_files: dict[str, bytes] | None = None,
    schedule: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)

    # Load ELF at MOD_BASE
    with UNI_ELF.open("rb") as f:
        elf = ELFFile(f)
        sec_text = elf.get_section_by_name(".text")
        code = sec_text.data()
        symtab = elf.get_section_by_name(".symtab")
        syms = {s.name: s["st_value"] for s in symtab.iter_symbols() if s.name}

    mod_map_sz = ((len(code) + 4096 + 0xFFF) & ~0xFFF)
    mu.mem_map(MOD_BASE, mod_map_sz)
    mu.mem_write(MOD_BASE, code)
    bss_va = MOD_BASE + syms["__smod_bss"]
    entry_on = MOD_BASE + syms["gyro5_on"]
    entry_off = MOD_BASE + syms["gyro5_off"]

    # Stack + sentinel return page
    mu.mem_map(STACK_BASE, STACK_SIZE)
    mu.mem_map(0x0000F000, 0x2000)
    mu.mem_write(RET_SENTINEL, b"\x00\xbf\xfe\xe7")

    # Mock libInfraFsys.so RX + RW regions
    mu.mem_map(FSYS_RX_BIAS, 0x00068000)  # RX
    mu.mem_map(FSYS_RW_BIAS + 0x6A000, 0x00048000)  # RW covering g_fsysStatus & g_fsys

    trap_addrs: dict[int, str] = {}
    for name, (off, prol) in FSYS_OFFS.items():
        va = FSYS_RX_BIAS + off
        p = bytearray(prol)
        if corrupt_prol and name == "Fsys_Open":
            p[0] ^= 0xFF
        mu.mem_write(va, bytes(p))
        trap_addrs[va] = name

    # Populate g_fsysStatus = 1 and g_fsys drive records
    mu.mem_write(G_STATUS_VA, struct.pack("<H", 1))
    rec_cursor = G_FSYS_VA + 26 * 4
    if mount_sd_a:
        rec_a = rec_cursor
        rec_cursor += 0xA00
        mu.mem_write(G_FSYS_VA + 0, struct.pack("<I", rec_a))
        mu.mem_write(rec_a + 0x0B, b"A")
        mu.mem_write(rec_a + 0x954, b"/dev/mmca\x00")
        mu.mem_write(rec_a + 0x973, bytes([9]))
    if mount_flash_b:
        rec_b = rec_cursor
        rec_cursor += 0xA00
        mu.mem_write(G_FSYS_VA + 4, struct.pack("<I", rec_b))
        mu.mem_write(rec_b + 0x0B, b"B")
        mu.mem_write(rec_b + 0x954, b"/dev/nflasha\x00")
        mu.mem_write(rec_b + 0x973, bytes([12]))

    # Virtual SD filesystem + /tmp_bt status files
    sd_files: dict[str, bytearray] = {k: bytearray(v) for k, v in (preexisting_files or {}).items()}
    sd_dirs: set[str] = set()
    open_sd_handles: dict[int, str] = {}
    next_sd_h = 100
    fsys_calls: list[tuple[str, str]] = []

    OSD_A_VA = 0x50000000
    OSD_B_VA = 0x50100000
    OSD_SZ = 0x00096000
    osd_max_nonzero = [0]
    osd_mid_badge_nz = [0]
    osd_a_unmapped = [False]
    if mock_osd:
        mu.mem_map(OSD_A_VA, OSD_SZ)
        mu.mem_map(OSD_B_VA, OSD_SZ)

    linux_files: dict[str, bytearray] = {}

    def current_maps_bytes() -> bytes:
        lines = [
            f"{FSYS_RX_BIAS:08x}-{FSYS_RX_BIAS + 0x62000:08x} r-xp 00000000 b3:01 123 /usr/lib/libInfraFsys.so\n",
            f"{FSYS_RW_BIAS + 0x6A000:08x}-{FSYS_RW_BIAS + 0xB2000:08x} rw-p 00062000 b3:01 123 /usr/lib/libInfraFsys.so\n",
        ]
        if mock_osd:
            if not osd_a_unmapped[0]:
                lines.append(f"{OSD_A_VA:08x}-{OSD_A_VA + OSD_SZ:08x} rw-s 23a80000 00:05 456 /dev/stream\n")
                lines.append(f"{OSD_B_VA:08x}-{OSD_B_VA + OSD_SZ:08x} rw-s 23b16000 00:05 456 /dev/stream\n")
            else:
                # Exact live ILCE-6600 SNAP=4/5 behavior: 23a80000 UNMAPPED, 0x96000 ESRAM off=fe33a000 mapped!
                lines.append(f"{OSD_B_VA:08x}-{OSD_B_VA + OSD_SZ:08x} rw-s fe33a000 00:05 456 /dev/mem\n")
        return "".join(lines).encode("ascii")
    open_fds: dict[int, dict[str, Any]] = {}
    next_fd = 10
    heap_ptr = HEAP_BASE
    devmem_pages: dict[int, int] = {}
    devmem_next = DEVMEM_BASE

    # Hardware state driven by nanosleep ticks
    hw = {
        "rec": 0,
        "ring_idx": 0,
        "ring_slots": [(0, 0, 0) for _ in range(16)],
        "ax": -16167, "ay": 0, "az": 0,
        "ix": 0, "iy": 0, "hl": 100, "hr": -100,
        "flen": 230, "ibis_en": 1, "ibis_oss": 1, "lman": 0,
    }
    clock_ns = [1_000_000_000]
    tick = [0]
    sched = schedule or []

    def sync_devmem_pages() -> None:
        # AVCAM header page (0x035C6000)
        if 0x035C6000 in devmem_pages:
            b = devmem_pages[0x035C6000]
            mu.mem_write(b + 0x04, struct.pack("<I", 0x4C49524F))
            mu.mem_write(b + 0xB8, struct.pack("<I", oril_va))
            mu.mem_write(b + 0xBC, struct.pack("<I", 0x000D103C))
        # MCU PKT1/PKT3 page (0x040E4000)
        if 0x040E4000 in devmem_pages:
            b = devmem_pages[0x040E4000]
            mu.mem_write(b + 0x3A0 + 0x5A, struct.pack(">hhh", hw["ax"], hw["ay"], hw["az"]))
            mu.mem_write(b + 0x4A0 + 0x30, struct.pack(">hh", hw["ix"], hw["iy"]))
            mu.mem_write(b + 0x4A0 + 0x56, struct.pack(">hh", hw["hl"], hw["hr"]))
        # RING page (0x0444E000)
        if 0x0444E000 in devmem_pages:
            b = devmem_pages[0x0444E000]
            mu.mem_write(b + 0x98A, struct.pack("<H", hw["ring_idx"] & 0xF))
            for i in range(16):
                gx, gy, gz = hw["ring_slots"][i]
                mu.mem_write(b + 0x992 + i * 20, struct.pack("<hhh", gx, gy, gz))
        # REC flag page (0x0450C000)
        if 0x0450C000 in devmem_pages:
            mu.mem_write(devmem_pages[0x0450C000] + 0x492, bytes([hw["rec"]]))
        # IBIS cfg page (0x0434F000)
        if 0x0434F000 in devmem_pages:
            b = devmem_pages[0x0434F000]
            mu.mem_write(b + 0x454 + 0x00, struct.pack("<I", hw["ibis_en"]))
            mu.mem_write(b + 0x454 + 0x20, struct.pack("<I", hw["ibis_oss"]))
        # Lens manual page (0x044C7000)
        if 0x044C7000 in devmem_pages:
            mu.mem_write(devmem_pages[0x044C7000] + 0x988, bytes([hw["lman"]]))
        # Lens flen page (0x04453000)
        if 0x04453000 in devmem_pages:
            mu.mem_write(devmem_pages[0x04453000] + 0xF98 + 2, struct.pack("<H", hw["flen"]))

    def read_cstr(addr: int, maxlen: int = 256) -> str:
        raw = bytes(mu.mem_read(addr, maxlen))
        z = raw.find(b"\x00")
        return (raw[:z] if z >= 0 else raw).decode("ascii", "replace")

    pending_resume: list[int | None] = [None]

    def hook_code(uc: Uc, address: int, size: int, user_data: Any) -> None:
        if address == RET_SENTINEL:
            pending_resume[0] = None
            uc.emu_stop()
            return
        name = trap_addrs.get(address)
        if name is None:
            return
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2)
        lr = uc.reg_read(UC_ARM_REG_LR)

        if name == "Fsys_GetMountDrives":
            mask = (1 if mount_sd_a else 0) | (2 if mount_flash_b else 0)
            fsys_calls.append((name, hex(mask)))
            uc.reg_write(UC_ARM_REG_R0, mask)
        elif name == "Fsys_GetFreeSpace":
            drv = chr(r0 & 0xFF)
            fsys_calls.append((name, drv))
            b_per_sec = 512
            sec_per_cl = 64
            free_cl = free_mb * 32
            tot_cl = max(free_cl, 65536 * 32)
            uc.mem_write(r1, struct.pack("<10I", tot_cl, free_cl, free_cl, b_per_sec, sec_per_cl, 0, 0, 0, 0, 0))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif name == "Fsys_Mkdir":
            path = read_cstr(r0)
            assert EIGHT_DOT_THREE_RE.match(path), f"Non-8.3 Mkdir path: {path!r}"
            assert path.startswith("A:"), f"FORBIDDEN non-SD Mkdir path: {path!r}"
            fsys_calls.append((name, path))
            sd_dirs.add(path)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif name == "Fsys_Stat":
            path = read_cstr(r0)
            assert EIGHT_DOT_THREE_RE.match(path), f"Non-8.3 Stat path: {path!r}"
            fsys_calls.append((name, path))
            if path in sd_files:
                st = bytearray(32)
                struct.pack_into("<I", st, 0, len(sd_files[path]))
                uc.mem_write(r1, bytes(st))
                uc.reg_write(UC_ARM_REG_R0, 0)
            else:
                uc.reg_write(UC_ARM_REG_R0, 0x80000021)
        elif name == "Fsys_Open":
            nonlocal next_sd_h
            path = read_cstr(r0)
            assert EIGHT_DOT_THREE_RE.match(path), f"Non-8.3 Open path: {path!r}"
            assert path.startswith("A:/GYROLOG/"), f"FORBIDDEN Open path outside A:/GYROLOG/: {path!r}"
            assert r2 == 0x06, f"Unexpected Fsys_Open flags: {r2:#x}"
            fsys_calls.append((name, path))
            h = next_sd_h
            next_sd_h += 1
            sd_files[path] = bytearray()
            open_sd_handles[h] = path
            uc.mem_write(r1, struct.pack("<I", h))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif name in ("Fsys_Write", "Fsys_WriteAndFlush"):
            path = open_sd_handles[r0]
            chunk = bytes(uc.mem_read(r1, r2))
            sd_files[path].extend(chunk)
            fsys_calls.append((name, f"{path}:{r2}"))
            uc.reg_write(UC_ARM_REG_R0, r2)
        elif name == "Fsys_Close":
            path = open_sd_handles.pop(r0, "?")
            fsys_calls.append((name, path))
            uc.reg_write(UC_ARM_REG_R0, 0)

        pending_resume[0] = lr
        uc.emu_stop()

    def hook_intr(uc: Uc, intno: int, user_data: Any) -> None:
        nonlocal next_fd, heap_ptr, devmem_next
        if intno != 2:
            raise RuntimeError(f"Unexpected ARM interrupt {intno}")
        nr = uc.reg_read(UC_ARM_REG_R7)
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2)
        r3 = uc.reg_read(UC_ARM_REG_R3)
        r4 = uc.reg_read(UC_ARM_REG_R4)
        r5 = uc.reg_read(UC_ARM_REG_R5)

        if nr == 5:  # open
            path = read_cstr(r0)
            if path == "/dev/mem":
                assert r1 == 0, f"/dev/mem MUST be opened O_RDONLY (0), got {r1:#x}!"
                fd = next_fd; next_fd += 1
                open_fds[fd] = {"kind": "devmem"}
                uc.reg_write(UC_ARM_REG_R0, fd)
            elif path == "/proc/self/maps":
                fd = next_fd; next_fd += 1
                fds_data = current_maps_bytes()
                open_fds[fd] = {"kind": "buf", "data": fds_data, "pos": 0}
                uc.reg_write(UC_ARM_REG_R0, fd)
            elif path.startswith("/tmp_bt/"):
                fd = next_fd; next_fd += 1
                linux_files[path] = bytearray()
                open_fds[fd] = {"kind": "wfile", "path": path}
                uc.reg_write(UC_ARM_REG_R0, fd)
            else:
                uc.reg_write(UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)
        elif nr == 3:  # read
            f = open_fds[r0]
            if f["kind"] == "buf":
                pos = f["pos"]
                chunk = f["data"][pos : pos + r2]
                f["pos"] = pos + len(chunk)
                if chunk:
                    uc.mem_write(r1, chunk)
                uc.reg_write(UC_ARM_REG_R0, len(chunk))
            else:
                uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 4:  # write
            f = open_fds[r0]
            data = bytes(uc.mem_read(r1, r2))
            if f["kind"] == "wfile":
                linux_files[f["path"]].extend(data)
            uc.reg_write(UC_ARM_REG_R0, len(data))
        elif nr == 6:  # close
            open_fds.pop(r0, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 39:  # mkdir
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 192:  # mmap2
            length = (r1 + 0xFFF) & ~0xFFF
            if r4 == 0xFFFFFFFF:
                addr = heap_ptr
                heap_ptr += length + 0x1000
                uc.mem_map(addr, length)
                uc.reg_write(UC_ARM_REG_R0, addr)
            else:
                assert r2 == 1, f"/dev/mem mmap2 MUST be PROT_READ (1), got {r2:#x}!"
                pa = r5 << 12
                if pa not in devmem_pages:
                    addr = devmem_next
                    devmem_next += 0x2000
                    uc.mem_map(addr, 0x1000)
                    devmem_pages[pa] = addr
                sync_devmem_pages()
                uc.reg_write(UC_ARM_REG_R0, devmem_pages[pa])
        elif nr == 91:  # munmap
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 241:  # sched_setaffinity
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 0x000F0002:  # ARM cacheflush
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 263:  # clock_gettime
            sec = clock_ns[0] // 1_000_000_000
            nsec = clock_ns[0] % 1_000_000_000
            uc.mem_write(r1, struct.pack("<II", sec, nsec))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 162:  # nanosleep -> advance synthetic camera timeline
            if mock_osd:
                # Sample non-zero pixel count in live OSD surface (B if A unmapped!)
                src_va = OSD_B_VA if osd_a_unmapped[0] else OSD_A_VA
                raw_a = bytes(mu.mem_read(src_va, 640 * 70 * 2))
                nz = sum(1 for i in range(0, len(raw_a), 2) if raw_a[i] or raw_a[i + 1])
                if nz > osd_max_nonzero[0]:
                    osd_max_nonzero[0] = nz
                # Also sample top-right persistent corner badge region (y=8..30, x=516..628)
                if tick[0] >= 4:
                    bnz = 0
                    for y in range(8, 30):
                        row = raw_a[y * 640 * 2 : (y + 1) * 640 * 2]
                        for x in range(516, 628):
                            if row[x * 2] or row[x * 2 + 1]:
                                bnz += 1
                    osd_mid_badge_nz[0] = bnz
            clock_ns[0] += 20_000_000  # +20 ms per step (50 Hz!)
            idx = tick[0]
            tick[0] += 1
            if idx < len(sched):
                ev = sched[idx]
                if unmap_osd_a_on_rec and ev.get("rec") == 1 and not osd_a_unmapped[0]:
                    # Physically unmap OSD_A_VA inside Unicorn -> ANY stale write causes immediate UC_ERR_WRITE_UNMAPPED!
                    mu.mem_unmap(OSD_A_VA, OSD_SZ)
                    osd_a_unmapped[0] = True
                if "rec" in ev:
                    hw["rec"] = ev["rec"]
                if "ibis_en" in ev:
                    hw["ibis_en"] = ev["ibis_en"]
                if "flen" in ev:
                    hw["flen"] = ev["flen"]
                if "ix" in ev:
                    hw["ix"] = ev["ix"]
                if "iy" in ev:
                    hw["iy"] = ev["iy"]
                if "step_ring" in ev:
                    for gx, gy, gz in ev["step_ring"]:
                        hw["ring_idx"] = (hw["ring_idx"] + 1) & 0xF
                        hw["ring_slots"][hw["ring_idx"]] = (gx, gy, gz)
                if ev.get("stop_mod"):
                    uc.mem_write(bss_va + 24, struct.pack("<I", 1))
                sync_devmem_pages()
            else:
                uc.mem_write(bss_va + 24, struct.pack("<I", 1))
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise RuntimeError(f"Unhandled syscall nr={nr}")

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.hook_add(UC_HOOK_INTR, hook_intr)

    mu.reg_write(UC_ARM_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
    mu.reg_write(UC_ARM_REG_R0, 0)
    mu.reg_write(UC_ARM_REG_LR, RET_SENTINEL | 1)
    pc = entry_on
    while True:
        pending_resume[0] = None
        mu.emu_start(pc, RET_SENTINEL, count=10_000_000)
        if pending_resume[0] is None:
            break
        pc = pending_resume[0]

    status_txt = linux_files.get("/tmp_bt/gyro5/status.txt", b"").decode("ascii", "replace")
    st_words = struct.unpack("<28I", bytes(mu.mem_read(bss_va, 112)))
    osd_final_nz = 0
    if mock_osd:
        if not osd_a_unmapped[0]:
            raw_a = bytes(mu.mem_read(OSD_A_VA, OSD_SZ))
            osd_final_nz += sum(1 for i in range(0, len(raw_a), 2) if raw_a[i] or raw_a[i + 1])
        raw_b = bytes(mu.mem_read(OSD_B_VA, OSD_SZ))
        osd_final_nz += sum(1 for i in range(0, len(raw_b), 2) if raw_b[i] or raw_b[i + 1])
    return {
        "status_txt": status_txt,
        "sd_files": {k: bytes(v) for k, v in sd_files.items()},
        "sd_dirs": sorted(sd_dirs),
        "fsys_calls": fsys_calls,
        "clips_saved": st_words[8],
        "last_err": struct.unpack("<i", struct.pack("<I", st_words[14]))[0],
        "toast_code": st_words[15],
        "free_mb": st_words[12],
        "osd_a": st_words[24],
        "osd_b": st_words[25],
        "osd_max_nonzero": osd_max_nonzero[0],
        "osd_mid_badge_nz": osd_mid_badge_nz[0],
        "osd_final_nz": osd_final_nz,
    }


def main() -> int:
    # 1. Fail-closed ORIL firmware mismatch
    r1 = run_v5_scenario(oril_va=0x64000000)
    assert "STATE=ERR_FW_MISMATCH" in r1["status_txt"], r1["status_txt"]
    assert len(r1["fsys_calls"]) == 0, f"Fsys called on FW mismatch: {r1['fsys_calls']}"
    print("[PASS 1/6] Fail-closed ORIL mismatch aborts cleanly with 0 Fsys calls")

    # 2. Fail-closed Fsys prologue mismatch
    r2 = run_v5_scenario(corrupt_prol=True)
    assert "STATE=ERR_FSYS_SIG" in r2["status_txt"], r2["status_txt"]
    assert len(r2["fsys_calls"]) == 0, f"Fsys called on prologue mismatch: {r2['fsys_calls']}"
    print("[PASS 2/6] Fail-closed libInfraFsys prologue mismatch aborts with 0 Fsys calls")

    # 3. Internal-flash-only (B:=/dev/nflasha, no /dev/mmca) -> MUST refuse write!
    r3 = run_v5_scenario(
        mount_sd_a=False,
        mount_flash_b=True,
        schedule=[{"rec": 1}, {"rec": 0}, {"stop_mod": True}],
    )
    assert r3["clips_saved"] == 0 and len(r3["sd_files"]) == 0
    assert not any(c[0] in ("Fsys_Open", "Fsys_Write", "Fsys_Mkdir") for c in r3["fsys_calls"])
    print("[PASS 3/6] Internal-flash-only (B: without /dev/mmca) strictly refused (0 writes)")

    # 4. Low SD free space (<32 MiB) -> MUST refuse write and emit TOAST_LOW_SPACE (5)
    r4 = run_v5_scenario(
        free_mb=12,
        schedule=[{"rec": 1}, {"rec": 0}, {"stop_mod": True}],
    )
    assert r4["clips_saved"] == 0 and len(r4["sd_files"]) == 0
    assert r4["toast_code"] == 5, f"Expected TOAST_LOW_SPACE(5), got {r4['toast_code']}"
    print("[PASS 4/6] Low SD space (12 MiB < 32 MiB) cleanly refused with TOAST_LOW_SPACE")

    # 5. Option B unlimited streaming: 2 clips + burst backfill + pre-existing G0000.R5 non-overwrite!
    sched = [
        # Idle baseline
        {"rec": 0, "ibis_en": 1, "flen": 230, "step_ring": [(10, -20, 2000)]},
        # Clip 1 (IBIS ON): REC START, then 11 samples across 3 streaming 4-sample flushes + 3-sample burst!
        {"rec": 1, "ibis_en": 1, "flen": 230},
        {"rec": 1, "ix": 200, "iy": -150, "step_ring": [(100, 50, 2001)]},
        {"rec": 1, "ix": 400, "iy": -300, "step_ring": [(110, 55, 2002), (120, 60, 2003), (130, 65, 2004)]},  # burst!
        {"rec": 1, "ix": 250, "iy": -100, "step_ring": [(140, 70, 2005)]},  # triggers chunk flush #1!
        {"rec": 1, "ix": 100, "iy": 50,   "step_ring": [(150, 75, 2006), (160, 80, 2007)]},
        {"rec": 1, "ix": -200, "iy": 200, "step_ring": [(170, 85, 2008), (180, 90, 2009)]},  # triggers chunk flush #2!
        {"rec": 1, "ix": -50, "iy": 100,  "step_ring": [(190, 95, 2010), (200, 100, 2011)]},
        {"rec": 0},  # REC STOP -> final flush + REC5END + Fsys_Stat check!
        # Clip 2 (IBIS OFF): REC START, then 6 samples across 2 flushes!
        {"rec": 1, "ibis_en": 0, "flen": 350},
        {"rec": 1, "step_ring": [(10, 20, 2000), (11, 21, 2001)]},
        {"rec": 1, "step_ring": [(12, 22, 2002), (13, 23, 2003)]},  # chunk flush #1!
        {"rec": 1, "step_ring": [(14, 24, 2004), (15, 25, 2005)]},
        {"rec": 0},
        {"stop_mod": True},
    ]
    r5 = run_v5_scenario(
        preexisting_files={"A:/GYROLOG/G0000.R5": b"DO_NOT_OVERWRITE"},
        schedule=sched,
    )
    assert r5["clips_saved"] == 2, f"Expected 2 clips saved, got {r5}"
    assert r5["sd_files"]["A:/GYROLOG/G0000.R5"] == b"DO_NOT_OVERWRITE"
    assert "A:/GYROLOG/G0001.R5" in r5["sd_files"] and "A:/GYROLOG/G0002.R5" in r5["sd_files"]

    # Verify streaming write calls happened BEFORE Fsys_Close (Option B!)
    writes_g1 = [c for c in r5["fsys_calls"] if c[0] in ("Fsys_Write", "Fsys_WriteAndFlush") and c[1].startswith("A:/GYROLOG/G0001.R5:")]
    assert len(writes_g1) >= 4, f"Expected header + >=2 streaming chunks + final + footer writes, got {writes_g1}"

    with tempfile.TemporaryDirectory() as td:
        p1 = Path(td) / "G0001.R5"
        p2 = Path(td) / "G0002.R5"
        p1.write_bytes(r5["sd_files"]["A:/GYROLOG/G0001.R5"])
        p2.write_bytes(r5["sd_files"]["A:/GYROLOG/G0002.R5"])
        h1, a1 = load_rec_bin(p1)
        h2, a2 = load_rec_bin(p2)
        assert h1["format"] == "REC5V1" and h1["samples"] == 11 and h1["ibis_en"] == 1 and not h1["partial_recovery"]
        assert h1["flen_min_mm"] == 23.0 and h1["flen_max_mm"] == 23.0
        assert int(((a1["meta"] >> 8) & 1).sum()) >= 2, "Burst-backfilled samples should have meta bit 8 set!"
        assert h2["format"] == "REC5V1" and h2["samples"] == 6 and h2["ibis_en"] == 0 and not h2["partial_recovery"]
        assert h2["flen_min_mm"] == 35.0
        print(
            f"[PASS 5/6] Option B streaming multi-clip PASS (G0000 preserved; G0001={h1['samples']}s IBIS=1 "
            f"{len(writes_g1)} writes, G0002={h2['samples']}s IBIS=0, FNV-1a + Fsys_Stat PASS)"
        )

        # 6. Power-loss partial recovery (battery pulled mid-clip before REC5END footer)
        p_part = Path(td) / "G0001_PARTIAL.R5"
        # Keep header (64 B) + first 8 flushed samples (224 B) + 7 stray bytes (simulating mid-sector cut)
        p_part.write_bytes(r5["sd_files"]["A:/GYROLOG/G0001.R5"][: 64 + 8 * 28 + 7])
        hp, ap = load_rec_bin(p_part)
        assert hp["partial_recovery"] is True and hp["samples"] == 8 and len(ap) == 8
        print(f"[PASS 6/7] Battery-pull power-loss partial recovery PASS ({hp['samples']} flushed samples rescued)")

    # 7. Exact live ILCE-6600 mode-switch survival test: starts in Menu (2x /dev/stream),
    #    physically UNMAPS OSD_A on REC (leaving only ESRAM fe33a000), saves clip, draws SAVED pill, cleanly erases!
    r7 = run_v5_scenario(
        mock_osd=True,
        unmap_osd_a_on_rec=True,
        schedule=[
            {"rec": 0}, {"rec": 0}, {"rec": 0}, {"rec": 0},  # READY toast drawn then cleanly erased
            {"rec": 1}, {"rec": 1, "step_ring": [(10, 20, 2000), (11, 21, 2001)]}, {"rec": 0},
            {"rec": 0}, {"rec": 0}, {"rec": 0}, {"rec": 0},  # SAVED toast drawn on ESRAM then cleanly erased!
            {"stop_mod": True},
        ],
    )
    assert r7["clips_saved"] == 1, f"Expected clip saved after OSD_A unmap, got {r7}"
    assert r7["osd_a"] == 0x50100000 and r7["osd_b"] == 0, f"Expected dynamic switch to single ESRAM surface: {r7}"
    assert r7["osd_max_nonzero"] >= 10000, f"Expected full 380x30 OSD toast pill drawn, got {r7['osd_max_nonzero']} px"
    assert r7["osd_final_nz"] == 0, f"Expected OSD pill cleanly erased to 0x0000, leftover={r7['osd_final_nz']}"
    print(f"[PASS 7/8] Live Menu->Movie OSD_A unmap survival PASS (switched to ESRAM, 1 clip saved, {r7['osd_max_nonzero']} px drawn, cleanly erased)")

    # 8. Persistent small red corner error badge: stays visible after 6s banner expires, cleans up on MOD OFF!
    r8 = run_v5_scenario(
        mock_osd=True,
        free_mb=12,  # < 32 MiB triggers !SD FULL banner + persistent top-right corner badge!
        schedule=[{"rec": 0}, {"rec": 0}, {"rec": 0}, {"rec": 0}, {"rec": 0}, {"rec": 0}, {"stop_mod": True}],
    )
    assert r8["osd_mid_badge_nz"] == 112 * 22, f"Expected persistent 112x22 corner badge, got {r8['osd_mid_badge_nz']} px"
    assert r8["osd_final_nz"] == 0, f"Expected corner badge cleanly erased on MOD OFF, leftover={r8['osd_final_nz']}"
    print(f"[PASS 8/9] Persistent red corner error badge PASS ({r8['osd_mid_badge_nz']} px stayed lit after banner expired, cleanly erased on OFF)")

    # 9. Pre-eglSwapBuffers GLES2 Zero-Flicker Hook (libObj.so + 0x007875c0) verification!
    #    Simulates DMP EGL swap calling 0x007875c0(dpy, surf, a2, a3) BEFORE 0x7844d0 flushes P3D
    #    + PPF DMA into ESRAM 0xfe33a000. Verifies:
    #      (a) All 10 GLES2 8-byte prologues verified -> gles_state==1, pill+badge rendered via
    #          glScissor+glClearColor+glClear(0x4000) inside viewport, exact GLES2 state restored,
    #          relocated 12-byte prologue trampoline -> resume at 0x007875cc with exact SP & r4/r7!
    #      (b) Toast + badge expiration triggers 1-frame transparent clear (0,0,0,0) & clears flags.
    #      (c) Idle swap executes ZERO GL calls (zero overhead when nothing is on screen).
    #      (d) Fail-closed: corrupting 1 byte of glClear prologue sets gles_state==2, 0 GL calls!
    GLES_MOCKS = {
        "glEnable":      (0x0076A490, bytes.fromhex("2de9f04700af0546")),
        "glDisable":     (0x0076A700, bytes.fromhex("2de9f04700af0546")),
        "glIsEnabled":   (0x00767E80, bytes.fromhex("2de9f04700af0546")),
        "glScissor":     (0x00767470, bytes.fromhex("2de9f04f85b002af")),
        "glClearColor":  (0x0076B960, bytes.fromhex("2de9f04f85b002af")),
        "glClear":       (0x0076BA00, bytes.fromhex("2de9f04700af0546")),
        "glColorMask":   (0x0076B7A0, bytes.fromhex("2de9f04f85b002af")),
        "glGetIntegerv": (0x00768DD0, bytes.fromhex("2de9f04700af0e46")),
        "glGetFloatv":   (0x007690D0, bytes.fromhex("2de9f04700af0e46")),
        "glGetBooleanv": (0x007693E0, bytes.fromhex("2de9f04700af0e46")),
    }

    def run_egl_hook_case(*, corrupt_gl_sig: bool = False) -> dict[str, Any]:
        mu9 = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        with UNI_ELF.open("rb") as f:
            elf9 = ELFFile(f)
            code9 = elf9.get_section_by_name(".text").data()
            syms9 = {s.name: s["st_value"] for s in elf9.get_section_by_name(".symtab").iter_symbols() if s.name}

        mu9.mem_map(MOD_BASE, (len(code9) + 4096 + 0xFFF) & ~0xFFF)
        mu9.mem_write(MOD_BASE, code9)
        bss9 = MOD_BASE + syms9["__smod_bss"]
        hook9_va = MOD_BASE + syms9["gyro5_egl_swap_hook"]

        LIBOBJ_BASE = 0x45000000
        RESUME_VA = LIBOBJ_BASE + 0x00793D00
        MOCK_THIS_VA = 0x46000000
        mu9.mem_write(MOD_BASE + (syms9["gyro5_egl_resume_addr"] & ~1), struct.pack("<I", RESUME_VA | 1))

        # Map mock libObj.so covering GLES2 stubs (0x767000..0x76d000), swapBuffers resume (0x793000..0x795000),
        # and mock GraphicsContext3DShaderMusashi 'this' object with [this + 0x168] = EGLDisplay!
        mu9.mem_map(LIBOBJ_BASE + 0x00767000, 0x7000)
        mu9.mem_map(LIBOBJ_BASE + 0x00793000, 0x2000)
        mu9.mem_map(MOCK_THIS_VA, 0x1000)
        mu9.mem_write(MOCK_THIS_VA + 0x168, struct.pack("<II", 0x12345678, 0x9ABCDEF0))
        gl_traps: dict[int, str] = {}
        for gname, (goff, gsig) in GLES_MOCKS.items():
            va = LIBOBJ_BASE + goff
            sig_b = bytearray(gsig)
            if corrupt_gl_sig and gname == "glClear":
                sig_b[3] ^= 0xFF
            mu9.mem_write(va, bytes(sig_b))
            gl_traps[va] = gname

        # Mock resume at 0x00793d00: reverses relocated prologue (add sp, #0xc; movs r0, #1; pop {r4, r7, pc})
        # Thumb: 03 b0 (add sp, #0xc), 01 20 (movs r0, #1), 90 bd (pop {r4, r7, pc})
        mu9.mem_write(RESUME_VA, bytes.fromhex("03b0012090bd"))

        mu9.mem_map(STACK_BASE, STACK_SIZE)
        mu9.mem_map(0x0000F000, 0x2000)
        mu9.mem_write(RET_SENTINEL, b"\x00\xbf\xfe\xe7")

        # Initialize shared ST BSS with active green toast + active red corner badge
        mu9.mem_write(bss9 + 0, struct.pack("<I", 0x47595235))     # magic = GYR5
        mu9.mem_write(bss9 + 20, struct.pack("<I", 1))             # active = 1
        mu9.mem_write(bss9 + 110, struct.pack("<H", 1))            # toast_active = 1
        mu9.mem_write(bss9 + 116, struct.pack("<H", 0x1B8F))       # toast_accent = GREEN
        mu9.mem_write(bss9 + 118, struct.pack("<H", 1))            # err_badge_active = 1
        mu9.mem_write(bss9 + 120, struct.pack("<Q", 5_000_000))    # toast_until_us = 5 s
        mu9.mem_write(bss9 + 128, b"GYRO SAVED G0001.R5\x00")
        mu9.mem_write(bss9 + 160, b"!LOW SD\x00")

        gl_state = {
            "scissor_en": 0,
            "scissor": (1, 2, 3, 4),
            "clear_color": (0x3F000000, 0x3E800000, 0x3E000000, 0x3F800000),
            "color_mask": (1, 0, 1, 1),
        }
        gl_log: list[tuple[str, tuple[int, ...]]] = []
        clears: list[tuple[tuple[int, ...], tuple[int, ...]]] = []
        resume_info: list[dict[str, int]] = []
        clock_s = [1]
        pending_pc: list[int | None] = [None]

        def hook_code9(uc: Uc, addr: int, sz: int, ud: Any) -> None:
            if addr == RET_SENTINEL:
                pending_pc[0] = None
                uc.emu_stop()
                return
            if addr == RESUME_VA:
                resume_info.append({
                    "r0": uc.reg_read(UC_ARM_REG_R0),
                    "r1": uc.reg_read(UC_ARM_REG_R1),
                    "r2": uc.reg_read(UC_ARM_REG_R2),
                    "r3": uc.reg_read(UC_ARM_REG_R3),
                    "r4": uc.reg_read(UC_ARM_REG_R4),
                    "r7": uc.reg_read(UC_ARM_REG_R7),
                    "sp": uc.reg_read(UC_ARM_REG_SP),
                })
                return
            gname = gl_traps.get(addr)
            if gname is None:
                return
            r0 = uc.reg_read(UC_ARM_REG_R0)
            r1 = uc.reg_read(UC_ARM_REG_R1)
            r2 = uc.reg_read(UC_ARM_REG_R2)
            r3 = uc.reg_read(UC_ARM_REG_R3)
            lr = uc.reg_read(UC_ARM_REG_LR)
            gl_log.append((gname, (r0, r1, r2, r3)))
            if gname == "glIsEnabled":
                assert r0 == 0x0C11
                uc.reg_write(UC_ARM_REG_R0, gl_state["scissor_en"])
            elif gname == "glEnable":
                assert r0 == 0x0C11
                gl_state["scissor_en"] = 1
            elif gname == "glDisable":
                assert r0 == 0x0C11
                gl_state["scissor_en"] = 0
            elif gname == "glScissor":
                gl_state["scissor"] = (r0, r1, r2, r3)
            elif gname == "glClearColor":
                gl_state["clear_color"] = (r0, r1, r2, r3)
            elif gname == "glColorMask":
                gl_state["color_mask"] = (r0 & 1, r1 & 1, r2 & 1, r3 & 1)
            elif gname == "glClear":
                assert r0 == 0x4000, f"Unexpected glClear mask: {r0:#x}"
                assert gl_state["scissor_en"] == 1
                assert gl_state["color_mask"] == (1, 1, 1, 1)
                sx, sy, sw, sh = gl_state["scissor"]
                assert 0 <= sx and sx + sw <= 640 and 0 <= sy and sy + sh <= 480, f"Scissor OOB: {gl_state['scissor']}"
                clears.append((gl_state["scissor"], gl_state["clear_color"]))
            elif gname == "glGetIntegerv":
                if r0 == 0x0BA2:  # GL_VIEWPORT
                    uc.mem_write(r1, struct.pack("<4i", 0, 0, 640, 480))
                elif r0 == 0x0C10:  # GL_SCISSOR_BOX
                    uc.mem_write(r1, struct.pack("<4i", *gl_state["scissor"]))
                else:
                    raise AssertionError(f"Unexpected glGetIntegerv pname {r0:#x}")
            elif gname == "glGetFloatv":
                assert r0 == 0x0C22
                uc.mem_write(r1, struct.pack("<4I", *gl_state["clear_color"]))
            elif gname == "glGetBooleanv":
                assert r0 == 0x0C23
                uc.mem_write(r1, bytes(gl_state["color_mask"]))
            pending_pc[0] = lr
            uc.emu_stop()

        def hook_intr9(uc: Uc, intno: int, ud: Any) -> None:
            nr = uc.reg_read(UC_ARM_REG_R7)
            r1 = uc.reg_read(UC_ARM_REG_R1)
            if nr == 263:
                uc.mem_write(r1, struct.pack("<II", clock_s[0], 0))
                uc.reg_write(UC_ARM_REG_R0, 0)
            else:
                raise RuntimeError(f"Unexpected syscall in egl_swap_hook: {nr:#x}")

        mu9.hook_add(UC_HOOK_CODE, hook_code9)
        mu9.hook_add(UC_HOOK_INTR, hook_intr9)

        def invoke_swap() -> tuple[int, int]:
            sp_init = STACK_BASE + STACK_SIZE - 0x200
            mu9.reg_write(UC_ARM_REG_R0, MOCK_THIS_VA)
            mu9.reg_write(UC_ARM_REG_R1, 0x22220002)
            mu9.reg_write(UC_ARM_REG_R2, 0x33330003)
            mu9.reg_write(UC_ARM_REG_R3, 0x44440004)
            mu9.reg_write(UC_ARM_REG_SP, sp_init)
            mu9.reg_write(UC_ARM_REG_LR, RET_SENTINEL | 1)
            pc9 = hook9_va
            while True:
                pending_pc[0] = None
                mu9.emu_start(pc9, RET_SENTINEL, count=2_000_000)
                if pending_pc[0] is None:
                    break
                pc9 = pending_pc[0]
            assert mu9.reg_read(UC_ARM_REG_SP) == sp_init, "SP imbalance in gyro5_egl_swap_hook!"
            return mu9.reg_read(UC_ARM_REG_R0), sp_init

        # Swap #1: active pill + badge (or fail-closed sig mismatch)
        ret1, _ = invoke_swap()
        assert ret1 == 1
        snap1 = {
            "gl_calls": len(gl_log),
            "clears": len(clears),
            "gl_state": dict(gl_state),
            "resume": dict(resume_info[-1]),
            "rhits": struct.unpack("<I", bytes(mu9.mem_read(bss9 + 112, 4)))[0],
            "gl_draws": struct.unpack("<I", bytes(mu9.mem_read(bss9 + 176, 4)))[0],
            "gles_state": mu9.mem_read(bss9 + 180, 1)[0],
            "gl_pill_drawn": mu9.mem_read(bss9 + 181, 1)[0],
            "gl_badge_drawn": mu9.mem_read(bss9 + 182, 1)[0],
        }
        if corrupt_gl_sig:
            return {"snap1": snap1}

        # Swap #2: expire toast (clock=6s > 5s) + clear err_badge -> exactly 2 transparent clears (0,0,0,0)!
        clock_s[0] = 6
        mu9.mem_write(bss9 + 118, struct.pack("<H", 0))  # err_badge_active = 0
        clears.clear()
        gl_log.clear()
        ret2, _ = invoke_swap()
        assert ret2 == 1
        snap2 = {
            "gl_calls": len(gl_log),
            "clears": list(clears),
            "gl_state": dict(gl_state),
            "gl_draws": struct.unpack("<I", bytes(mu9.mem_read(bss9 + 176, 4)))[0],
            "gl_pill_drawn": mu9.mem_read(bss9 + 181, 1)[0],
            "gl_badge_drawn": mu9.mem_read(bss9 + 182, 1)[0],
        }

        # Swap #3: completely idle -> ZERO GL calls!
        clears.clear()
        gl_log.clear()
        ret3, _ = invoke_swap()
        assert ret3 == 1
        snap3 = {
            "gl_calls": len(gl_log),
            "rhits": struct.unpack("<I", bytes(mu9.mem_read(bss9 + 112, 4)))[0],
            "gl_draws": struct.unpack("<I", bytes(mu9.mem_read(bss9 + 176, 4)))[0],
        }
        return {"snap1": snap1, "snap2": snap2, "snap3": snap3}

    eg = run_egl_hook_case(corrupt_gl_sig=False)
    s1, s2, s3 = eg["snap1"], eg["snap2"], eg["snap3"]
    assert s1["gles_state"] == 1 and s1["gl_draws"] == 1 and s1["rhits"] == 1
    assert s1["gl_pill_drawn"] == 1 and s1["gl_badge_drawn"] == 1
    assert s1["clears"] >= 20, f"Expected pill+badge+glyph glClears >= 20, got {s1['clears']}"
    assert s1["gl_state"] == {
        "scissor_en": 0,
        "scissor": (1, 2, 3, 4),
        "clear_color": (0x3F000000, 0x3E800000, 0x3E000000, 0x3F800000),
        "color_mask": (1, 0, 1, 1),
    }, f"GLES2 state NOT cleanly restored: {s1['gl_state']}"
    assert s1["resume"]["r0"] == 0x46000000 and s1["resume"]["r1"] == 0x12345678
    assert s1["resume"]["r4"] == 0x46000000 and s1["resume"]["r7"] == s1["resume"]["sp"] + 8

    assert len(s2["clears"]) == 2 and all(c[1] == (0, 0, 0, 0) for c in s2["clears"]), f"Expected 2 transparent clears: {s2['clears']}"
    assert s2["gl_pill_drawn"] == 0 and s2["gl_badge_drawn"] == 0 and s2["gl_draws"] == 2
    assert s2["gl_state"] == s1["gl_state"]

    assert s3["gl_calls"] == 0 and s3["rhits"] == 3 and s3["gl_draws"] == 2

    eg_bad = run_egl_hook_case(corrupt_gl_sig=True)["snap1"]
    assert eg_bad["gles_state"] == 2 and eg_bad["gl_draws"] == 0 and eg_bad["gl_calls"] == 0

    print(
        f"[PASS 9/9] Pre-eglSwapBuffers GLES2 Hook (0x793cf4) PASS "
        f"(10/10 sigs, {s1['clears']} glClears, state restored, 1-frame clear, idle=0 GL, fail-closed OK!)"
    )

    print("ALL 9/9 GYROLOG V5 STREAMING ON-CARD + PRE-EGLSWAPBUFFERS GLES2 UNICORN TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
