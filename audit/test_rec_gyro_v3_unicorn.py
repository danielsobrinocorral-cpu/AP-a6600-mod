#!/usr/bin/env python3
"""Offline Unicorn strict read-only sandbox test for libJit_rec_gyro_v3_a6600_unicorn_test.so.

Verifies:
  1. Fail-closed ORIL mismatch aborts cleanly without mapping any telemetry pages.
  2. Idle timeout cleanly exits with STATE=TIMEOUT_NO_REC if user never presses REC.
  3. REC-triggered happy path:
       - Waits passively while IMG_REC_FLAG == 0 (collecting pre-REC resting gyro).
       - Triggers automatically when IMG_REC_FLAG flips 0 -> 1 (2 consecutive polls).
       - Drains ALL newly arrived slots from RING_16X10_PA including a simulated 50 ms
         Linux scheduler pause where 3 hardware slots arrive in a single wakeup, interpolating
         smooth strictly-monotonic timestamps with ZERO dropped slots!
       - Stops automatically when IMG_REC_FLAG flips 1 -> 0 (3 consecutive polls).
       - Enforces O_RDONLY /dev/mem, strict PROT_READ mmaps, CPU-3 pinning, full unmap.
  4. Chunked REC3V1 reassembly and make_gyroflow_v3.py conversion (orientation=yxz, zero gaps).
"""
from __future__ import annotations

import math
import shutil
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_INTR, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE, Uc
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
PORT = ROOT / "a6600_port"
if str(PORT) not in sys.path:
    sys.path.insert(0, str(PORT))

from a6600_rec_gyro_v3_launch import MAGIC, _hex_digit, parse_status_kv, reassemble_chunks  # noqa: E402
from make_gyroflow_v3 import convert_rec3_bin  # noqa: E402

TEST_SO = PORT / "build" / "rec_gyro_v3" / "libJit_rec_gyro_v3_a6600_unicorn_test.so"
TEMP_OUT = PORT / "stage" / "rec_gyro_v3" / "test_out"

LOAD_BASE = 0x40000000
STACK_BASE = 0x50000000
STACK_SIZE = 0x00100000
MMAP_CURSOR_START = 0x60000000
SENTINEL_LR = 0x7FFFF000

AVCAM_PA = 0x035C6000
PKT1_PA = 0x040E43A0
PKT3_PA = 0x040E44A0
RING_IDX_PA = 0x0444E98A
RING_16X10_PA = 0x0444E992
IMG_REC_FLAG_PA = 0x0450C492
IBIS_CFG_PA = 0x0434F454
LENS_MANUAL_PA = 0x044C7988
LENS_FLEN_PA = 0x04453F98
TEST_CHUNK_MAX = 128

O_ACCMODE = 3
O_WRONLY = 1
O_CREAT = 0o100
O_TRUNC = 0o1000


def read_cstr(uc: Uc, addr: int) -> str:
    out = bytearray()
    for i in range(512):
        b = uc.mem_read(addr + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("utf-8", "replace")


def run_so(*, mode: str = "happy", oril_va: int = 0x6450E500, oril_sz: int = 0x000D103C) -> dict:
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(LOAD_BASE, 0x00100000)
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.mem_map(SENTINEL_LR & ~0xFFF, 0x1000)
    uc.mem_write(SENTINEL_LR, b"\x00\x00\x00\xea")

    with TEST_SO.open("rb") as f:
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

    phys_pages: dict[int, bytearray] = {}

    def write_phys(pa: int, data: bytes) -> None:
        for i, b in enumerate(data):
            p = pa + i
            pg = p & ~0xFFF
            if pg not in phys_pages:
                phys_pages[pg] = bytearray(4096)
            phys_pages[pg][p & 0xFFF] = b

    write_phys(AVCAM_PA + 0x04, struct.pack("<I", 0x4C49524F))
    write_phys(AVCAM_PA + 0xB8, struct.pack("<I", oril_va))
    write_phys(AVCAM_PA + 0xBC, struct.pack("<I", oril_sz))

    # Static camera flags
    write_phys(IBIS_CFG_PA + 0x00, struct.pack("<I", 1))
    write_phys(IBIS_CFG_PA + 0x20, struct.pack("<I", 1))
    write_phys(LENS_MANUAL_PA, bytes([0]))
    write_phys(PKT1_PA + 0x5A, struct.pack(">hhh", -16100, -100, -1200))
    write_phys(PKT3_PA + 0x30, struct.pack(">hh", 12, -8))
    write_phys(PKT3_PA + 0x56, struct.pack(">hh", 150, -148))

    mounts = b"rootfs / rootfs rw 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=4096k 0 0\n"
    state = {
        "forks": 0, "cpu_mask": None, "devmem_maps": [], "devmem_map_log": [],
        "next_fd": 3, "fds": {}, "written": {}, "mmap_cursor": MMAP_CURSOR_START,
        "sleep_idx": 0, "time_ns": 1_000_000_000, "ridx": 0, "hw_seq": 0,
        "exit_code": None, "error": None,
    }

    def push_hw_slot(gx: int, gy: int, gz: int, flen_mm: int) -> None:
        state["ridx"] = (state["ridx"] + 1) & 0xF
        state["hw_seq"] += 1
        slot_pa = RING_16X10_PA + state["ridx"] * 20
        write_phys(slot_pa, struct.pack("<hhhH", gx, gy, gz, flen_mm))
        write_phys(RING_IDX_PA, struct.pack("<H", state["ridx"]))

    # Initialize slot 0
    write_phys(RING_16X10_PA, struct.pack("<hhhH", 80, 300, 2048, 18))
    write_phys(RING_IDX_PA, struct.pack("<H", 0))
    write_phys(IMG_REC_FLAG_PA, bytes([0]))
    write_phys(LENS_FLEN_PA + 2, struct.pack("<H", 180))

    def sync_maps() -> None:
        for va, pa_base, length in state["devmem_maps"]:
            for off in range(0, length, 4096):
                pg = pa_base + off
                if pg in phys_pages:
                    uc.mem_write(va + off, bytes(phys_pages[pg]))

    def advance_sim() -> None:
        k = state["sleep_idx"]
        state["sleep_idx"] += 1
        if mode == "timeout":
            state["time_ns"] += 500_000_000  # 0.5 s per step -> hits 2 s timeout quickly
            push_hw_slot(80, 300, 2048, 18)
            sync_maps()
            return

        # Happy mode timeline:
        # sleeps 0..3: Standby (IMG_REC=0), 10 ms each, 1 hw slot every 2 sleeps
        # sleeps 4..5: REC starts (IMG_REC=1, debounced on 2nd read)
        # sleeps 6..15: Active REC:
        #   - normal polls: 10 ms, 1 slot every 20 ms
        #   - sleep 10: SIMULATE 60 ms LINUX SCHEDULER PAUSE -> 3 hardware slots arrive at once!
        # sleeps 16..20: REC stops (IMG_REC=0, debounced on 3rd read)
        if k < 4:
            state["time_ns"] += 10_000_000
            write_phys(IMG_REC_FLAG_PA, bytes([0]))
            if k % 2 == 1:
                push_hw_slot(80, 300, 2048, 18)
        elif k < 16:
            write_phys(IMG_REC_FLAG_PA, bytes([1]))
            flen_01 = 180 + max(0, (k - 5)) * 20
            write_phys(LENS_FLEN_PA + 2, struct.pack("<H", flen_01))
            if k == 10:
                # 60 ms Linux hiccup -> 3 distinct hardware gyro slots buffered in RING_16X10_PA!
                state["time_ns"] += 60_000_000
                for j in range(3):
                    seq = state["hw_seq"] + 1
                    push_hw_slot(80 - seq * 40, 300 + seq * 30, 2048 + seq * 20, flen_01 // 10)
            else:
                state["time_ns"] += 20_000_000
                seq = state["hw_seq"] + 1
                push_hw_slot(80 - seq * 40, 300 + seq * 30, 2048 + seq * 20, flen_01 // 10)
        else:
            state["time_ns"] += 10_000_000
            write_phys(IMG_REC_FLAG_PA, bytes([0]))
        sync_maps()

    def handle_intr(uc: Uc, intno: int, _ud) -> None:
        if intno != 2:
            state["error"] = f"intno={intno}"; uc.emu_stop(); return
        nr = uc.reg_read(UC_ARM_REG_R7)
        a0, a1, a2, a3, a4, a5 = (uc.reg_read(r) for r in (
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5
        ))
        try:
            if nr in (11, 26):
                raise AssertionError(f"FORBIDDEN syscall {nr}")
            elif nr == 199:
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 2:
                state["forks"] += 1
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr in (66, 39):
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 63:
                uc.reg_write(UC_ARM_REG_R0, a1)
            elif nr == 241:
                state["cpu_mask"] = struct.unpack("<I", uc.mem_read(a2, 4))[0]
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 5:
                path = read_cstr(uc, a0)
                acc = a1 & O_ACCMODE
                if path.startswith(("/setting", "/etc", "/mnt")):
                    raise AssertionError(f"FORBIDDEN open: {path}")
                if path == "/dev/null":
                    fd = 0 if 0 not in state["fds"] else (1 if 1 not in state["fds"] else state["next_fd"])
                    if fd == state["next_fd"]: state["next_fd"] += 1
                    state["fds"][fd] = {"path": path, "data": b"", "pos": 0}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                elif path == "/proc/mounts":
                    assert acc == 0
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["fds"][fd] = {"path": path, "data": mounts, "pos": 0}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                elif path == "/dev/mem":
                    assert acc == 0, f"/dev/mem MUST be O_RDONLY, got {a1:#x}"
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["fds"][fd] = {"path": path, "devmem": True}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                elif path.startswith("/tmp_bt/gyro/"):
                    assert acc == O_WRONLY and (a1 & O_CREAT) and (a1 & O_TRUNC)
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["written"][path] = bytearray()
                    state["fds"][fd] = {"path": path, "write": True}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                else:
                    raise AssertionError(f"Unexpected open: {path}")
            elif nr == 3:
                ent = state["fds"].get(a0)
                pos = ent["pos"]
                chunk = ent["data"][pos : pos + a2]
                ent["pos"] = pos + len(chunk)
                if chunk:
                    uc.mem_write(a1, chunk)
                uc.reg_write(UC_ARM_REG_R0, len(chunk))
            elif nr == 4:
                ent = state["fds"].get(a0)
                assert ent and ent.get("write")
                state["written"][ent["path"]].extend(uc.mem_read(a1, a2))
                uc.reg_write(UC_ARM_REG_R0, a2)
            elif nr == 6:
                state["fds"].pop(a0, None)
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 192:
                length = (a1 + 4095) & ~4095
                va = state["mmap_cursor"]
                state["mmap_cursor"] += length + 0x1000
                if a4 == 0xFFFFFFFF or (a3 & 0x20):
                    uc.mem_map(va, length, UC_PROT_READ | UC_PROT_WRITE)
                    uc.reg_write(UC_ARM_REG_R0, va)
                else:
                    ent = state["fds"].get(a4)
                    assert ent and ent.get("devmem")
                    assert a2 == 1, f"/dev/mem mmap MUST be PROT_READ (1), got {a2}"
                    pa_base = a5 << 12
                    uc.mem_map(va, length, UC_PROT_READ)
                    for off in range(0, length, 4096):
                        pg = pa_base + off
                        if pg in phys_pages:
                            uc.mem_write(va + off, bytes(phys_pages[pg]))
                    state["devmem_maps"].append((va, pa_base, length))
                    state["devmem_map_log"].append((hex(pa_base), length, a2))
                    uc.reg_write(UC_ARM_REG_R0, va)
            elif nr == 91:
                state["devmem_maps"] = [m for m in state["devmem_maps"] if m[0] != a0]
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 263:
                sec = state["time_ns"] // 1_000_000_000
                nsec = state["time_ns"] % 1_000_000_000
                uc.mem_write(a1, struct.pack("<II", sec, nsec))
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 162:
                advance_sim()
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 1:
                state["exit_code"] = a0
                uc.emu_stop()
            else:
                raise AssertionError(f"Unhandled syscall {nr}")
        except Exception as exc:
            state["error"] = f"{type(exc).__name__}: {exc}"
            uc.emu_stop()

    uc.hook_add(UC_HOOK_INTR, handle_intr)
    uc.reg_write(UC_ARM_REG_SP, STACK_BASE + STACK_SIZE - 64)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL_LR)
    uc.emu_start(init_fn, SENTINEL_LR, timeout=15_000_000)
    return state


def main() -> int:
    # 1. Fail-closed ORIL mismatch
    s_bad = run_so(mode="happy", oril_va=0x64000000)
    assert s_bad["error"] is None and s_bad["exit_code"] == 0
    assert b"ERR=ORIL_MISMATCH" in bytes(s_bad["written"]["/tmp_bt/gyro/status.txt"])
    assert len(s_bad["devmem_map_log"]) == 1
    print("[PASS 1/5] Fail-closed ORIL mismatch aborts cleanly before mapping telemetry")

    # 2. Idle timeout with no REC pressed
    s_to = run_so(mode="timeout")
    assert s_to["error"] is None and s_to["exit_code"] == 0
    assert b"STATE=TIMEOUT_NO_REC" in bytes(s_to["written"]["/tmp_bt/gyro/status.txt"])
    assert len(s_to["devmem_maps"]) == 0
    print("[PASS 2/5] Safe idle timeout exits cleanly with STATE=TIMEOUT_NO_REC")

    # 3. Happy path REC start -> 60 ms pause (3 buffered slots!) -> REC stop
    s = run_so(mode="happy")
    assert s["error"] is None, f"Happy path error: {s['error']}"
    assert s["exit_code"] == 0
    assert s["cpu_mask"] == 0x08
    assert len(s["devmem_maps"]) == 0
    assert all(prot == 1 for _, _, prot in s["devmem_map_log"])

    status_txt = bytes(s["written"]["/tmp_bt/gyro/status.txt"]).decode("ascii")
    kv = parse_status_kv(status_txt)
    assert kv["STATE"] == "OK" and "CAP_DONE" in status_txt
    assert kv["STOP_REASON"] == "1"  # REC_STOP
    assert kv["RING_OVERFLOWS"] == "0"
    n_samples = int(kv["SAMPLES"])
    assert n_samples == 13, f"Expected 13 hardware slots (1 initial + 9 single + 3 burst), got {n_samples}\n{status_txt}"
    print(f"[PASS 3/5] REC trigger + 3-slot burst drain + REC stop verified ({n_samples} slots, 0 overflows)")

    # 4. Chunk reassembly
    parts = int(kv["R_PARTS"])
    exp_bytes = int(kv["R_BYTES"])
    assert exp_bytes == 64 + n_samples * 28
    assert parts == math.ceil(exp_bytes / TEST_CHUNK_MAX)
    raw_parts = [bytes(s["written"][f"/tmp_bt/gyro/r{_hex_digit(i)}.p"]) for i in range(parts)]
    blob = reassemble_chunks(raw_parts, exp_bytes, MAGIC, "rec3.bin")
    print(f"[PASS 4/5] Chunked REC3V1 reassembly verified ({parts} parts, {len(blob)} B)")

    # 5. Converter verification (strictly monotonic 20 ms spacing across the 60 ms pause!)
    if TEMP_OUT.exists():
        shutil.rmtree(TEMP_OUT)
    TEMP_OUT.mkdir(parents=True)
    (TEMP_OUT / "rec3.bin").write_bytes(blob)
    summary = convert_rec3_bin(TEMP_OUT / "rec3.bin", TEMP_OUT, prefix="TEST")
    assert summary["samples"] == 13
    assert summary["max_batch_delta"] == 3
    assert summary["interpolated_ring_slots"] == 2  # 2 of the 3 burst slots interpolated!
    assert summary["dt_ms"]["max"] <= 20.5, f"Expected <=20.5 ms smooth spacing across 60 ms pause, got {summary['dt_ms']}"
    assert summary["dt_ms"]["gaps_gt_25ms"] == 0
    assert summary["flen_mm_range"] == [18.0, 38.0]
    gcsv_txt = Path(summary["outputs"]["gyroflow_gyro_gcsv"]).read_text(encoding="ascii")
    assert "orientation,yxz" in gcsv_txt
    print(f"[PASS 5/5] Converter verified ZERO gaps >25ms across 60ms pause (dt_ms={summary['dt_ms']}, zoom={summary['flen_mm_range']})")
    print("ALL 5/5 REC-TRIGGERED ZERO-GAP V3 UNICORN TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
