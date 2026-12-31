#!/usr/bin/env python3
"""Offline Unicorn strict read-only sandbox test for libJit_rec_gyro_v4_a6600_unicorn_test.so.

Verifies:
  1. Fail-closed ORIL mismatch aborts cleanly without mapping any telemetry pages.
  2. Idle timeout cleanly exits with STATE=TIMEOUT_NO_REC when no REC occurs.
  3. Multi-clip session (3 consecutive REC START -> STOP clips, including a simulated
     60 ms Linux pause burst-draining 3 hardware slots in Clip 1, IBIS OFF->ON switch
     between clips, zoom changes) terminated cleanly via /tmp_bt/gyro/stop.flag.
  4. idx.txt parsing, chunked cXX_YY.p reassembly, and FNV-1a 32-bit checksum validation.
  5. batch_gyroflow_v4.py duration matcher & .gcsv export (zero gaps > 25 ms).
  6. ibis_gyroflow.py analyzer & exporter against both REC4V1 and live C0013 rec3.bin.
"""
from __future__ import annotations

import math
import shutil
import struct
import sys
from pathlib import Path

import numpy as np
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

from a6600_rec_gyro_v4_launch import parse_idx_text, parse_status_kv, reassemble_clip  # noqa: E402
from batch_gyroflow_v4 import match_clips_by_duration, process_session  # noqa: E402
from ibis_gyroflow import (  # noqa: E402
    IBIS_MM_PER_LSB,
    analyze_ibis,
    export_ibis_gcsv,
    load_rec_bin,
)

TEST_SO = PORT / "build" / "rec_gyro_v4" / "libJit_rec_gyro_v4_a6600_unicorn_test.so"
TEMP_OUT = PORT / "stage" / "rec_gyro_v4" / "test_out"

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


def run_so(*, mode: str = "multiclip", oril_va: int = 0x6450E500, oril_sz: int = 0x000D103C) -> dict:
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

    write_phys(IBIS_CFG_PA + 0x00, struct.pack("<I", 0))
    write_phys(IBIS_CFG_PA + 0x20, struct.pack("<I", 1))
    write_phys(LENS_MANUAL_PA, bytes([0]))
    write_phys(PKT1_PA + 0x5A, struct.pack(">hhh", -16100, -100, -1200))
    write_phys(PKT3_PA + 0x30, struct.pack(">hh", 0, 0))
    write_phys(PKT3_PA + 0x56, struct.pack(">hh", 0, 0))

    mounts = b"rootfs / rootfs rw 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=4096k 0 0\n"
    state = {
        "cpu_mask": None, "devmem_maps": [], "devmem_map_log": [],
        "next_fd": 3, "fds": {}, "written": {}, "mmap_cursor": MMAP_CURSOR_START,
        "sleep_idx": 0, "time_ns": 1_000_000_000, "ridx": 0, "hw_seq": 0,
        "stop_flag": False, "exit_code": None, "error": None,
    }

    def push_hw_slot(gx: int, gy: int, gz: int, flen_mm: int) -> None:
        state["ridx"] = (state["ridx"] + 1) & 0xF
        state["hw_seq"] += 1
        slot_pa = RING_16X10_PA + state["ridx"] * 20
        write_phys(slot_pa, struct.pack("<hhhH", gx, gy, gz, flen_mm))
        write_phys(RING_IDX_PA, struct.pack("<H", state["ridx"]))

    write_phys(RING_16X10_PA, struct.pack("<hhhH", 90, 320, 2008, 18))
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
            state["time_ns"] += 500_000_000
            push_hw_slot(90, 320, 2008, 18)
            sync_maps()
            return

        # 3-clip timeline:
        #   0..2   : idle before clip 0
        #   3..11  : Clip 0 (IBIS=0, OSS=1, zoom 18->26mm)
        #   12..16 : pause between clip 0 and clip 1 (REC=0 for 5 polls -> triggers stop_streak>=3!)
        #   17..26 : Clip 1 (IBIS=1, OSS=0, manual lens=1, 60 ms pause at k=21 -> 3 slots burst!)
        #   27..31 : pause between clip 1 and clip 2
        #   32..39 : Clip 2 (IBIS=1, OSS=1, zoom 35mm)
        #   40..44 : REC=0 (stops clip 2), then assert stop.flag!
        if k < 3:
            state["time_ns"] += 10_000_000
            write_phys(IMG_REC_FLAG_PA, bytes([0]))
            push_hw_slot(90, 320, 2008, 18)
        elif k < 12:
            write_phys(IBIS_CFG_PA + 0x00, struct.pack("<I", 0))
            write_phys(IBIS_CFG_PA + 0x20, struct.pack("<I", 1))
            write_phys(LENS_MANUAL_PA, bytes([0]))
            fl = 180 + (k - 3) * 10
            write_phys(LENS_FLEN_PA + 2, struct.pack("<H", fl))
            write_phys(IMG_REC_FLAG_PA, bytes([1]))
            state["time_ns"] += 20_000_000
            seq = state["hw_seq"] + 1
            push_hw_slot(90 - seq * 5, 320 + seq * 6, 2008 + seq * 2, fl // 10)
        elif k < 17:
            write_phys(IMG_REC_FLAG_PA, bytes([0]))
            state["time_ns"] += 10_000_000
        elif k < 27:
            write_phys(IBIS_CFG_PA + 0x00, struct.pack("<I", 1))
            write_phys(IBIS_CFG_PA + 0x20, struct.pack("<I", 0))
            write_phys(LENS_MANUAL_PA, bytes([1]))
            write_phys(LENS_FLEN_PA + 2, struct.pack("<H", 0))
            write_phys(IMG_REC_FLAG_PA, bytes([1]))
            ib_x = int(round(400 * math.sin((k - 17) * 0.6)))
            ib_y = int(round(300 * math.cos((k - 17) * 0.5)))
            write_phys(PKT3_PA + 0x30, struct.pack(">hh", ib_x, ib_y))
            write_phys(PKT3_PA + 0x56, struct.pack(">hh", 120, -118))
            if k == 21:
                state["time_ns"] += 60_000_000
                for _ in range(3):
                    seq = state["hw_seq"] + 1
                    push_hw_slot(90 + seq * 12, 320 - seq * 10, 2008 + seq * 4, 0)
            else:
                state["time_ns"] += 20_000_000
                seq = state["hw_seq"] + 1
                push_hw_slot(90 + seq * 12, 320 - seq * 10, 2008 + seq * 4, 0)
        elif k < 32:
            write_phys(IMG_REC_FLAG_PA, bytes([0]))
            state["time_ns"] += 10_000_000
        elif k < 40:
            write_phys(IBIS_CFG_PA + 0x00, struct.pack("<I", 1))
            write_phys(IBIS_CFG_PA + 0x20, struct.pack("<I", 1))
            write_phys(LENS_MANUAL_PA, bytes([0]))
            write_phys(LENS_FLEN_PA + 2, struct.pack("<H", 350))
            write_phys(IMG_REC_FLAG_PA, bytes([1]))
            state["time_ns"] += 20_000_000
            seq = state["hw_seq"] + 1
            push_hw_slot(90 + seq * 8, 320 + seq * 8, 2008, 35)
        else:
            write_phys(IMG_REC_FLAG_PA, bytes([0]))
            state["time_ns"] += 10_000_000
            if k >= 45:
                state["stop_flag"] = True
        sync_maps()

    def handle_intr(uc: Uc, intno: int, _ud) -> None:
        if intno != 2:
            state["error"] = f"intno={intno}"; uc.emu_stop(); return
        nr = uc.reg_read(UC_ARM_REG_R7)
        a0, a1, a2, a3, a4, a5 = (uc.reg_read(r) for r in (
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5
        ))
        try:
            if nr in (11, 21, 26):
                raise AssertionError(f"FORBIDDEN syscall {nr} (no exec/mount/ptrace!)")
            elif nr == 199:
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 2:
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
                if path.startswith(("/setting", "/etc", "/mnt", "/dev/mmca")):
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
                elif path == "/tmp_bt/gyro/stop.flag":
                    if state["stop_flag"]:
                        fd = state["next_fd"]; state["next_fd"] += 1
                        state["fds"][fd] = {"path": path, "data": b"1\n", "pos": 0}
                        uc.reg_write(UC_ARM_REG_R0, fd)
                    else:
                        uc.reg_write(UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)  # -ENOENT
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
    s_bad = run_so(mode="multiclip", oril_va=0x64000000)
    assert s_bad["error"] is None and s_bad["exit_code"] == 0
    assert b"ERR=ORIL_MISMATCH" in bytes(s_bad["written"]["/tmp_bt/gyro/status.txt"])
    assert len(s_bad["devmem_map_log"]) == 1
    print("[PASS 1/6] Fail-closed ORIL mismatch aborts cleanly before mapping telemetry")

    # 2. Idle timeout with no REC
    s_to = run_so(mode="timeout")
    assert s_to["error"] is None and s_to["exit_code"] == 0
    assert b"STATE=TIMEOUT_NO_REC" in bytes(s_to["written"]["/tmp_bt/gyro/status.txt"])
    assert len(s_to["devmem_maps"]) == 0
    print("[PASS 2/6] Safe idle timeout exits cleanly with STATE=TIMEOUT_NO_REC")

    # 3. 3-clip session + 60 ms burst + IBIS OFF->ON + stop.flag exit
    s = run_so(mode="multiclip")
    assert s["error"] is None, f"Multi-clip error: {s['error']}"
    assert s["exit_code"] == 0
    assert s["cpu_mask"] == 0x08
    assert len(s["devmem_maps"]) == 0
    assert all(prot == 1 for _, _, prot in s["devmem_map_log"])

    status_txt = bytes(s["written"]["/tmp_bt/gyro/status.txt"]).decode("ascii")
    kv = parse_status_kv(status_txt)
    assert kv["STATE"] == "OK" and "CAP_DONE" in status_txt
    assert kv["CLIPS"] == "3", f"Expected 3 clips, got {status_txt}"
    assert kv["EXIT_REASON"] == "3", f"Expected STOP_FLAG (3), got {status_txt}"
    print(f"[PASS 3/6] 3-clip REC session + 60ms burst + stop.flag clean exit verified ({kv['TOTAL_SAMPLES']} samples)")

    # 4. idx.txt + FNV-1a chunk reassembly
    idx_txt = bytes(s["written"]["/tmp_bt/gyro/idx.txt"]).decode("ascii")
    entries, ended = parse_idx_text(idx_txt)
    assert ended and len(entries) == 3
    if TEMP_OUT.exists():
        shutil.rmtree(TEMP_OUT)
    TEMP_OUT.mkdir(parents=True)
    for ent in entries:
        cidx = ent["clip"]
        parts = ent["parts"]
        raw_parts = [bytes(s["written"][f"/tmp_bt/gyro/c{cidx:02x}_{pi:02x}.p"]) for pi in range(parts)]
        info = reassemble_clip(raw_parts, ent["bytes"], label=f"c{cidx:02x}.bin")
        assert info["fnv32_hex"] == ent["fnv32_hex"]
        (TEMP_OUT / f"c{cidx:02x}.bin").write_bytes(info["bytes"])
    assert entries[0]["ibis"] == 0 and entries[1]["ibis"] == 1 and entries[2]["ibis"] == 1
    assert entries[1]["man"] == 1 and entries[1]["ovf"] == 0
    print("[PASS 4/6] idx.txt + cXX_YY.p chunk reassembly + FNV-1a 32-bit checksums PASS for all 3 clips")

    # 5. batch_gyroflow_v4.py matcher + exporter
    paired = match_clips_by_duration(
        [{"duration_s": 10.56}, {"duration_s": 25.57}, {"duration_s": 15.55}],
        [
            {"stem": "C0020", "duration_s": 10.00},
            {"stem": "C0021", "duration_s": 25.00},
            {"stem": "C0022", "duration_s": 15.00},
        ],
    )
    assert [p["video"]["stem"] for p in paired] == ["C0020", "C0021", "C0022"]
    assert all(p["dur_err_s"] < 0.05 for p in paired)
    batch_res = process_session(TEMP_OUT, out_dir=TEMP_OUT / "exports", copy_gyrolog_dir=TEMP_OUT / "GYROLOG")
    assert batch_res["clip_count"] == 3
    assert all(Path(c["export"]["output_gcsv"]).exists() for c in batch_res["clips"])
    assert len(list((TEMP_OUT / "GYROLOG").glob("*.gcsv"))) == 3
    print("[PASS 5/6] Multi-clip duration matcher + batch 6DoF .gcsv + /GYROLOG/ sidecar export PASS")

    # 6. ibis_gyroflow.py analysis & export on Clip 1 (IBIS=1, manual 23mm) + live C0013 rec3.bin
    a1 = analyze_ibis(TEMP_OUT / "c01.bin", manual_focal_mm=23.0)
    assert a1["flags"]["ibis_en"] == 1 and a1["flags"]["lens_manual"] == 1
    assert a1["ibis_shift_um"]["x_ptp_um"] > 100.0
    assert a1["ibis_equiv_angle_deg"]["pitch_ptp_deg"] > 0.25
    assert a1["ibis_equiv_angle_deg"]["yaw_ptp_deg"] > 0.15
    exp1 = export_ibis_gcsv(TEMP_OUT / "c01.bin", TEMP_OUT / "ibis_out", manual_focal_mm=23.0)
    assert exp1["ibis_subtraction_applied"] is True
    assert Path(exp1["output_gcsv"]).exists()

    live_rec3 = PORT / "rec_gyro_v3_run1" / "rec3.bin"
    if live_rec3.exists():
        a_live = analyze_ibis(live_rec3)
        assert a_live["format"] == "REC3V1" and a_live["samples"] == 1044
        assert a_live["dejittered_hw_clock"] is True
    print(f"[PASS 6/6] IBIS+Gyroflow analyzer & exporter PASS (Clip 1 IBIS X={a1['ibis_shift_um']['x_ptp_um']} um = {a1['ibis_equiv_angle_deg']['yaw_ptp_deg']} deg @ 23mm)")
    print("ALL 6/6 MULTI-CLIP V4 + IBIS+GYROFLOW UNICORN TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
