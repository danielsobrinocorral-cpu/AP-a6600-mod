#!/usr/bin/env python3
"""Offline Unicorn strict read-only sandbox test for live MCU+RING Gyro & Hall capture .so."""
from __future__ import annotations

import math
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

from a6600_gyro_cap_launch import MARKER, _hex_digit, parse_status_kv, reassemble_chunks  # noqa: E402

TEST_SO = PORT / "build" / "gyro_cap" / "libJit_gyro_cap_a6600_unicorn_test.so"
TEST_CHUNK_MAX = 96

LOAD_BASE = 0x40000000
STACK_BASE = 0x50000000
STACK_SIZE = 0x00100000
MMAP_CURSOR_START = 0x60000000
SENTINEL_LR = 0x7FFFF000

AVCAM_PA = 0x035C6000
MCU_PA = 0x040E44A0
RING_IDX_PA = 0x0444E98A
RING_16X10_PA = 0x0444E992
RING_STRIDE = 20

O_ACCMODE = 3
O_WRONLY = 1
O_RDWR = 2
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


def tick_values(tick: int) -> dict[str, int]:
    """Deterministic test vectors with both high and low bytes non-zero on tick 0."""
    return {
        "mg0": 0x0123 + tick * 7,
        "mg1": -0x0234 + tick * 9,
        "mg2": 0x0311 - tick * 5,
        "mh0": 0x0422 + tick * 11,
        "mh1": -0x0533 - tick * 13,
        "ridx": tick % 16,
        "rg0": 110 + tick * 4,
        "rg1": -220 + tick * 6,
        "rg2": 330 - tick * 3,
        "rh0": 440 + tick * 15,
        "rh1": -550 - tick * 17,
    }


def run_so(*, oril_va: int = 0x6450E500, oril_sz: int = 0x000D103C, zero_mcu: bool = False) -> dict:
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

    mounts = b"rootfs / rootfs rw 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=1024k 0 0\n"
    state = {
        "forks": 0, "mounts": 0, "cpu_mask": None, "devmem_maps": [],
        "next_fd": 3, "fds": {}, "written": {}, "mmap_cursor": MMAP_CURSOR_START,
        "tick": 0, "time_ns": 5_000_000_000, "exit_code": None, "error": None,
        "start_delay_seen": False,
    }

    def update_sensors(tick: int) -> None:
        v = tick_values(tick)
        if not zero_mcu:
            write_phys(MCU_PA + 0x2A, struct.pack(">h", v["mg0"]))
            write_phys(MCU_PA + 0x2C, struct.pack(">h", v["mg1"]))
            write_phys(MCU_PA + 0x5C, struct.pack(">h", v["mg2"]))
            write_phys(MCU_PA + 0x56, struct.pack(">h", v["mh0"]))
            write_phys(MCU_PA + 0x58, struct.pack(">h", v["mh1"]))
        ridx = v["ridx"]
        write_phys(RING_IDX_PA, struct.pack("<H", ridx))
        slot_pa = RING_16X10_PA + ridx * RING_STRIDE
        write_phys(slot_pa + 0x00, struct.pack("<hhh", v["rg0"], v["rg1"], v["rg2"]))
        write_phys(slot_pa + 0x08, struct.pack("<hh", v["rh0"], v["rh1"]))
        for va, pa_base, length in state["devmem_maps"]:
            for off in range(0, length, 4096):
                pg = pa_base + off
                if pg in phys_pages:
                    uc.mem_write(va + off, bytes(phys_pages[pg]))

    update_sensors(0)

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
                state["forks"] += 1; uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 66:
                uc.reg_write(UC_ARM_REG_R0, 1234)
            elif nr == 114:
                uc.reg_write(UC_ARM_REG_R0, a0)
            elif nr == 6:
                state["fds"].pop(a0, None); uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 63:
                if a0 in state["fds"]:
                    state["fds"][a1] = state["fds"][a0]
                uc.reg_write(UC_ARM_REG_R0, a1)
            elif nr == 39:
                assert read_cstr(uc, a0) == "/tmp_bt/gyro"
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 21:
                state["mounts"] += 1; uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 241:
                state["cpu_mask"] = struct.unpack("<I", uc.mem_read(a2, 4))[0]
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 5:
                path = read_cstr(uc, a0)
                is_write = ((a1 & O_ACCMODE) in (O_WRONLY, O_RDWR)) or bool(a1 & (O_CREAT | O_TRUNC))
                if path == "/dev/null":
                    fd = 0 if 0 not in state["fds"] else 1
                    state["fds"][fd] = {"kind": "null"}; uc.reg_write(UC_ARM_REG_R0, fd)
                elif path == "/proc/mounts":
                    assert not is_write
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["fds"][fd] = {"kind": "ro", "data": mounts, "pos": 0}; uc.reg_write(UC_ARM_REG_R0, fd)
                elif path == "/dev/mem":
                    assert not is_write, "FORBIDDEN: /dev/mem must be O_RDONLY!"
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["fds"][fd] = {"kind": "devmem"}; uc.reg_write(UC_ARM_REG_R0, fd)
                elif path.startswith("/tmp_bt/gyro/"):
                    assert is_write
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["written"][path] = bytearray()
                    state["fds"][fd] = {"kind": "write", "path": path}; uc.reg_write(UC_ARM_REG_R0, fd)
                else:
                    raise AssertionError(f"Forbidden open {path!r}")
            elif nr == 3:
                info = state["fds"][a0]
                chunk = info["data"][info["pos"] : info["pos"] + a2]
                if chunk:
                    uc.mem_write(a1, chunk); info["pos"] += len(chunk)
                uc.reg_write(UC_ARM_REG_R0, len(chunk))
            elif nr == 4:
                info = state["fds"][a0]
                if info["kind"] == "write":
                    state["written"][info["path"]].extend(bytes(uc.mem_read(a1, a2)))
                uc.reg_write(UC_ARM_REG_R0, a2)
            elif nr == 192:
                length = ((a1 + 4095) // 4096) * 4096
                fd = a4 if a4 < 0x80000000 else -1
                addr = state["mmap_cursor"]; state["mmap_cursor"] += length + 0x1000
                if fd >= 0:
                    assert state["fds"][fd]["kind"] == "devmem"
                    assert a2 == 1, f"FORBIDDEN: /dev/mem prot={a2}"
                    uc.mem_map(addr, length, UC_PROT_READ)
                    pa_base = a5 << 12
                    state["devmem_maps"].append((addr, pa_base, length))
                    for off in range(0, length, 4096):
                        if (pa_base + off) in phys_pages:
                            uc.mem_write(addr + off, bytes(phys_pages[pa_base + off]))
                else:
                    uc.mem_map(addr, length, UC_PROT_READ | UC_PROT_WRITE)
                uc.reg_write(UC_ARM_REG_R0, addr)
            elif nr == 91:
                state["devmem_maps"] = [m for m in state["devmem_maps"] if m[0] != a0]
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 263:
                uc.mem_write(a1, struct.pack("<II", state["time_ns"] // 10**9, state["time_ns"] % 10**9))
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 162:
                s, ns = struct.unpack("<II", uc.mem_read(a0, 8))
                if s >= 1 and ns == 0:
                    state["start_delay_seen"] = True
                else:
                    state["time_ns"] += s * 10**9 + ns
                    state["tick"] += 1
                    update_sensors(state["tick"])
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
    return state


def main() -> None:
    # Build expected CSV payloads for deterministic 16-sample test vectors
    g_expected_lines = [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,XYZ",
        "tscale,0.000001",
        "gscale,0.001065264",
        "t,gx,gy,gz",
    ]
    for t in range(16):
        vt = tick_values(t)
        g_expected_lines.append(f"{t * 4000},{vt['mg0']},{vt['mg1']},{vt['mg2']}")
    g_expected_bytes = ("\n".join(g_expected_lines) + "\n").encode("ascii")

    h_expected_lines = ["t_us,mg0,mg1,mg2,mh0,mh1"]
    for t in (0, 4, 8, 12):
        vt = tick_values(t)
        h_expected_lines.append(f"{t * 4000},{vt['mg0']},{vt['mg1']},{vt['mg2']},{vt['mh0']},{vt['mh1']}")
    h_expected_bytes = ("\n".join(h_expected_lines) + "\n").encode("ascii")

    exp_g_parts = math.ceil(len(g_expected_bytes) / TEST_CHUNK_MAX)
    exp_h_parts = math.ceil(len(h_expected_bytes) / TEST_CHUNK_MAX)

    # 1. Fail-closed ORIL guard
    st_bad = run_so(oril_va=0x644F7A00, oril_sz=0x000CF70C)
    assert st_bad["error"] is None and st_bad["exit_code"] == 0
    assert list(st_bad["written"].keys()) == ["/tmp_bt/gyro/status.txt"], st_bad["written"].keys()
    assert "ERR=ORIL_MISMATCH" in st_bad["written"]["/tmp_bt/gyro/status.txt"].decode()
    print("[PASS] 1/5 ORIL mismatch guard fails closed (zero g*.p/h*.p files)")

    # 2. Full 16-sample capture with live MCU + RING directly into CHUNK_MAX=96 parts
    st = run_so()
    assert st["error"] is None and st["exit_code"] == 0 and st["forks"] == 2 and st["mounts"] == 0
    assert st["cpu_mask"] == 0x08 and st["start_delay_seen"]
    status = st["written"]["/tmp_bt/gyro/status.txt"].decode()
    v0 = tick_values(0)
    v15 = tick_values(15)
    expected_status = (
        "STATE=OK\n"
        "SAMPLES=16\n"
        "DURATION_US=60000\n"
        "GCSV_SRC=MCU\n"
        f"CHUNK_MAX={TEST_CHUNK_MAX}\n"
        f"G_PARTS={exp_g_parts}\n"
        f"G_BYTES={len(g_expected_bytes)}\n"
        f"H_PARTS={exp_h_parts}\n"
        f"H_BYTES={len(h_expected_bytes)}\n"
        "MCU_NZ=10\n"
        f"MCU_G0={v0['mg0']}..{v15['mg0']}\n"
        f"MCU_G1={v0['mg1']}..{v15['mg1']}\n"
        f"MCU_G2={v15['mg2']}..{v0['mg2']}\n"
        f"MCU_H0={v0['mh0']}..{v15['mh0']}\n"
        f"MCU_H1={v15['mh1']}..{v0['mh1']}\n"
        "RING_IDX=0..15\n"
        f"RING_G0={v0['rg0']}..{v15['rg0']}\n"
        f"RING_G1={v0['rg1']}..{v15['rg1']}\n"
        f"RING_G2={v15['rg2']}..{v0['rg2']}\n"
        f"RING_H0={v0['rh0']}..{v15['rh0']}\n"
        f"RING_H1={v15['rh1']}..{v0['rh1']}\n"
        "CAP_DONE\n"
    )
    assert status == expected_status, f"Status mismatch:\nGOT:\n{status}\nEXP:\n{expected_status}"

    kv = parse_status_kv(status)
    g_parts = int(kv["G_PARTS"])
    h_parts = int(kv["H_PARTS"])
    assert g_parts >= 4 and h_parts >= 2, f"Expected multi-part rotation: g={g_parts}, h={h_parts}"

    senser_prefix = b"\x00\x01\x02\x03SONYHDR\x00"
    g_raw_parts: list[bytes] = []
    for i in range(g_parts):
        p = bytes(st["written"][f"/tmp_bt/gyro/g{_hex_digit(i)}.p"])
        assert p.startswith(MARKER), f"g{i}.p missing marker"
        assert len(MARKER) < len(p) <= TEST_CHUNK_MAX + len(MARKER), f"g{i}.p bad size {len(p)}"
        g_raw_parts.append(senser_prefix + p)

    h_raw_parts: list[bytes] = []
    for i in range(h_parts):
        p = bytes(st["written"][f"/tmp_bt/gyro/h{_hex_digit(i)}.p"])
        assert p.startswith(MARKER), f"h{i}.p missing marker"
        assert len(MARKER) < len(p) <= TEST_CHUNK_MAX + len(MARKER), f"h{i}.p bad size {len(p)}"
        h_raw_parts.append(senser_prefix + p)

    g_reassembled = reassemble_chunks(g_raw_parts, int(kv["G_BYTES"]), b"GYROFLOW IMU LOG", "capture.gcsv")
    h_reassembled = reassemble_chunks(h_raw_parts, int(kv["H_BYTES"]), b"t_us,mg0,mg1,mg2,mh0,mh1", "capture_hall.csv")
    assert g_reassembled == g_expected_bytes
    assert h_reassembled == h_expected_bytes
    print(f"[PASS] 2/5 Chunked MCU+RING capture (CPU-3, O_RDONLY+PROT_READ, g={g_parts} parts/{len(g_reassembled)} B, h={h_parts} parts/{len(h_reassembled)} B)")

    # 3. Fallback: when MCU gyro is all zeros and RING is live, GCSV automatically picks RING
    st_fb = run_so(zero_mcu=True)
    assert st_fb["error"] is None and st_fb["exit_code"] == 0
    fb_status = st_fb["written"]["/tmp_bt/gyro/status.txt"].decode()
    assert "GCSV_SRC=RING\n" in fb_status and "MCU_NZ=0\n" in fb_status, fb_status
    fb_kv = parse_status_kv(fb_status)
    fb_g_parts = [bytes(st_fb["written"][f"/tmp_bt/gyro/g{_hex_digit(i)}.p"]) for i in range(int(fb_kv["G_PARTS"]))]
    fb_g_lines = reassemble_chunks(
        fb_g_parts, int(fb_kv["G_BYTES"]), b"GYROFLOW IMU LOG", "capture.gcsv"
    ).decode().strip().splitlines()
    assert fb_g_lines[7] == f"0,{v0['rg0']},{v0['rg1']},{v0['rg2']}", fb_g_lines[7]
    print("[PASS] 3/5 Auto-fallback to RING_16X10 when MCU is all zeros (chunked)")

    # 4. Worst-case 2000-row .gcsv / 500-row Hall CSV chunk math (CHUNK_MAX=12288)
    chunk_max_live = 12288
    chunk_file_max = chunk_max_live + len(MARKER)
    gcsv_hdr = len("GYROFLOW IMU LOG\nversion,1.3\nid,ILCE-6600\norientation,XYZ\ntscale,0.000001\ngscale,0.001065264\nt,gx,gy,gz\n")
    worst_gcsv = gcsv_hdr + 2000 * len("25000000,-32768,-32768,-32768\n")
    hall_hdr = len("t_us,mg0,mg1,mg2,mh0,mh1\n")
    worst_hall = hall_hdr + 500 * len("25000000,-32768,-32768,-32768,-32768,-32768\n")
    worst_g_parts = math.ceil(worst_gcsv / chunk_max_live)
    worst_h_parts = math.ceil(worst_hall / chunk_max_live)
    assert worst_g_parts <= 5 and worst_h_parts <= 2
    assert worst_g_parts <= 16 and worst_h_parts <= 16
    assert chunk_file_max == 12296 and chunk_file_max < 16981
    print(f"[PASS] 4/5 Worst-case live chunks fit GET_FILE2 (gcsv={worst_gcsv} B -> {worst_g_parts} parts, hall={worst_hall} B -> {worst_h_parts} parts, max file={chunk_file_max} B)")

    # 5. Boundary test: exact set of part files matches 0..G_PARTS-1 and 0..H_PARTS-1 (no extra empty part)
    expected_paths = {"/tmp_bt/gyro/status.txt"}
    expected_paths.update(f"/tmp_bt/gyro/g{_hex_digit(i)}.p" for i in range(g_parts))
    expected_paths.update(f"/tmp_bt/gyro/h{_hex_digit(i)}.p" for i in range(h_parts))
    actual_paths = set(st["written"].keys())
    assert actual_paths == expected_paths, f"Unexpected files written: extra={actual_paths - expected_paths}, missing={expected_paths - actual_paths}"
    for p in expected_paths:
        if p.endswith(".p"):
            assert len(st["written"][p]) > len(MARKER), f"Empty payload in {p}"
    # Confirm exact-boundary behavior of chunk count math
    assert g_parts == exp_g_parts and h_parts == exp_h_parts
    print("[PASS] 5/5 Exact part set boundary check (zero extra empty parts, zero stray files)")
    print("ALL UNICORN CHUNKED LIVE MCU+RING GYRO CAPTURE TESTS PASSED!")


if __name__ == "__main__":
    main()
