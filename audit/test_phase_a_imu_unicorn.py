#!/usr/bin/env python3
"""Offline Unicorn strict read-only sandbox test for the Phase A 6-axis IMU + IBIS logger .so
and end-to-end Gyroflow .gcsv converter verification."""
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

from a6600_phase_a_launch import MAGIC, MARKER, _hex_digit, parse_status_kv, reassemble_chunks  # noqa: E402
from make_gyroflow_gcsv import GSCALE_OUT, convert_imu6_bin  # noqa: E402

TEST_SO = PORT / "build" / "phase_a_imu" / "libJit_phase_a_imu_a6600_unicorn_test.so"
TEMP_OUT = PORT / "stage" / "phase_a_imu" / "test_out"

LOAD_BASE = 0x40000000
STACK_BASE = 0x50000000
STACK_SIZE = 0x00100000
MMAP_CURSOR_START = 0x60000000
SENTINEL_LR = 0x7FFFF000

AVCAM_PA = 0x035C6000
PKT1_PA = 0x040E43A0
PKT3_PA = 0x040E44A0
MCU_PAGE_PA = 0x040E4000
TEST_SAMPLES = 16
TEST_CHUNK_MAX = 128
TEST_PERIOD_NS = 4_000_000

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


def tick_vec(t: int) -> dict[str, int]:
    """First 8 ticks are quiet (for bias/1g estimation); ticks 8..15 apply known motion."""
    if t < 8:
        return {
            "gx": 90, "gy": 310, "gz": 2050,
            "ax": -16000, "ay": -500, "az": -2200,
            "ibis_x": 5, "ibis_y": -3, "hall_l": 120, "hall_r": -118,
        }
    k = t - 7
    return {
        "gx": 90 - k * 100,    # -> pitch_UP positive
        "gy": 310 + k * 80,    # -> yaw_RIGHT negative
        "gz": 2050 + k * 150,  # -> roll_CW positive
        "ax": -15000 + k * 200,
        "ay": -500 + k * 600,
        "az": -2200 - k * 400,
        "ibis_x": 5 + k * 12,
        "ibis_y": -3 - k * 9,
        "hall_l": 120 + k * 20,
        "hall_r": -118 - k * 19,
    }


def run_so(*, oril_va: int = 0x6450E500, oril_sz: int = 0x000D103C) -> dict:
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

    mounts = b"rootfs / rootfs rw 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=4096k 0 0\n"
    state = {
        "forks": 0, "mounts": 0, "cpu_mask": None, "devmem_maps": [],
        "devmem_map_log": [], "next_fd": 3, "fds": {}, "written": {},
        "mmap_cursor": MMAP_CURSOR_START, "tick": 0, "time_ns": 5_000_000_000,
        "exit_code": None, "error": None, "start_delay_seen": False,
    }

    def sync_tick(tick: int) -> None:
        v = tick_vec(min(tick, TEST_SAMPLES - 1))
        write_phys(PKT1_PA + 0x5A, struct.pack(">hhh", v["ax"], v["ay"], v["az"]))
        write_phys(PKT3_PA + 0x2A, struct.pack(">hh", v["gx"], v["gy"]))
        write_phys(PKT3_PA + 0x5C, struct.pack(">h", v["gz"]))
        write_phys(PKT3_PA + 0x30, struct.pack(">hh", v["ibis_x"], v["ibis_y"]))
        write_phys(PKT3_PA + 0x56, struct.pack(">hh", v["hall_l"], v["hall_r"]))
        for va, pa_base, length in state["devmem_maps"]:
            for off in range(0, length, 4096):
                pg = pa_base + off
                if pg in phys_pages:
                    uc.mem_write(va + off, bytes(phys_pages[pg]))

    sync_tick(0)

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
                    state["devmem_map_log"].append((pa_base, length))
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
                    sync_tick(state["tick"])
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
    # 1/6 ORIL mismatch guard fails closed
    st_bad = run_so(oril_va=0x644F7A00, oril_sz=0x000CF70C)
    assert st_bad["error"] is None and st_bad["exit_code"] == 0
    assert list(st_bad["written"].keys()) == ["/tmp_bt/gyro/status.txt"]
    assert "ERR=ORIL_MISMATCH" in st_bad["written"]["/tmp_bt/gyro/status.txt"].decode()
    assert all(pa != MCU_PAGE_PA for pa, _ in st_bad["devmem_map_log"])
    print("[PASS] 1/6 ORIL mismatch guard fails closed (zero i*.p files, MCU page never mapped)")

    # 2/6 Full 16-sample capture exact byte-for-byte
    st = run_so()
    assert st["error"] is None and st["exit_code"] == 0
    assert st["forks"] == 2 and st["mounts"] == 0
    assert st["cpu_mask"] == 0x08 and st["start_delay_seen"]
    assert (MCU_PAGE_PA, 4096) in st["devmem_map_log"]

    all_v = [tick_vec(t) for t in range(TEST_SAMPLES)]
    exp_bytes = 32 + TEST_SAMPLES * 24
    exp_parts = math.ceil(exp_bytes / TEST_CHUNK_MAX)
    exp_dur_us = (TEST_SAMPLES - 1) * (TEST_PERIOD_NS // 1000)

    def rng(key: str) -> str:
        vals = [v[key] for v in all_v]
        return f"{min(vals)}..{max(vals)}"

    v0 = tick_vec(0)
    p3_bytes_0 = (
        struct.pack(">hh", v0["gx"], v0["gy"])
        + struct.pack(">h", v0["gz"])
        + struct.pack(">hh", v0["ibis_x"], v0["ibis_y"])
        + struct.pack(">hh", v0["hall_l"], v0["hall_r"])
    )
    exp_pkt3_nz = sum(1 for b in p3_bytes_0 if b != 0)
    assert exp_pkt3_nz == 11

    expected_status = (
        "STATE=OK\n"
        "MODE=IMU6V1\n"
        f"SAMPLES={TEST_SAMPLES}\n"
        f"DURATION_US={exp_dur_us}\n"
        f"CHUNK_MAX={TEST_CHUNK_MAX}\n"
        f"I_PARTS={exp_parts}\n"
        f"I_BYTES={exp_bytes}\n"
        f"PKT3_NZ={exp_pkt3_nz}\n"
        f"GX={rng('gx')}\n"
        f"GY={rng('gy')}\n"
        f"GZ={rng('gz')}\n"
        f"AX={rng('ax')}\n"
        f"AY={rng('ay')}\n"
        f"AZ={rng('az')}\n"
        f"IBIS_X={rng('ibis_x')}\n"
        f"IBIS_Y={rng('ibis_y')}\n"
        f"HALL_L={rng('hall_l')}\n"
        f"HALL_R={rng('hall_r')}\n"
        "CAP_DONE\n"
    )
    status = st["written"]["/tmp_bt/gyro/status.txt"].decode()
    assert status == expected_status, f"Status mismatch:\nGOT:\n{status}\nEXP:\n{expected_status}"

    kv = parse_status_kv(status)
    i_parts = int(kv["I_PARTS"])
    senser_prefix = b"\x00\x01\x02\x03SONYHDR\x00"
    raw_parts = []
    for i in range(i_parts):
        p = bytes(st["written"][f"/tmp_bt/gyro/i{_hex_digit(i)}.p"])
        assert p.startswith(MARKER)
        assert len(MARKER) < len(p) <= TEST_CHUNK_MAX + len(MARKER)
        raw_parts.append(senser_prefix + p)

    blob = reassemble_chunks(raw_parts, exp_bytes, MAGIC, "imu6.bin")
    magic_b, max_s, s_b, p1_pa, p3_pa, dur_us, p3_nz = struct.unpack_from("<8sIIIIII", blob, 0)
    assert (magic_b, max_s, s_b, p1_pa, p3_pa, dur_us, p3_nz) == (
        MAGIC, TEST_SAMPLES, 24, PKT1_PA, PKT3_PA, exp_dur_us, exp_pkt3_nz
    )
    for t in range(TEST_SAMPLES):
        got = struct.unpack_from("<Ihhhhhhhhhh", blob, 32 + t * 24)
        vt = all_v[t]
        exp = (
            t * (TEST_PERIOD_NS // 1000),
            vt["gx"], vt["gy"], vt["gz"],
            vt["ax"], vt["ay"], vt["az"],
            vt["ibis_x"], vt["ibis_y"], vt["hall_l"], vt["hall_r"],
        )
        assert got == exp, f"tick {t}: {got} != {exp}"
    print(f"[PASS] 2/6 16-sample IMU6V1 exact (CPU-3, O_RDONLY+PROT_READ, page 0x040e4000, {i_parts} parts / {exp_bytes} B)")

    # 3/6 Exact part set boundary check
    expected_paths = {"/tmp_bt/gyro/status.txt"} | {f"/tmp_bt/gyro/i{_hex_digit(i)}.p" for i in range(i_parts)}
    assert set(st["written"].keys()) == expected_paths
    print("[PASS] 3/6 Exact part set boundary check (zero extra empty parts, zero stray files)")

    # 4/6 Live config math check
    live_bytes = 32 + 2000 * 24
    live_parts = math.ceil(live_bytes / 12288)
    assert live_bytes == 48032 and live_parts == 4 and live_parts <= 16
    assert (PKT1_PA & ~0xFFF) == ((PKT1_PA + 0x180 - 1) & ~0xFFF) == MCU_PAGE_PA
    print(f"[PASS] 4/6 Live config fits single page & <=16 chunks ({live_bytes} B -> {live_parts} parts, max file 12296 B)")

    # 5/6 Host reassemble_chunks error paths
    for label, fn in (
        ("missing_marker", lambda: reassemble_chunks([b"NO_MARKER"], 4)),
        ("size_mismatch", lambda: reassemble_chunks([MARKER + MAGIC + b"12"], 20)),
        ("bad_magic", lambda: reassemble_chunks([MARKER + b"BADMAG1\x00"], 8)),
    ):
        try:
            fn()
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"reassemble_chunks did not raise RuntimeError for {label}")
    print("[PASS] 5/6 Host reassemble_chunks rejects missing marker, size mismatch, and bad magic")

    # 6/6 End-to-end make_gyroflow_gcsv converter verification
    if TEMP_OUT.exists():
        shutil.rmtree(TEMP_OUT)
    TEMP_OUT.mkdir(parents=True)
    bin_path = TEMP_OUT / "imu6.bin"
    bin_path.write_bytes(blob)
    summary = convert_imu6_bin(bin_path, TEMP_OUT, prefix="UTEST")

    lines_6 = Path(summary["outputs"]["gyroflow_6dof_gcsv"]).read_text(encoding="ascii").splitlines()
    lines_g = Path(summary["outputs"]["gyroflow_gyro_gcsv"]).read_text(encoding="ascii").splitlines()
    lines_i = Path(summary["outputs"]["ibis_channels_csv"]).read_text(encoding="ascii").splitlines()

    assert lines_6[:8] == [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,yxz",
        "tscale,0.000001",
        f"gscale,{GSCALE_OUT:.9f}",
        f"ascale,{summary['ascale_g_lsb']:.9f}",
        "t,gx,gy,gz,ax,ay,az",
    ]
    assert lines_g[:7] == [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,yxz",
        "tscale,0.000001",
        f"gscale,{GSCALE_OUT:.9f}",
        "t,gx,gy,gz",
    ]
    assert lines_i[0] == "t_us,ibis_x,ibis_y,hall_l,hall_r"
    assert len(lines_6) == 8 + TEST_SAMPLES
    assert len(lines_g) == 7 + TEST_SAMPLES
    assert len(lines_i) == 1 + TEST_SAMPLES
    # Check tick 15 right-handed signs: gx_raw decreased -> pitch_UP > 0; gy_raw increased -> yaw_RIGHT < 0; gz_raw increased -> roll_CW > 0
    # And accel mapping: ax_out = ay_raw, ay_out = ax_raw, az_out = az_raw
    last_cols = list(map(int, lines_6[-1].split(",")))
    v15 = all_v[15]
    assert last_cols[1] > 0 and last_cols[2] < 0 and last_cols[3] > 0, last_cols
    assert (last_cols[4], last_cols[5], last_cols[6]) == (v15["ay"], v15["ax"], v15["az"]), last_cols
    assert 0.00005 < summary["ascale_g_lsb"] < 0.00008, summary["ascale_g_lsb"]
    print(f"[PASS] 6/6 make_gyroflow_gcsv end-to-end verified (gscale={GSCALE_OUT:.6f}, ascale={summary['ascale_g_lsb']:.9f})")
    print("ALL UNICORN PHASE A 6-AXIS IMU TESTS PASSED!")


if __name__ == "__main__":
    main()
