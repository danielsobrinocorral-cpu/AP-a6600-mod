#!/usr/bin/env python3
"""Offline Unicorn strict read-only sandbox test for the 5-packet (640 B) MCU region dumper .so."""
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

from a6600_mcu_dump_launch import MAGIC, MARKER, _hex_digit, parse_status_kv, reassemble_chunks  # noqa: E402

TEST_SO = PORT / "build" / "mcu_dump" / "libJit_mcu_dump_a6600_unicorn_test.so"

LOAD_BASE = 0x40000000
STACK_BASE = 0x50000000
STACK_SIZE = 0x00100000
MMAP_CURSOR_START = 0x60000000
SENTINEL_LR = 0x7FFFF000

AVCAM_PA = 0x035C6000
MCU_BLK_PA = 0x040E4320
MCU_PAGE_PA = 0x040E4000
MCU_BLK_SPAN = 640
PKT_SZ = 128
PKT_CNT = 5
TEST_SAMPLES = 6
TEST_CHUNK_MAX = 512
TEST_PERIOD_NS = 55_000_000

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


def make_blk_bytes(tick: int) -> bytes:
    """Deterministic 640-byte block with distinct non-zero and changing offsets per packet."""
    buf = bytearray(MCU_BLK_SPAN)
    for p in range(PKT_CNT):
        base = p * PKT_SZ
        # Static non-zero marker bytes (2 bytes per packet)
        buf[base + 0] = 0xA0 + p
        buf[base + 1] = 0x50 + p
        # Changing bytes: p+1 pairs (so pkt p has 2*(p+1) changing bytes, total nz = 2 + 2*(p+1))
        for j in range(p + 1):
            off = 0x20 + j * 4
            val = (0x1000 + p * 0x100 + tick * (j + 3) + 1) & 0xFFFF
            struct.pack_into(">H", buf, base + off, val)
        # Also write known gyro-like values into pkt3 (+0x2A, +0x2C, +0x5C)
        if p == 3:
            struct.pack_into(">h", buf, base + 0x2A, 100 + tick * 7)
            struct.pack_into(">h", buf, base + 0x2C, -200 + tick * 11)
            struct.pack_into(">H", buf, base + 0x5C, 2048 + tick * 5)
    return bytes(buf)


def pkt_stats(all_blks: list[bytes]) -> tuple[list[int], list[int]]:
    nz_list: list[int] = []
    chg_list: list[int] = []
    b0 = all_blks[0]
    for p in range(PKT_CNT):
        base = p * PKT_SZ
        nz = sum(1 for k in range(PKT_SZ) if b0[base + k] != 0)
        chg = sum(1 for k in range(PKT_SZ) if any(b[base + k] != b0[base + k] for b in all_blks[1:]))
        nz_list.append(nz)
        chg_list.append(chg)
    return nz_list, chg_list


def run_so(*, oril_va: int = 0x6450E500, oril_sz: int = 0x000D103C) -> tuple[dict, list[bytes]]:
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

    all_blks = [make_blk_bytes(t) for t in range(TEST_SAMPLES)]
    mounts = b"rootfs / rootfs rw 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=4096k 0 0\n"
    state = {
        "forks": 0, "mounts": 0, "cpu_mask": None, "devmem_maps": [],
        "devmem_map_log": [], "next_fd": 3, "fds": {}, "written": {},
        "mmap_cursor": MMAP_CURSOR_START, "tick": 0, "time_ns": 5_000_000_000,
        "exit_code": None, "error": None, "start_delay_seen": False,
    }

    def sync_tick(tick: int) -> None:
        write_phys(MCU_BLK_PA, all_blks[min(tick, TEST_SAMPLES - 1)])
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
    return state, all_blks


def main() -> None:
    # 1/5 ORIL mismatch guard fails closed
    st_bad, _ = run_so(oril_va=0x644F7A00, oril_sz=0x000CF70C)
    assert st_bad["error"] is None and st_bad["exit_code"] == 0
    assert list(st_bad["written"].keys()) == ["/tmp_bt/gyro/status.txt"], st_bad["written"].keys()
    assert "ERR=ORIL_MISMATCH" in st_bad["written"]["/tmp_bt/gyro/status.txt"].decode()
    assert all(pa != MCU_PAGE_PA for pa, _ in st_bad["devmem_map_log"]), "Mapped MCU page despite ORIL mismatch!"
    print("[PASS] 1/5 ORIL mismatch guard fails closed (zero m*.p files, MCU page never mapped)")

    # 2/5 Full 6-sample 640-byte capture with exact byte-for-byte reassembly verification
    st, all_blks = run_so()
    assert st["error"] is None and st["exit_code"] == 0
    assert st["forks"] == 2 and st["mounts"] == 0
    assert st["cpu_mask"] == 0x08 and st["start_delay_seen"]
    assert (MCU_PAGE_PA, 4096) in st["devmem_map_log"], st["devmem_map_log"]

    nz_exp, chg_exp = pkt_stats(all_blks)
    exp_bytes = 32 + TEST_SAMPLES * (4 + MCU_BLK_SPAN)
    exp_parts = math.ceil(exp_bytes / TEST_CHUNK_MAX)
    exp_dur_us = (TEST_SAMPLES - 1) * (TEST_PERIOD_NS // 1000)

    status = st["written"]["/tmp_bt/gyro/status.txt"].decode()
    expected_status = (
        "STATE=OK\n"
        "MODE=MCU_BLK_640\n"
        f"SAMPLES={TEST_SAMPLES}\n"
        f"DURATION_US={exp_dur_us}\n"
        f"CHUNK_MAX={TEST_CHUNK_MAX}\n"
        f"M_PARTS={exp_parts}\n"
        f"M_BYTES={exp_bytes}\n"
        f"PKT_NZ={','.join(map(str, nz_exp))}\n"
        f"PKT_CHG={','.join(map(str, chg_exp))}\n"
        "CAP_DONE\n"
    )
    assert status == expected_status, f"Status mismatch:\nGOT:\n{status}\nEXP:\n{expected_status}"

    kv = parse_status_kv(status)
    m_parts = int(kv["M_PARTS"])
    senser_prefix = b"\x00\x01\x02\x03SONYHDR\x00"
    raw_parts: list[bytes] = []
    for i in range(m_parts):
        p = bytes(st["written"][f"/tmp_bt/gyro/m{_hex_digit(i)}.p"])
        assert p.startswith(MARKER)
        assert len(MARKER) < len(p) <= TEST_CHUNK_MAX + len(MARKER), f"m{i}.p bad len={len(p)}"
        raw_parts.append(senser_prefix + p)

    blob = reassemble_chunks(raw_parts, exp_bytes, MAGIC, "mcu_dump.bin")
    magic_b, max_s, blk_b, blk_pa, pkt3_off, dur_us, pkt3_nz = struct.unpack_from("<8sIIIIII", blob, 0)
    assert magic_b == MAGIC and max_s == TEST_SAMPLES and blk_b == MCU_BLK_SPAN
    assert blk_pa == MCU_BLK_PA and pkt3_off == 0x180 and dur_us == exp_dur_us and pkt3_nz == nz_exp[3]

    for t in range(TEST_SAMPLES):
        off = 32 + t * 644
        dt_us = struct.unpack_from("<I", blob, off)[0]
        got_blk = blob[off + 4 : off + 644]
        assert dt_us == t * (TEST_PERIOD_NS // 1000), f"sample {t} dt_us={dt_us}"
        assert got_blk == all_blks[t], f"sample {t} 640-byte payload mismatch"
    print(f"[PASS] 2/5 6-sample 640 B capture exact byte-for-byte (CPU-3, O_RDONLY+PROT_READ, page 0x040e4000, {m_parts} parts / {exp_bytes} B)")

    # 3/5 Exact part set boundary check
    expected_paths = {"/tmp_bt/gyro/status.txt"} | {f"/tmp_bt/gyro/m{_hex_digit(i)}.p" for i in range(m_parts)}
    actual_paths = set(st["written"].keys())
    assert actual_paths == expected_paths, f"extra={actual_paths - expected_paths}, missing={expected_paths - actual_paths}"
    print("[PASS] 3/5 Exact part set boundary check (zero extra empty parts, zero stray files)")

    # 4/5 Live config math check
    live_bytes = 32 + 280 * 644
    live_parts = math.ceil(live_bytes / 12288)
    assert live_bytes == 180352 and live_parts == 15 and live_parts <= 16
    assert (MCU_BLK_PA & ~0xFFF) == ((MCU_BLK_PA + MCU_BLK_SPAN - 1) & ~0xFFF) == MCU_PAGE_PA
    print(f"[PASS] 4/5 Live config fits single page & <=16 chunks ({live_bytes} B -> {live_parts} parts, max file 12296 B)")

    # 5/5 Error-path checks on reassemble_chunks
    for label, fn in (
        ("missing_marker", lambda: reassemble_chunks([b"NO_MARKER_HERE"], 4)),
        ("size_mismatch", lambda: reassemble_chunks([MARKER + MAGIC + b"12"], 20)),
        ("bad_magic", lambda: reassemble_chunks([MARKER + b"BADMAG1\n"], 8)),
    ):
        try:
            fn()
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"reassemble_chunks did not raise RuntimeError for {label}")
    print("[PASS] 5/5 Host reassemble_chunks rejects missing marker, size mismatch, and bad magic")
    print("ALL UNICORN 5-PACKET MCU DUMP TESTS PASSED!")


if __name__ == "__main__":
    main()
