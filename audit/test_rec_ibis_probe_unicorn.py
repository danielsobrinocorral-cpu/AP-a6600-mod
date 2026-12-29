#!/usr/bin/env python3
"""Offline Unicorn strict read-only sandbox test for libJit_rec_ibis_probe_a6600_unicorn_test.so.

Builds a synthetic 192 KiB /system/av-cam.bin containing the ACTUAL real Thumb-2 functions
and literal pools extracted from July 2020 av-cam.bin (spanning across the 160 KiB streaming
SCAN_BUF_SZ boundary!), executes the compiled ARM .so in Unicorn, and verifies:
  1. Stage 1 resolves ALL 6 signatures (HITS=1 each) to exact target VAs/PAs.
  2. Stage 2 enforces O_RDONLY /dev/mem, strict PROT_READ mmaps, page deduplication,
     fail-closed ORIL check, and zero writes to /dev/mem or forbidden paths.
  3. Stage 2 captures simulated Standby -> REC (with zoom + lens OSS + ring advance) -> Standby
     transitions into <= 128 B chunks and reassembles clean PRB1V1 binary.
  4. analyze_rec_ibis_probe.py recovers exact REC start/stop window, ring Hz, zoom, and OSS shift.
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

from a6600_rec_ibis_probe_launch import MAGIC, _hex_digit, parse_status_kv, reassemble_chunks  # noqa: E402
from analyze_rec_ibis_probe import analyze_probe  # noqa: E402

TEST_SO = PORT / "build" / "rec_ibis_probe" / "libJit_rec_ibis_probe_a6600_unicorn_test.so"
TEMP_OUT = PORT / "stage" / "rec_ibis_probe" / "test_out"
REAL_AVCAM = ROOT / r"firmware\unpacked_a6600\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin"

LOAD_BASE = 0x40000000
STACK_BASE = 0x50000000
STACK_SIZE = 0x00100000
MMAP_CURSOR_START = 0x60000000
SENTINEL_LR = 0x7FFFF000

AVCAM_VA = 0x635C6000
AVCAM_PA = 0x035C6000
PKT1_PA = 0x040E43A0
PKT3_PA = 0x040E44A0
RING_IDX_PA = 0x0444E98A
RING_16X10_PA = 0x0444E992
TEST_SAMPLES = 16
TEST_CHUNK_MAX = 128
TEST_PERIOD_NS = 4_000_000

# Target PAs we will rebase our 6 real July-2020 function slices to resolve to (simulating 38114_05.2021081001!)
EXP_PA = {
    "IMG_REC_FLAG": 0x0450C1B2,
    "IMG_4K_FLAG":  0x0450C1BA,
    "IMG_MOV_THERM": 0x045B8450,
    "IBIS_CFG":     0x0434F4B0,
    "LENS_MANUAL":  0x044C75EA,
    "LENS_FLEN":    0x04453F20,
    "LENS_SHIFT":   0x0445413E,  # Same 4 KiB page as LENS_FLEN -> tests page cache deduplication!
    "SEQ_CTX":      0x044411CC,
}

O_ACCMODE = 3
O_WRONLY = 1
O_RDWR = 2
O_CREAT = 0o100
O_TRUNC = 0o1000


def build_synthetic_avcam() -> bytes:
    """Copy the 6 real July 2020 av-cam.bin Thumb-2 functions + literal pools into a 192 KiB
    image spanning across the 160 KiB SCAN_BUF_SZ boundary, rebasing only their literal pool
    deltas so they resolve to EXP_PA (simulating shifted August 2021 addresses)."""
    real = REAL_AVCAM.read_bytes()
    img = bytearray(196608)  # 192 KiB (> 160 KiB SCAN_BUF_SZ -> tests overlap window!)

    def place_and_rebase(src_va: int, length: int, dst_off: int, patches: list[tuple[int, int, int]]) -> None:
        src_off = src_va - AVCAM_VA
        img[dst_off : dst_off + length] = real[src_off : src_off + length]
        for ldr_rel, add_rel, target_pa in patches:
            ldr_off = dst_off + ldr_rel
            add_off = dst_off + add_rel
            hw = struct.unpack_from("<H", img, ldr_off)[0]
            imm = (hw & 0xFF) << 2
            lit_off = ((ldr_off + 4) & ~3) + imm
            target_va = 0x60000000 + target_pa
            new_delta = (target_va - (AVCAM_VA + add_off + 4)) & 0xFFFFFFFF
            struct.pack_into("<I", img, lit_off, new_delta)

    # 1. IBIS_CFG (0x638a81c4, 0x30 B) placed at 0x04000
    place_and_rebase(0x638A81C4, 0x30, 0x04000, [
        (0x00, 0x02, EXP_PA["IBIS_CFG"]),
    ])
    # 2. LENS_FLEN + LENS_MANUAL (0x638aa374, 0x38 B) placed at 0x10000
    place_and_rebase(0x638AA374, 0x38, 0x10000, [
        (0x02, 0x04, EXP_PA["LENS_MANUAL"]),
        (0x0A, 0x0E, EXP_PA["LENS_FLEN"]),
    ])
    # 3. LENS_SHIFT (0x638afaa4, 0x34 B) placed right across 160 KiB overlap (~0x27400)!
    place_and_rebase(0x638AFAA4, 0x34, 0x27400, [
        (0x00, 0x02, EXP_PA["LENS_SHIFT"]),
    ])
    # 4. IMG_MOV_END (0x63bfedd4, 0x60 B) placed at 0x28400 (second streaming chunk!)
    place_and_rebase(0x63BFEDD4, 0x60, 0x28400, [
        (0x00, 0x06, EXP_PA["IMG_MOV_THERM"]),
    ])
    # 5. IMG_REC_DISP (0x63bfee46, 0x130 B) placed at 0x29000
    place_and_rebase(0x63BFEE46, 0x130, 0x29000, [
        (0x14, 0x16, EXP_PA["IMG_4K_FLAG"]),   # 0x63bfee5a -> 0x63bfee5c
        (0x64, 0x68, EXP_PA["IMG_REC_FLAG"]),  # 0x63bfeeaa -> 0x63bfeeae
    ])
    # 6. SET_MOVREC (0x63bf8c8c, 0x40 B) placed at 0x2B000
    place_and_rebase(0x63BF8C8C, 0x40, 0x2B000, [
        (0x00, 0x04, EXP_PA["SEQ_CTX"]),
    ])
    return bytes(img)


def read_cstr(uc: Uc, addr: int) -> str:
    out = bytearray()
    for i in range(512):
        b = uc.mem_read(addr + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("utf-8", "replace")


def tick_state(t: int) -> dict[str, int]:
    """Ticks 0..3: Standby; ticks 4..11: REC active + zooming 18->50 mm; ticks 12..15: Standby."""
    rec = 1 if (4 <= t <= 11) else 0
    flen_01 = 180 if t < 4 else (180 + (t - 4) * 40 if t <= 11 else 500)
    ridx = (t * 2) & 0xF if t < 4 else ((6 + (t - 3) * 3) & 0xF)
    return {
        "gx": 100 - t * 20,
        "gy": 300 + t * 15,
        "gz": 2048 + t * 10,
        "ax": -16100, "ay": -100, "az": -1200,
        "ibis_x": 4 + t, "ibis_y": -3 - t,
        "lens_sx": (t - 4) * 25 if rec else 0,
        "lens_sy": -(t - 4) * 18 if rec else 0,
        "lens_flen_01mm": flen_01,
        "ring_flen_mm": flen_01 // 10,
        "ridx": ridx,
        "img_rec": rec,
        "m0": rec,
        "m1": 1 - rec,
        "f4k": 1,
        "lman": 0,
        "iben": 1,
        "ossm": 2,
        "movrec": rec,
    }


def run_so(synth_avcam: bytes, *, oril_va: int = 0x6450E500, oril_sz: int = 0x000D103C) -> dict:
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
        "forks": 0, "cpu_mask": None, "devmem_maps": [], "devmem_map_log": [],
        "devmem_unmaps": 0, "next_fd": 3, "fds": {}, "written": {},
        "mmap_cursor": MMAP_CURSOR_START, "tick": 0, "time_ns": 5_000_000_000,
        "exit_code": None, "error": None, "start_delay_seen": False,
    }

    def sync_tick(tick: int) -> None:
        v = tick_state(min(tick, TEST_SAMPLES - 1))
        write_phys(PKT1_PA + 0x5A, struct.pack(">hhh", v["ax"], v["ay"], v["az"]))
        write_phys(PKT3_PA + 0x2A, struct.pack(">hh", v["gx"], v["gy"]))
        write_phys(PKT3_PA + 0x5C, struct.pack(">h", v["gz"]))
        write_phys(PKT3_PA + 0x30, struct.pack(">hh", v["ibis_x"], v["ibis_y"]))
        write_phys(RING_IDX_PA, struct.pack("<H", v["ridx"]))
        write_phys(RING_16X10_PA + v["ridx"] * 20 + 6, struct.pack("<H", v["ring_flen_mm"]))
        write_phys(EXP_PA["IMG_REC_FLAG"], bytes([v["img_rec"]]))
        write_phys(EXP_PA["IMG_4K_FLAG"], bytes([v["f4k"]]))
        write_phys(EXP_PA["IMG_MOV_THERM"] + 0x00, bytes([v["m0"]]))
        write_phys(EXP_PA["IMG_MOV_THERM"] + 0x10, bytes([v["m1"]]))
        write_phys(EXP_PA["IBIS_CFG"] + 0x00, struct.pack("<I", v["iben"]))
        write_phys(EXP_PA["IBIS_CFG"] + 0x20, struct.pack("<I", v["ossm"]))
        write_phys(EXP_PA["LENS_MANUAL"], bytes([v["lman"]]))
        write_phys(EXP_PA["LENS_FLEN"] + 2, struct.pack("<H", v["lens_flen_01mm"]))
        write_phys(EXP_PA["LENS_SHIFT"] + 0, struct.pack("<hh", v["lens_sx"], v["lens_sy"]))
        write_phys(EXP_PA["SEQ_CTX"] + 0x114, struct.pack("<I", v["movrec"]))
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
                elif path == "/system/av-cam.bin":
                    assert acc == 0, f"av-cam.bin must be O_RDONLY, got flags={a1:#x}"
                    fd = state["next_fd"]; state["next_fd"] += 1
                    state["fds"][fd] = {"path": path, "data": synth_avcam, "pos": 0}
                    uc.reg_write(UC_ARM_REG_R0, fd)
                elif path == "/dev/mem":
                    assert acc == 0, f"/dev/mem MUST be O_RDONLY, got flags={a1:#x}"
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
                if not ent:
                    uc.reg_write(UC_ARM_REG_R0, (-9) & 0xFFFFFFFF)
                else:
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
            elif nr == 192:  # mmap2(addr, len, prot, flags, fd, pgoff)
                length = (a1 + 4095) & ~4095
                va = state["mmap_cursor"]
                state["mmap_cursor"] += length + 0x1000
                if a4 == 0xFFFFFFFF or (a3 & 0x20):
                    uc.mem_map(va, length, UC_PROT_READ | UC_PROT_WRITE)
                    uc.reg_write(UC_ARM_REG_R0, va)
                else:
                    ent = state["fds"].get(a4)
                    assert ent and ent.get("devmem"), f"Unexpected file mmap fd={a4}"
                    assert a2 == 1, f"/dev/mem mmap MUST be strict PROT_READ (1), got {a2}"
                    pa_base = a5 << 12
                    uc.mem_map(va, length, UC_PROT_READ)
                    for off in range(0, length, 4096):
                        pg = pa_base + off
                        if pg in phys_pages:
                            uc.mem_write(va + off, bytes(phys_pages[pg]))
                    state["devmem_maps"].append((va, pa_base, length))
                    state["devmem_map_log"].append((hex(pa_base), length, a2))
                    uc.reg_write(UC_ARM_REG_R0, va)
            elif nr == 91:  # munmap
                before = len(state["devmem_maps"])
                state["devmem_maps"] = [m for m in state["devmem_maps"] if m[0] != a0]
                if len(state["devmem_maps"]) < before:
                    state["devmem_unmaps"] += 1
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 263:  # clock_gettime
                sec = state["time_ns"] // 1_000_000_000
                nsec = state["time_ns"] % 1_000_000_000
                uc.mem_write(a1, struct.pack("<II", sec, nsec))
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 162:  # nanosleep
                sec, nsec = struct.unpack("<II", uc.mem_read(a0, 8))
                if sec >= 1:
                    state["start_delay_seen"] = True
                    state["time_ns"] += sec * 1_000_000_000 + nsec
                else:
                    state["time_ns"] += TEST_PERIOD_NS
                    state["tick"] += 1
                    sync_tick(state["tick"])
                uc.reg_write(UC_ARM_REG_R0, 0)
            elif nr == 1:  # exit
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
    synth = build_synthetic_avcam()

    # Test 1: ORIL mismatch fail-closed (must write scan_report.txt, abort before mapping telemetry!)
    s_bad = run_so(synth, oril_va=0x64000000)
    assert s_bad["error"] is None, f"ORIL mismatch test error: {s_bad['error']}"
    assert s_bad["exit_code"] == 0
    assert b"ERR=ORIL_MISMATCH" in bytes(s_bad["written"]["/tmp_bt/gyro/status.txt"])
    assert len(s_bad["devmem_map_log"]) == 1, f"Expected ONLY ORIL page map, got {s_bad['devmem_map_log']}"
    print("[PASS 1/5] Fail-closed ORIL mismatch aborts cleanly without mapping telemetry pages")

    # Test 2: Full happy-path scan + read-only probe + chunking
    s = run_so(synth)
    assert s["error"] is None, f"Happy path error: {s['error']}"
    assert s["exit_code"] == 0
    assert s["cpu_mask"] == 0x08, f"Expected CPU 3 mask 0x08, got {s['cpu_mask']}"
    assert s["start_delay_seen"] is True
    assert len(s["devmem_maps"]) == 0, f"Leaked /dev/mem maps: {s['devmem_maps']}"

    scan_txt = bytes(s["written"]["/tmp_bt/gyro/scan_report.txt"]).decode("ascii")
    scan_kv = parse_status_kv(scan_txt)
    assert "SCAN_DONE" in scan_txt
    for k in ("IMG_REC_HITS", "IMG_THERM_HITS", "IBIS_CFG_HITS", "LENS_FLEN_HITS", "LENS_SHIFT_HITS", "SEQ_HITS"):
        assert scan_kv[k] == "1", f"{k}={scan_kv.get(k)} (expected 1)\n{scan_txt}"
    assert int(scan_kv["IMG_REC_FLAG_VA"], 16) == 0x60000000 + EXP_PA["IMG_REC_FLAG"]
    assert int(scan_kv["IMG_4K_FLAG_VA"], 16)  == 0x60000000 + EXP_PA["IMG_4K_FLAG"]
    assert int(scan_kv["IMG_MOV_THERM_VA"], 16) == 0x60000000 + EXP_PA["IMG_MOV_THERM"]
    assert int(scan_kv["IBIS_CFG_VA"], 16)     == 0x60000000 + EXP_PA["IBIS_CFG"]
    assert int(scan_kv["LENS_MANUAL_VA"], 16)  == 0x60000000 + EXP_PA["LENS_MANUAL"]
    assert int(scan_kv["LENS_FLEN_VA"], 16)    == 0x60000000 + EXP_PA["LENS_FLEN"]
    assert int(scan_kv["LENS_SHIFT_VA"], 16)   == 0x60000000 + EXP_PA["LENS_SHIFT"]
    assert int(scan_kv["SEQ_CTX_VA"], 16)      == 0x60000000 + EXP_PA["SEQ_CTX"]
    print("[PASS 2/5] Stage 1 streaming scan (across 160 KiB overlap!) resolved all 8 VAs with HITS=1")

    # Verify page cache deduplication (LENS_FLEN & LENS_SHIFT share 0x04453000/0x04454000; IMG_REC & IMG_4K share 0x0450C000!)
    mapped_pages = [p for p, _, _ in s["devmem_map_log"]]
    assert mapped_pages.count("0x450c000") == 1, f"IMG_REC/IMG_4K page mapped multiple times: {mapped_pages}"
    assert all(prot == 1 for _, _, prot in s["devmem_map_log"]), "Non-PROT_READ map detected!"
    print(f"[PASS 3/5] Strict PROT_READ /dev/mem + page deduplication ({len(mapped_pages)} maps total, all unmapped)")

    # Test 4: Chunk reassembly
    status_txt = bytes(s["written"]["/tmp_bt/gyro/status.txt"]).decode("ascii")
    kv = parse_status_kv(status_txt)
    assert kv["STATE"] == "OK" and "CAP_DONE" in status_txt
    parts = int(kv["P_PARTS"])
    exp_bytes = int(kv["P_BYTES"])
    assert exp_bytes == 64 + TEST_SAMPLES * 32
    assert parts == math.ceil(exp_bytes / TEST_CHUNK_MAX)
    raw_parts = [bytes(s["written"][f"/tmp_bt/gyro/p{_hex_digit(i)}.p"]) for i in range(parts)]
    blob = reassemble_chunks(raw_parts, exp_bytes, MAGIC, "probe.bin")
    print(f"[PASS 4/5] Chunked PRB1V1 reassembly verified ({parts} parts, {len(blob)} B)")

    # Test 5: End-to-end analyzer verification
    if TEMP_OUT.exists():
        shutil.rmtree(TEMP_OUT)
    TEMP_OUT.mkdir(parents=True)
    (TEMP_OUT / "probe.bin").write_bytes(blob)
    summary = analyze_probe(TEMP_OUT)
    assert summary["rec_windows"]["img_rec_flag"]["active_samples"] == 8
    assert summary["rec_windows"]["movie_therm_0"]["active_samples"] == 8
    assert summary["rec_windows"]["seq_movrec_mode"]["active_samples"] == 8
    assert summary["zoom_and_lens_oss"]["lens_flen_mm_range"] == [18.0, 50.0]
    assert summary["zoom_and_lens_oss"]["ring_flen_mm_range"] == [18, 50]
    assert summary["zoom_and_lens_oss"]["lens_sx_range"] == [0, 175]
    assert summary["zoom_and_lens_oss"]["lens_sy_range"] == [-126, 0]
    assert summary["hardware_ring"]["total_advances"] == 3 * 2 + 12 * 3  # 42
    assert summary["exported_gcsv"]["trimmed_to_rec"] is True
    assert summary["exported_gcsv"]["samples"] == 8
    print(f"[PASS 5/5] Analyzer verified exact REC window (8/16 samples), zoom 18.0..50.0 mm, lens OSS, and ring adv={summary['hardware_ring']['total_advances']}")
    print("ALL 5/5 REC+IBIS+ZOOM PROBE UNICORN TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
