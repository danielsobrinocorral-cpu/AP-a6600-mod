#!/usr/bin/env python3
"""Unicorn ARM Thumb verifier for DoubleExposure_a6600_20210810.mod (5 checks).

Mocks the exact live-verified Sony libInfraFsys.so ABI:
  * Fsys_Open(path, &out_handle, flags) returning 0 on success (0x01 read, 0x06 write|create)
  * /proc/self/maps -> libInfraFsys.so RX/RW bias -> g_status bit 0 + g_fsys /dev/mmca record
  * Verifies both 16-bit Uncompressed RAW and 14-bit ARW 2.3 cRAW round-trip save + blend.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
OUT = ROOT / "a6600_port" / "build" / "double_exposure_20210810"
ELF_PATH = OUT / "double_exposure.elf"
sys.path.insert(0, str(ROOT / "prism-loader"))
from tools.research.pack_mod import extract_elf_text  # noqa: E402

CODE_BASE = 0x10000000
FSYS_RX_BASE = 0x20000000
FSYS_RW_BASE = 0x2006A000  # file offset 0x62000 -> bias = 0x2006A000 - 0x6A000 = 0x20000000
DATA_BASE = 0x30000000
STACK_TOP = 0x40040000
STOP_ADDR = 0x70000000

SIGS = {
    "de_fsys_get_drives": (0x000, bytes.fromhex("24490120f8b5794400af234df9f766ee")),
    "de_fsys_close": (0x040, bytes.fromhex("7a492de9f041054690b00120794400af")),
    "de_fsys_read": (0x080, bytes.fromhex("2de9f04f0e46824985b0054602209246")),
    "de_fsys_write": (0x0C0, bytes.fromhex("2de9f04f8846b84987b0064602209246")),
    "de_fsys_mkdir": (0x100, bytes.fromhex("6f49f0b50446a5b00120794400af6d4d")),
    "de_fsys_open": (0x140, bytes.fromhex("2de9f04f8946dff82018a9b004460120")),
}

FSYS_OFF_G_STATUS = 0x0006C250
FSYS_OFF_G_FSYS = 0x000A9998


def get_sym(name: str) -> int:
    with ELF_PATH.open("rb") as f:
        elf = ELFFile(f)
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s.name == name:
                return s["st_value"]
    raise KeyError(name)


def build_lut() -> list[int]:
    knots = [0, 520, 1104, 2040, 3064, 4095]
    lut = [0] * 2048
    cur = idx = 0
    for seg in range(5):
        step = 1 << seg
        end = knots[seg + 1]
        while idx < end and idx < 4095:
            idx += 1
            cur = min(16383, cur + step)
            if (idx & 1) == 0:
                lut[idx >> 1] = cur
    while (idx >> 1) < 2047:
        idx += 2
        lut[idx >> 1] = cur
    return lut


def decode_arw2_block(dp: bytes, lut: list[int]) -> list[int]:
    val = struct.unpack_from("<I", dp, 0)[0]
    max_v = val & 0x7FF
    min_v = (val >> 11) & 0x7FF
    imax = (val >> 22) & 0xF
    imin = (val >> 26) & 0xF
    sh = 0
    while sh < 4 and (0x80 << sh) <= (max_v - min_v):
        sh += 1
    out = [0] * 16
    bit = 30
    for i in range(16):
        if i == imax:
            p11 = max_v
        elif i == imin:
            p11 = min_v
        else:
            bpos = bit >> 3
            raw2 = struct.unpack_from("<H", dp, bpos)[0] if bpos < 15 else dp[15]
            p11 = min(0x7FF, (((raw2 >> (bit & 7)) & 0x7F) << sh) + min_v)
            bit += 7
        out[i] = lut[p11]
    return out


def encode_arw2_row(pixels: list[int], lut: list[int]) -> bytes:
    def lin_to_11(v: int) -> int:
        best = min(range(2048), key=lambda k: abs(lut[k] - v))
        return best

    out = bytearray(len(pixels))
    for col in range(0, len(pixels), 32):
        for parity in (0, 1):
            p11 = [lin_to_11(pixels[col + parity + i * 2]) for i in range(16)]
            max_v = max(p11)
            min_v = min(p11)
            imax = p11.index(max_v)
            imin = p11.index(min_v)
            if imax == imin:
                imin = 1 if imax == 0 else 0
            sh = 0
            while sh < 4 and (0x80 << sh) <= (max_v - min_v):
                sh += 1
            blk = bytearray(16)
            hdr = max_v | (min_v << 11) | (imax << 22) | (imin << 26)
            struct.pack_into("<I", blk, 0, hdr)
            bit = 30
            half = (1 << (sh - 1)) if sh else 0
            for i in range(16):
                if i == imax or i == imin:
                    continue
                delta = min(0x7F, (p11[i] - min_v + half) >> sh)
                bpos, boff = bit >> 3, bit & 7
                if bpos < 15:
                    cur = struct.unpack_from("<H", blk, bpos)[0] | (delta << boff)
                    struct.pack_into("<H", blk, bpos, cur)
                else:
                    blk[15] |= delta << boff
                bit += 7
            off = col + parity * 16
            out[off : off + 16] = blk
    return bytes(out)


def main() -> int:
    _, code, _ = extract_elf_text(ELF_PATH.read_bytes(), expected_code_addr=0)
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(CODE_BASE, 0x100000, UC_PROT_ALL)
    mu.mem_map(FSYS_RX_BASE, 0xC0000, UC_PROT_ALL)
    mu.mem_map(DATA_BASE, 0x100000, UC_PROT_ALL)
    mu.mem_map(STACK_TOP - 0x40000, 0x40000, UC_PROT_ALL)
    mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)
    mu.mem_write(CODE_BASE, code)

    for sym, (off, sig) in SIGS.items():
        mu.mem_write(FSYS_RX_BASE + off, sig)
        mu.mem_write(CODE_BASE + (get_sym(sym) & ~1), struct.pack("<I", (FSYS_RX_BASE + off) | 1))

    # Populate live-like g_status (bit 0 = 1) and g_fsys (D: = /dev/mmca, B: = /dev/flash)
    g_status_va = FSYS_RX_BASE + FSYS_OFF_G_STATUS
    g_fsys_va = FSYS_RX_BASE + FSYS_OFF_G_FSYS
    mu.mem_write(g_status_va, struct.pack("<H", 1))
    # Drive D: (idx 3) -> record at g_fsys + 0x100
    rec_d = g_fsys_va + 0x100
    mu.mem_write(g_fsys_va + 4 * 3, struct.pack("<I", rec_d))
    mu.mem_write(rec_d + 0x0B, b"D")
    mu.mem_write(rec_d + 0x954, b"/dev/mmca\x00")
    mu.mem_write(rec_d + 0x973, bytes([9]))
    # Drive B: (idx 1) -> internal flash (MUST be ignored!)
    rec_b = g_fsys_va + 0xC00
    mu.mem_write(g_fsys_va + 4 * 1, struct.pack("<I", rec_b))
    mu.mem_write(rec_b + 0x0B, b"B")
    mu.mem_write(rec_b + 0x954, b"/dev/nflasha\x00")
    mu.mem_write(rec_b + 0x973, bytes([12]))

    sd_file = bytearray()
    sd_pos = 0
    opened_paths: list[str] = []

    def read_cstr(addr: int) -> str:
        out = bytearray()
        while True:
            b = mu.mem_read(addr, 1)[0]
            if b == 0:
                break
            out.append(b)
            addr += 1
        return out.decode("ascii", errors="replace")

    def hook_code(uc: Uc, addr: int, _sz: int, _u: object) -> None:
        nonlocal sd_pos
        rel = addr - FSYS_RX_BASE
        lr = uc.reg_read(UC_ARM_REG_LR)
        if rel == 0x100:  # mkdir(path)
            p = read_cstr(uc.reg_read(UC_ARM_REG_R0))
            assert p.startswith("D:"), f"FORBIDDEN non-SD mkdir: {p}"
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif rel == 0x140:  # Fsys_Open(path, &out_handle, flags) -> 0 on success
            p = read_cstr(uc.reg_read(UC_ARM_REG_R0))
            out_h = uc.reg_read(UC_ARM_REG_R1)
            flags = uc.reg_read(UC_ARM_REG_R2)
            assert p == "D:/GYROLOG/DEXP_A.R14", f"Bad Fsys path: {p}"
            opened_paths.append(p)
            if flags == 0x06:  # WRITE | CREATE
                sd_file.clear()
            elif flags != 0x01:
                raise AssertionError(f"Unexpected Fsys_Open flags: {flags:#x}")
            sd_pos = 0
            uc.mem_write(out_h, struct.pack("<I", 42))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif rel == 0x0C0:  # Fsys_Write(handle, buf, len)
            assert uc.reg_read(UC_ARM_REG_R0) == 42
            buf_va = uc.reg_read(UC_ARM_REG_R1)
            n = uc.reg_read(UC_ARM_REG_R2)
            sd_file.extend(bytes(uc.mem_read(buf_va, n)))
            uc.reg_write(UC_ARM_REG_R0, n)
        elif rel == 0x080:  # Fsys_Read(handle, buf, len)
            assert uc.reg_read(UC_ARM_REG_R0) == 42
            buf_va = uc.reg_read(UC_ARM_REG_R1)
            n = uc.reg_read(UC_ARM_REG_R2)
            chunk = bytes(sd_file[sd_pos : sd_pos + n])
            if chunk:
                uc.mem_write(buf_va, chunk)
            sd_pos += len(chunk)
            uc.reg_write(UC_ARM_REG_R0, len(chunk))
        elif rel == 0x040:  # Fsys_Close(handle)
            assert uc.reg_read(UC_ARM_REG_R0) == 42
            uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_PC, lr)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=FSYS_RX_BASE, end=FSYS_RX_BASE + 0x200)

    maps_data = (
        f"{FSYS_RX_BASE:08x}-{FSYS_RX_BASE+0x62000:08x} r-xp 00000000 00:00 0 /usr/lib/libInfraFsys.so\n"
        f"{FSYS_RW_BASE:08x}-{FSYS_RW_BASE+0x50000:08x} rw-p 00062000 00:00 0 /usr/lib/libInfraFsys.so\n"
    ).encode("ascii")
    maps_pos = 0

    def hook_intr(uc: Uc, intno: int, _u: object) -> None:
        nonlocal maps_pos
        assert intno == 2
        nr = uc.reg_read(UC_ARM_REG_R7)
        if nr == 5:
            p = read_cstr(uc.reg_read(UC_ARM_REG_R0))
            if p == "/proc/self/maps":
                maps_pos = 0
                uc.reg_write(UC_ARM_REG_R0, 9)
            else:
                uc.reg_write(UC_ARM_REG_R0, 3)
        elif nr == 3:
            fd = uc.reg_read(UC_ARM_REG_R0)
            dst = uc.reg_read(UC_ARM_REG_R1)
            cnt = uc.reg_read(UC_ARM_REG_R2)
            if fd == 9:
                chunk = maps_data[maps_pos : maps_pos + cnt]
                if chunk:
                    uc.mem_write(dst, chunk)
                maps_pos += len(chunk)
                uc.reg_write(UC_ARM_REG_R0, len(chunk))
            else:
                uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 4:
            uc.reg_write(UC_ARM_REG_R0, uc.reg_read(UC_ARM_REG_R2))
        elif nr == 6:
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise AssertionError(f"Unexpected syscall {nr}")

    mu.hook_add(UC_HOOK_INTR, hook_intr)

    bss_va = CODE_BASE + get_sym("__smod_bss")
    de_on = CODE_BASE + (get_sym("de_on") | 1)
    de_proc = CODE_BASE + (get_sym("de_process_raw_info_area") | 1)

    raw_info_va = DATA_BASE
    src_va = DATA_BASE + 0x1000
    buf_va = DATA_BASE + 0x2000
    W, H = 64, 4

    def setup_raw(data: bytes, comp: int = 1) -> None:
        mu.mem_write(raw_info_va + 0x104, struct.pack("<I", src_va))
        mu.mem_write(raw_info_va + 0x110, struct.pack("<II", buf_va, len(data)))
        mu.mem_write(src_va + 0x00, struct.pack("<H", W))
        mu.mem_write(src_va + 0x04, struct.pack("<H", H))
        mu.mem_write(src_va + 0x08, struct.pack("<H", 14 if comp == 32767 else 16))
        mu.mem_write(src_va + 0x0C, struct.pack("<H", comp))
        mu.mem_write(src_va + 0x38, struct.pack("<H", 2 if comp == 32767 else 1))
        mu.mem_write(buf_va, data)

    def call(fn: int, arg: int) -> None:
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
        mu.reg_write(UC_ARM_REG_R0, arg)
        mu.emu_start(fn, STOP_ADDR)

    # 1. Shot 1 saves intact Frame A on D: (/dev/mmca)
    frame_a = [512 + 1000] * (W * H)
    frame_b = [512 + 3000] * (W * H)
    mu.mem_write(bss_va + 4, bytes([0, 0, 0]))  # 2-Shot Auto, 50/50 Avg, Match Input
    call(de_on, 1)
    raw_a = struct.pack(f"<{W*H}H", *frame_a)
    raw_b = struct.pack(f"<{W*H}H", *frame_b)
    setup_raw(raw_a, comp=1)
    call(de_proc, raw_info_va)
    assert bytes(mu.mem_read(buf_va, len(raw_a))) == raw_a
    assert struct.unpack("<I", mu.mem_read(bss_va + 16, 4))[0] == 1
    assert opened_paths[-1] == "D:/GYROLOG/DEXP_A.R14"
    print("  [PASS] 1/5 Shot 1 saves Frame A via Fsys_Open(path,&h,0x06) on /dev/mmca (D:)")

    # 2. Shot 2 blends 50/50 Avg (2512) & auto-resets
    setup_raw(raw_b, comp=1)
    call(de_proc, raw_info_va)
    got_b = list(struct.unpack(f"<{W*H}H", mu.mem_read(buf_va, W * H * 2)))
    assert all(p == 512 + 2000 for p in got_b), got_b[0]
    assert struct.unpack("<I", mu.mem_read(bss_va + 16, 4))[0] == 0
    print("  [PASS] 2/5 Shot 2 50/50 Avg bit-exact (2512) & 2-Shot Auto resets")

    # 3. Hold Frame A + Additive (4512) persists A
    mu.mem_write(bss_va + 4, bytes([1, 2, 0]))
    setup_raw(raw_a, comp=1)
    call(de_proc, raw_info_va)
    setup_raw(raw_b, comp=1)
    call(de_proc, raw_info_va)
    got_add = list(struct.unpack(f"<{W*H}H", mu.mem_read(buf_va, W * H * 2)))
    assert all(p == 512 + 4000 for p in got_add), got_add[0]
    assert struct.unpack("<I", mu.mem_read(bss_va + 16, 4))[0] == 1
    print("  [PASS] 3/5 Hold Frame A + Additive bit-exact (4512) & persists A")

    # 4. 14-bit ARW 2.3 cRAW round-trip save + blend (50/50 Avg)
    lut = build_lut()
    craw_a = b"".join(encode_arw2_row([512 + 1000] * W, lut) for _ in range(H))
    craw_b = b"".join(encode_arw2_row([512 + 3000] * W, lut) for _ in range(H))
    mu.mem_write(bss_va + 4, bytes([0, 0, 0]))
    call(de_on, 1)
    setup_raw(craw_a, comp=32767)
    call(de_proc, raw_info_va)
    setup_raw(craw_b, comp=32767)
    call(de_proc, raw_info_va)
    out_craw = bytes(mu.mem_read(buf_va, W * H))
    even_px = decode_arw2_block(out_craw[:16], lut)
    assert all(abs(p - (512 + 2000)) <= 8 for p in even_px), f"cRAW blend off: {even_px[:4]}"
    print("  [PASS] 4/5 14-bit ARW 2.3 cRAW round-trip save + blend matches ~2512 (+/-8)")

    # 5. Fail-closed bad Fsys prologue skips cleanly
    mu.mem_write(FSYS_RX_BASE + 0x140, b"\x00" * 16)
    setup_raw(raw_b, comp=1)
    call(de_proc, raw_info_va)
    assert bytes(mu.mem_read(buf_va, len(raw_b))) == raw_b
    print("  [PASS] 5/5 Fail-closed Fsys prologue mismatch leaves buffer untouched")

    print("ALL 5/5 DOUBLE_EXPOSURE UNICORN CHECKS PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
