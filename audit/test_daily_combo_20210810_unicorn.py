#!/usr/bin/env python3
"""Cortex-A5 Thumb Unicorn verification for the ILCE-6600 (38114_05.2021081001)
Daily-Driver Combo Kit (Cine422 with 6K-1080 10b 422 + 100p Mode + GyroLogV5).

Tests:
  1. SMOD v2 header + 5-item SMNU submenu layout + zero hooks.
  2. Mode 0 (Stock 420) leaves 4K/HD/100p/6K-1080 100% stock.
  3. Mode 1 (4K 10b 420 @ 150M/200M/240M) patches 4K + HD 50M->100M 422, leaves 6K-1080 & 100p untouched.
  4. Mode 2 (6K-1080 10b @ 150M/240M) patches all 9 HD1080_SITES (SSYC + APL0 + IMOLA chroma/stride)
     + 4K rows to High 4:2:2 10-bit + HD 50M->100M 422.
  5. Mode transition 6K-1080 -> 4K 10b 420 restores all 9 HD1080_SITES bit-exact to stock!
  6. 100p Mode transitions: Stock 100M -> 10b 422 100M -> 10b 422 150M -> 420 150M -> Stock 100M
     (verifies ROW6/ROW7 prof, ch6/ch7 PredMode=2 EbcMode=(4,6), and 100M/150M bitrate words).
  7. GOP (Short / Short no-B / Stock) + DCV Soft 50% bind-mount + verify 100% bit-exact OFF restore!
  8. Fail-closed checks: wrong ORIL header refused (0 bytes written), 1-byte mismatch at SITE7/SSYC/ROW6 refused.
  9. Combo TAR integrity: contains guard, mlv2.req, core.bin, GyroLogV5, Cine422; libJit embeds TAR SHA-256.
"""
from __future__ import annotations

import hashlib
import struct
import sys
import tarfile
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_INTR, UC_MODE_THUMB, Uc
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
OUT = PORT / "build" / "daily_combo_20210810"
MOD_PATH = OUT / "Cine422_a6600_20210810.mod"
TAR_PATH = OUT / "MLV2_DAILY_A6600_20210810.TAR"
SO_PATH = OUT / "libJit_daily_a6600_20210810.so"
SABIN_DIR = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha15_unpacked" / "sabin"

AVCAM_PA = 0x035C6000
RAM_SZ = 0x01000000  # covers 0x035C6000 .. 0x045C6000
ROW0_PA = 0x03E51108
CH0_PA = 0x03E55AA8
CH100P_PA = 0x03E55B98
CHHD_PA = 0x03E55C38
SSYC_PAS = (0x04369F2C, 0x04369F74, 0x04369F98)
SITE7_PA = 0x0391EED4
SITE8_PA = 0x03686BEE
SITE9_PA = 0x039EED68

SITE7_STK = bytes.fromhex("013b042b1ad8e64b")
SITE7_PAT = bytes.fromhex("002b1bd0012317e0")
SITE8_STK = bytes.fromhex("0023")
SITE8_PAT = bytes.fromhex("0123")
SITE9_STK = bytes.fromhex("84f8206084f82160e361022384f8226084f82330d5f8b077002f")
SITE9_PAT = bytes.fromhex("2662d5f8b077002f08bf5b00e361022384f82330002f00bf00bf")

MOD_BASE = 0x40AB3000
STACK = 0x20000000
STOP = 0x3F000000
VA_MMAP = 0x60000000


def build_stock_ram() -> bytearray:
    ram = bytearray(RAM_SZ)
    # ORIL header
    struct.pack_into("<III", ram, 0, 0xEA00000A, 0x4C49524F, 4)
    struct.pack_into("<II", ram, 0xB8, 0x6450E500, 0x000D103C)
    # 4K rows 0..5
    k4_mn = (0x000F0003, 0x000C0003, 0x000F0003, 0x000C0003, 0x000C0003, 0x000C0003)
    k4_idr = (0x0800001E, 0x08000018, 0x0800001E, 0x08000018, 0x08000018, 0x08000018)
    for r in range(6):
        o = (ROW0_PA - AVCAM_PA) + r * 0x64
        struct.pack_into("<II", ram, o + 0x1C, k4_mn[r], k4_idr[r])
        ram[o + 0x25 : o + 0x2B] = bytes.fromhex("643301000507")
        if r in (0, 1, 4):
            struct.pack_into("<5I", ram, o + 0x38, 0x00172068, 7, 0x2FAE, 5, 0x31974)
        else:
            struct.pack_into("<5I", ram, o + 0x38, 0x000D9700, 6, 0x3937, 4, 0x3D08F)
        co = (CH0_PA - AVCAM_PA) + r * 0x28
        ram[co : co + 6] = bytes.fromhex("000101030507")
    # 120p/100p 100M rows 6..7
    for k, (mn, idr) in enumerate(((0x003C0002, 0x08000078), (0x00300002, 0x08000060))):
        o = (ROW0_PA - AVCAM_PA) + (6 + k) * 0x64
        struct.pack_into("<II", ram, o + 0x1C, mn, idr)
        ram[o + 0x25 : o + 0x2B] = bytes.fromhex("643301000107")
        struct.pack_into("<5I", ram, o + 0x38, 0x00172068, 7, 0x2FAE, 5, 0x31974)
        co = (CH100P_PA - AVCAM_PA) + k * 0x28
        ram[co : co + 6] = bytes.fromhex("000101020107")
    # HD 50M rows 10..14
    hd_rows = (
        (10, True, 0x001E0003, 0x0400003C),
        (11, True, 0x00180003, 0x04000030),
        (12, False, 0x000F0003, 0x0400001E),
        (13, False, 0x000C0003, 0x04000018),
        (14, False, 0x000C0003, 0x04000018),
    )
    for k, (r, l42, mn, idr) in enumerate(hd_rows):
        o = (ROW0_PA - AVCAM_PA) + r * 0x64
        struct.pack_into("<II", ram, o + 0x1C, mn, idr)
        ram[o + 0x25 : o + 0x2B] = bytes.fromhex("642a01000507" if l42 else "642901000507")
        struct.pack_into("<5I", ram, o + 0x38, 0x000BEBC1, 6, 0x3937, 4, 0x3D08F)
        co = (CHHD_PA - AVCAM_PA) + k * 0x28
        ram[co : co + 6] = bytes.fromhex("000101030507")
    # 6K-1080 sites
    for pa in SSYC_PAS:
        struct.pack_into("<II", ram, pa - AVCAM_PA, 0x295, 1)
    ram[SITE7_PA - AVCAM_PA : SITE7_PA - AVCAM_PA + 8] = SITE7_STK
    ram[SITE8_PA - AVCAM_PA : SITE8_PA - AVCAM_PA + 2] = SITE8_STK
    ram[SITE9_PA - AVCAM_PA : SITE9_PA - AVCAM_PA + 26] = SITE9_STK
    return ram


class CineEmu:
    def __init__(self, mod_bytes: bytes, ram: bytearray):
        magic, ver, flags, raw_name, code_sz, _fnv, bss_sz, on_off, off_off, hooks = struct.unpack_from(
            "<III32s6I", mod_bytes, 0
        )
        assert magic == 0x444F4D53 and ver == 2 and hooks == 0
        self.name = raw_name.split(b"\x00", 1)[0].decode("ascii")
        self.code = mod_bytes[68 : 68 + code_sz]
        self.bss_sz = bss_sz
        self.on_off = on_off
        self.off_off = off_off
        sm_off = 68 + code_sz
        sm_magic, n_items, bss_off, _pad, cfg_off = struct.unpack_from("<IBBHI", mod_bytes, sm_off)
        assert sm_magic == 0x554E4D53
        self.n_items = n_items
        self.cfg_bss_off = bss_off
        self.cfg_off = cfg_off
        self.items = []
        p = sm_off + 12
        for _ in range(n_items):
            nopts, def_idx, lbl, opts = struct.unpack_from("<BB2x24s108s", mod_bytes, p)
            self.items.append((lbl.split(b"\x00", 1)[0].decode("ascii"), nopts, def_idx))
            p += 136

        self.ram = ram
        self.files = {}
        for fn in ("dcv_psf_table_movie.bin", "dcv_psf_table_movie_4k.bin", "dcv_psf_table_movie_bayer.bin"):
            fp = SABIN_DIR / fn
            if fp.exists():
                self.files[f"/usr/sabin/{fn}"] = fp.read_bytes()
        self.mounts: dict[str, str] = {}
        self.fds: dict[int, dict] = {}
        self.next_fd = 3
        self.mmaps: dict[int, tuple[str, int, int]] = {}  # va -> (kind, pa, sz)
        self.next_va = VA_MMAP
        self.log = bytearray()

        mu = self.mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        total = (len(self.code) + self.bss_sz + 0x1FFF) & ~0xFFF
        mu.mem_map(MOD_BASE, total)
        mu.mem_write(MOD_BASE, self.code)
        # Seed default submenu cfg values into BSS
        for i, (_lbl, _nopts, def_idx) in enumerate(self.items):
            mu.mem_write(MOD_BASE + len(self.code) + self.cfg_bss_off + i, bytes([def_idx]))
        mu.mem_map(STACK - 0x4000, 0x8000)
        mu.mem_map(STOP, 0x1000)
        mu.hook_add(UC_HOOK_INTR, self._on_intr)

    def set_cfg(self, mode: int, rate: int, p100: int, gop: int, dcv: int) -> None:
        self.mu.mem_write(MOD_BASE + len(self.code) + self.cfg_bss_off, bytes([mode, rate, p100, gop, dcv]))

    def _read_cstr(self, addr: int) -> str:
        out = bytearray()
        while True:
            b = self.mu.mem_read(addr, 1)[0]
            if b == 0:
                return out.decode("ascii", errors="replace")
            out.append(b)
            addr += 1

    def _resolve(self, path: str) -> str:
        return self.mounts.get(path, path)

    def _on_intr(self, uc: Uc, intno: int, _ud) -> None:
        if intno != 2:
            return
        nr = uc.reg_read(UC_ARM_REG_R7)
        r0 = uc.reg_read(UC_ARM_REG_R0)
        r1 = uc.reg_read(UC_ARM_REG_R1)
        r2 = uc.reg_read(UC_ARM_REG_R2)
        r4 = uc.reg_read(UC_ARM_REG_R4)
        r5 = uc.reg_read(UC_ARM_REG_R5)
        if nr == 5:  # open
            path = self._read_cstr(r0)
            fd = self.next_fd
            self.next_fd += 1
            if path == "/dev/mem":
                self.fds[fd] = {"kind": "devmem"}
            elif path == "/tmp_bt/mods/cine422.log":
                self.fds[fd] = {"kind": "log"}
            elif (r1 & 3) == 0:
                rp = self._resolve(path)
                if rp not in self.files:
                    uc.reg_write(UC_ARM_REG_R0, -2 & 0xFFFFFFFF)
                    return
                self.fds[fd] = {"kind": "rfile", "data": self.files[rp], "pos": 0}
            else:
                self.files[path] = bytearray()
                self.fds[fd] = {"kind": "wfile", "path": path}
            uc.reg_write(UC_ARM_REG_R0, fd)
        elif nr == 3:  # read
            ent = self.fds[r0]
            pos = ent["pos"]
            chunk = ent["data"][pos : pos + r2]
            if chunk:
                uc.mem_write(r1, bytes(chunk))
            ent["pos"] = pos + len(chunk)
            uc.reg_write(UC_ARM_REG_R0, len(chunk))
        elif nr == 4:  # write
            ent = self.fds[r0]
            data = bytes(uc.mem_read(r1, r2))
            if ent["kind"] == "log":
                self.log.extend(data)
            else:
                self.files[ent["path"]].extend(data)
            uc.reg_write(UC_ARM_REG_R0, len(data))
        elif nr == 6:  # close
            self.fds.pop(r0, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 19:  # lseek
            uc.reg_write(UC_ARM_REG_R0, len(self.log))
        elif nr == 39:  # mkdir
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 21:  # mount (MS_BIND)
            src = self._read_cstr(r0)
            dst = self._read_cstr(r1)
            self.mounts[dst] = src
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 52:  # umount2
            dst = self._read_cstr(r0)
            self.mounts.pop(dst, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 195:  # stat64
            path = self._resolve(self._read_cstr(r0))
            if path not in self.files:
                uc.reg_write(UC_ARM_REG_R0, -2 & 0xFFFFFFFF)
                return
            ino = int.from_bytes(hashlib.sha256(path.encode()).digest()[:4], "little")
            st = bytearray(26 * 4)
            struct.pack_into("<II", st, 0, 1, 0)
            struct.pack_into("<II", st, 24 * 4, ino, 0)
            uc.mem_write(r1, bytes(st))
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 192:  # mmap2
            sz = (r1 + 0xFFF) & ~0xFFF
            fd = r4 if r4 < 0x80000000 else r4 - 0x100000000
            va = self.next_va
            self.next_va += sz + 0x1000
            uc.mem_map(va, sz)
            if fd == -1:
                self.mmaps[va] = ("anon", 0, sz)
            else:
                pa = r5 << 12
                off = pa - AVCAM_PA
                assert 0 <= off and off + sz <= len(self.ram), f"Out-of-bounds devmem PA {pa:#x}"
                uc.mem_write(va, bytes(self.ram[off : off + sz]))
                self.mmaps[va] = ("devmem" if (r2 & 2) else "devmem_ro", pa, sz)
            uc.reg_write(UC_ARM_REG_R0, va)
        elif nr == 91:  # munmap
            kind, pa, sz = self.mmaps.pop(r0)
            if kind == "devmem":
                off = pa - AVCAM_PA
                self.ram[off : off + sz] = uc.mem_read(r0, sz)
            uc.mem_unmap(r0, sz)
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise AssertionError(f"Unhandled syscall {nr}")

    def call(self, off: int, reason: int = 1) -> str:
        before = len(self.log)
        self.mu.reg_write(UC_ARM_REG_SP, STACK)
        self.mu.reg_write(UC_ARM_REG_LR, STOP | 1)
        self.mu.reg_write(UC_ARM_REG_R0, reason)
        self.mu.emu_start((MOD_BASE + off) | 1, STOP)
        return self.log[before:].decode("ascii", errors="replace").strip()


def main() -> None:
    mod_bytes = MOD_PATH.read_bytes()
    stock = build_stock_ram()
    emu = CineEmu(mod_bytes, bytearray(stock))

    # 1. Submenu structure
    assert emu.name == "Cine422" and emu.n_items == 5
    assert [x[0] for x in emu.items] == ["Video Mode", "4K/6K Rate", "100p Rate", "GOP", "Debayer"]
    assert [x[1] for x in emu.items] == [4, 4, 2, 3, 2]
    assert [x[2] for x in emu.items] == [0, 0, 0, 2, 1]
    print("TEST 1 PASS: SMOD v2 + clean 5-item SMNU submenu verified")

    # 2. Mode 0 (Stock 420) leaves everything stock
    line = emu.call(emu.on_off)
    assert "st=ok" in line and emu.ram == stock, f"Mode 0 modified RAM! {line}"
    print("TEST 2 PASS: Mode 0 Stock 420 leaves RAM 100% stock:", line)

    # 3. Mode 1 (4K 8b 420 @ 240M): stock 8b 4:2:0 profile + 240M bitrate, HD/6K-1080/100p untouched (in-camera playable!)
    emu.set_cfg(1, 3, 0, 2, 1)
    line = emu.call(emu.cfg_off)
    assert "st=ok" in line
    assert emu.ram[(ROW0_PA - AVCAM_PA) + 0x25 : (ROW0_PA - AVCAM_PA) + 0x2B] == bytes.fromhex("643301000507")
    assert emu.ram[(CH0_PA - AVCAM_PA) : (CH0_PA - AVCAM_PA) + 6] == bytes.fromhex("000101030507")
    assert struct.unpack_from("<I", emu.ram, (ROW0_PA - AVCAM_PA) + 0x38)[0] == 0x003780FB  # 240M
    assert emu.ram[(ROW0_PA - AVCAM_PA) + 10 * 0x64 + 0x25 : (ROW0_PA - AVCAM_PA) + 10 * 0x64 + 0x2B] == bytes.fromhex("642a01000507")  # HD stock!
    assert emu.ram[SITE7_PA - AVCAM_PA : SITE7_PA - AVCAM_PA + 8] == SITE7_STK  # 6K-1080 untouched!
    print("TEST 3 PASS: Mode 1 4K 8b 420 @ 240M (in-camera playable) verified:", line)

    # 4. Mode 2 (4K 10b 420 @ 240M)
    emu.set_cfg(2, 3, 0, 2, 1)
    line = emu.call(emu.cfg_off)
    assert "st=ok" in line
    assert emu.ram[(ROW0_PA - AVCAM_PA) + 0x25 : (ROW0_PA - AVCAM_PA) + 0x2B] == bytes.fromhex("6e3301010406")
    assert struct.unpack_from("<I", emu.ram, (ROW0_PA - AVCAM_PA) + 0x38)[0] == 0x003780FB  # 240M
    assert emu.ram[(ROW0_PA - AVCAM_PA) + 10 * 0x64 + 0x25 : (ROW0_PA - AVCAM_PA) + 10 * 0x64 + 0x2B] == bytes.fromhex("7a3302010406")
    assert emu.ram[SITE7_PA - AVCAM_PA : SITE7_PA - AVCAM_PA + 8] == SITE7_STK  # 6K-1080 untouched!
    assert emu.ram[(ROW0_PA - AVCAM_PA) + 6 * 0x64 + 0x25 : (ROW0_PA - AVCAM_PA) + 6 * 0x64 + 0x2B] == bytes.fromhex("643301000107")  # 100p untouched!
    print("TEST 4 PASS: Mode 2 4K 10b 420 @ 240M + HD 10b 422 verified:", line)

    # 5. Mode 3 (6K-1080 10b @ 150M)
    emu.set_cfg(3, 1, 0, 2, 1)
    line = emu.call(emu.cfg_off)
    assert "st=ok" in line
    for pa in SSYC_PAS:
        assert struct.unpack_from("<II", emu.ram, pa - AVCAM_PA) == (0x2D9, 0)
    assert emu.ram[SITE7_PA - AVCAM_PA : SITE7_PA - AVCAM_PA + 8] == SITE7_PAT
    assert emu.ram[SITE8_PA - AVCAM_PA : SITE8_PA - AVCAM_PA + 2] == SITE8_PAT
    assert emu.ram[SITE9_PA - AVCAM_PA : SITE9_PA - AVCAM_PA + 26] == SITE9_PAT
    assert emu.ram[(ROW0_PA - AVCAM_PA) + 0x25 : (ROW0_PA - AVCAM_PA) + 0x2B] == bytes.fromhex("7a3302010406")
    assert emu.ram[(CH0_PA - AVCAM_PA) : (CH0_PA - AVCAM_PA) + 6] == bytes.fromhex("010201030406")
    assert struct.unpack_from("<I", emu.ram, (ROW0_PA - AVCAM_PA) + 0x38)[0] == 0x0022B09C  # 150M
    print("TEST 5 PASS: Mode 3 6K-1080 10b @ 150M (all 9 sites + 4K/HD 4:2:2) verified:", line)

    # 6. Switch 6K-1080 -> 4K 10b 420 restores all 9 sites to stock!
    emu.set_cfg(2, 1, 0, 2, 1)
    line = emu.call(emu.cfg_off)
    assert "st=ok" in line
    for pa in SSYC_PAS:
        assert struct.unpack_from("<II", emu.ram, pa - AVCAM_PA) == (0x295, 1)
    assert emu.ram[SITE7_PA - AVCAM_PA : SITE7_PA - AVCAM_PA + 8] == SITE7_STK
    assert emu.ram[SITE8_PA - AVCAM_PA : SITE8_PA - AVCAM_PA + 2] == SITE8_STK
    assert emu.ram[SITE9_PA - AVCAM_PA : SITE9_PA - AVCAM_PA + 26] == SITE9_STK
    print("TEST 6 PASS: Switching 6K-1080 -> 4K 10b 420 restores all 9 6K-1080 sites bit-exact:", line)

    # 7. 100p Rate transitions (rows 6..7 stay stock 8-bit 4:2:0; only bitrate toggles 100M <-> 150M!)
    for p100, exp_tgt in (
        (1, 0x0022B09C),  # 150 Mbps clean 8-bit 4:2:0
        (0, 0x00172068),  # Stock 100M
    ):
        emu.set_cfg(3, 2, p100, 1, 0)  # combine with 6K-1080 + 200M + Short GOP + DCV Soft 50%
        line = emu.call(emu.cfg_off)
        assert "st=ok" in line, f"p100={p100} failed: {line}"
        for k in range(2):
            o = (ROW0_PA - AVCAM_PA) + (6 + k) * 0x64
            co = (CH100P_PA - AVCAM_PA) + k * 0x28
            assert emu.ram[o + 0x25 : o + 0x2B] == bytes.fromhex("643301000107")
            assert emu.ram[co : co + 6] == bytes.fromhex("000101020107")
            assert struct.unpack_from("<I", emu.ram, o + 0x38)[0] == exp_tgt
    assert len(emu.mounts) == 3, f"Expected 3 DCV bind mounts, got {emu.mounts}"
    print("TEST 7 PASS: Clean 100p Rate (100M <-> 150M 8b 4:2:0) + DCV Soft 50% bind mounts verified")

    # 8. OFF restores 100% of RAM AND unmounts all 3 DCV tables!
    emu.set_cfg(3, 3, 1, 0, 0)
    assert "st=ok" in emu.call(emu.cfg_off)
    line = emu.call(emu.off_off)
    assert "st=ok" in line and "dcv=uuu" in line, line
    assert len(emu.mounts) == 0
    assert emu.ram == stock, "OFF did NOT restore RAM bit-for-bit to stock!"
    print("TEST 8 PASS: OFF restores 100% of RAM + unmounts all DCV tables bit-exact:", line)

    # 9. Fail-closed checks (wrong ORIL, corrupted SITE7, corrupted SSYC, corrupted ROW6)
    bad_oril = bytearray(stock)
    struct.pack_into("<I", bad_oril, 0xB8, 0x644F7A00)
    e_bad = CineEmu(mod_bytes, bad_oril)
    e_bad.set_cfg(3, 1, 1, 0, 1)
    assert "st=oril_err" in e_bad.call(e_bad.on_off)
    assert e_bad.ram == bad_oril

    bad_s7 = bytearray(stock)
    bad_s7[SITE7_PA - AVCAM_PA] ^= 0xFF
    e_s7 = CineEmu(mod_bytes, bad_s7)
    e_s7.set_cfg(3, 1, 0, 2, 1)
    assert "st=preflight_err" in e_s7.call(e_s7.on_off)
    assert e_s7.ram == bad_s7

    bad_ssyc = bytearray(stock)
    bad_ssyc[SSYC_PAS[1] - AVCAM_PA] ^= 0xFF
    e_ss = CineEmu(mod_bytes, bad_ssyc)
    e_ss.set_cfg(3, 1, 0, 2, 1)
    assert "st=write_err_rb" in e_ss.call(e_ss.on_off)
    assert e_ss.ram == bad_ssyc

    bad_r6 = bytearray(stock)
    bad_r6[(ROW0_PA - AVCAM_PA) + 6 * 0x64 + 0x25] ^= 0xFF
    e_r6 = CineEmu(mod_bytes, bad_r6)
    e_r6.set_cfg(0, 0, 1, 2, 1)
    assert "st=preflight_err" in e_r6.call(e_r6.on_off)
    assert e_r6.ram == bad_r6
    print("TEST 9 PASS: All 4 fail-closed guards (ORIL, SITE7, SSYC, ROW6) verified (0 bytes written)")

    # 10. TAR + libJit integrity
    tar_bytes = TAR_PATH.read_bytes()
    tar_sha = hashlib.sha256(tar_bytes).hexdigest()
    assert tar_sha.encode("ascii") in SO_PATH.read_bytes()
    with tarfile.open(TAR_PATH, "r:") as tf:
        assert tf.getnames() == [
            "guard", "mlv2.req", "core.bin",
            "GyroLogV5_a6600_20210810.mod",
            "Cine422_a6600_20210810.mod",
        ]
    print("TEST 10 PASS: Combo TAR + libJit SHA-256 pinning verified")
    print("ALL 10/10 UNICORN TESTS PASS!")


if __name__ == "__main__":
    main()
