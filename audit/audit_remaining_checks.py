#!/usr/bin/env python3
"""Finish remaining offline checks for ILCE-6600 (FW 1.10):
  1. accel.ko: find exact thread name passed to osal_create_waitable_thread (check psm_dig_level_m!).
  2. libJiritsu.so: exact cmd_mask check, dlopen flags, mount/umount paths, max file size, '..' check.
  3. IMX284 19 modes with uint32 DRIVE_KEYS and full field dump (check prism-research imx284 docs).
  4. Check OpenGate LCD desqueeze (VphCalcPanelAutoAspectBars) & dcv_soft & movie_nr signatures on ILCE-6600!
  5. Check RTMD / Gyro metadata inside libmpr.so (lowercase/UTF-16/fourcc 'rtmd', 'meta', 'mett').
"""
from __future__ import annotations

import json
import re
import struct
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
UNPACKED = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
N15 = UNPACKED / "nflasha15_unpacked"


def check_accel_thread_name() -> None:
    print("=== 1. ACCEL.KO THREAD NAME ===")
    ko = N15 / "kmod" / "accel.ko"
    data = ko.read_bytes()
    with ko.open("rb") as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if "rodata" in sec.name:
                sd = sec.data()
                strs = [s.decode("latin1", "replace") for s in re.findall(rb"[ -~]{5,40}", sd)]
                print(f"  {sec.name}: {strs[:40]}")
        # Find calls to osal_create_waitable_thread
        symtab = elf.get_section_by_name(".symtab")
        text = elf.get_section_by_name(".text")
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        for relsec in elf.iter_sections():
            if relsec.name == ".rel.text":
                for r in relsec.iter_relocations():
                    sym = symtab.get_symbol(r["r_info_sym"])
                    if sym.name == "osal_create_waitable_thread":
                        off = r["r_offset"]
                        print(f"  call site to osal_create_waitable_thread at .text+{off:#x}")
                        t = text.data()
                        for ins in md.disasm(t[max(0, off - 0x20) : off + 0x10], max(0, off - 0x20)):
                            print(f"    {ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    # Also search for "dig_level" across ALL nflasha15 files
    hits = []
    for p in N15.rglob("*"):
        if p.is_file() and p.stat().st_size < 25 * 1024 * 1024:
            try:
                if b"dig_level" in p.read_bytes():
                    hits.append(str(p.relative_to(N15)))
            except OSError:
                pass
    print("  'dig_level' in nflasha15:", hits)


def check_libjiritsu_facts() -> None:
    print("\n=== 2. LIBJIRITSU.SO FACTS ===")
    p = N15 / "lib" / "libJiritsu.so"
    data = p.read_bytes()
    md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_t.skipdata = True

    print("  -- jit_thread 0x7540..0x75a0 --")
    for i in md_t.disasm(data[0x7540:0x75A0], 0x7540):
        print(f"    {i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}")

    print("  -- adj_cmd_set_file2 dlopen region 0x5d80..0x5de8 --")
    for i in md_t.disasm(data[0x5D80:0x5DE8], 0x5D80):
        print(f"    {i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}")

    # Resolve literal pool strings in cmd_mount (0x64f0..0x6580)
    print("  -- cmd_mount strings/literals --")
    for i in md_t.disasm(data[0x64F8:0x6550], 0x64F8):
        if i.mnemonic in ("ldr", "blx", "bl"):
            print(f"    {i.address:#x}: {i.mnemonic} {i.op_str}")
    # Check 0x9490..0x9500 for /tmp/jiritsu strings
    print("  -- raw strings around 0x90d0..0x9100 (/tmp/jmode) --")
    print("   ", repr(data[0x90D0:0x9100]))
    print("  -- raw strings around 0x948c..0x94c0 --")
    print("   ", repr(data[0x948C:0x94C0]))
    # Check adj_cmd_set_file_path max_size literal
    print("  -- adj_cmd_set_file_path 0x52c0..0x5380 (cmp/max_size) --")
    for i in md_t.disasm(data[0x52C0:0x5380], 0x52C0):
        if i.mnemonic in ("cmp", "movw", "mov.w", "blx"):
            print(f"    {i.address:#x}: {i.mnemonic} {i.op_str}")


def check_imx284_full() -> None:
    print("\n=== 3. IMX284 19 MODES (ILCE-6600 av-cam.bin) ===")
    avcam = list(UNPACKED.rglob("av-cam.bin"))[0].read_bytes()
    base = 0x635C6000
    keys_off = 0x63E2E68C - base
    rows_off = 0x63E2E0E8 - base
    keys = struct.unpack_from("<19I", avcam, keys_off)
    print(f"  DRIVE_KEYS (u32[19]): {[hex(k) for k in keys]}")
    for m in range(19):
        row = avcam[rows_off + m * 0x4C : rows_off + (m + 1) * 0x4C]
        # Dump key fields (offsets known/observed: +0x3c=vactive u16, scan for hactive ~6000/4000/3000/2000/1920)
        u16s = struct.unpack_from("<38H", row, 0)
        u32s = struct.unpack_from("<19I", row, 0)
        vact = u16s[0x3C // 2]
        # Check nearby uint32s/uint16s that match 6000/3000/2000/4000/etc.
        print(f"  M{m:02d} key={keys[m]:#04x} vact={vact:4d} u32[0..5]={[hex(x) for x in u32s[0:5]]} +0x34..+0x48={u16s[26:36]}")


def check_extra_mod_signatures() -> None:
    print("\n=== 4. EXTRA MOD SIGNATURES ON ILCE-6600 ===")
    avcam = list(UNPACKED.rglob("av-cam.bin"))[0].read_bytes()
    libmpr = list(UNPACKED.rglob("libmpr.so"))[0].read_bytes()

    # Check VphCalcPanelAutoAspectBars (LCD 3:2 desqueeze) signature from ILCE-6400 8.2.6.0
    # E0896/og-lcd-desqueeze-spec: check for string "VphCalcPanelAutoAspectBars" or nearby
    for pat in (b"VphCalcPanelAutoAspectBars", b"CalcPanelAutoAspect", b"CAMNRMOV", b"CAMNRSTL",
                b"SLog3", b"S-Log3", b"rtmd", b"RTMD", b"mett", b"mebx", b"twos", b"avc1", b"avcC"):
        in_av = avcam.find(pat)
        in_mp = libmpr.find(pat)
        if in_av >= 0 or in_mp >= 0:
            print(f"  pattern {pat.decode()!r:28s}: av-cam={hex(in_av) if in_av>=0 else '-':>10s}  libmpr={hex(in_mp) if in_mp>=0 else '-':>10s}")

    # Check all strings containing "AspectBars" or "VphCalc" in av-cam
    hits = sorted({x.decode("latin1", "replace") for x in re.findall(rb"[A-Za-z0-9_]{3,50}(?:AspectBars|VphCalc|AutoAspect)[A-Za-z0-9_]{0,30}", avcam)})
    print("  AspectBars/VphCalc strings:", hits)


def check_dcv_tables() -> None:
    print("\n=== 5. DCV TABLES & MOVIE_NR / SLOG3 ===")
    sabin = N15 / "sabin"
    for fn in ("dcv_psf_table_movie.bin", "dcv_psf_table_movie_4k.bin", "dcv_psf_table_movie_bayer.bin"):
        p = sabin / fn
        if p.exists():
            b = p.read_bytes()
            h = 0x811C9DC5
            for x in b:
                h = ((h ^ x) * 0x01000193) & 0xFFFFFFFF
            print(f"  {fn}: {len(b)} B, fnv1a32={h:#010x}")


if __name__ == "__main__":
    check_accel_thread_name()
    check_libjiritsu_facts()
    check_imx284_full()
    check_extra_mod_signatures()
    check_dcv_tables()
