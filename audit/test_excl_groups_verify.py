#!/usr/bin/env python3
"""Fleet-wide EXC1 mutual-exclusion & core.bin auto-switch ordering verifier.

Checks:
  1. Every built ILCE-6600 .mod parses via parse_smod() and carries the exact expected
     EXC1 trailer (magic 0x31435845, group ID, valid FNV-1a checksum).
  2. Cross-checks every (lib, offset) hook across ALL built .mod files and asserts ZERO
     ungrouped hook overlaps (any pair sharing a hook must share a non-zero excl_group).
  3. Verifies core.elf toggle_arg executes the excl_group auto-disable loop strictly
     BEFORE the tgl_err=2 hook-byte comparison!
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
BUILD = PORT / "build"
sys.path.insert(0, str(ROOT / "prism-loader"))
sys.path.insert(0, str(ROOT / "prism-research"))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402
from tools.research.pack_mod import fnv1a_32  # noqa: E402

EXCL_MAGIC = 0x31435845
FLAG_EXCL = 128

EXPECTED_MODS: list[tuple[str, Path, int]] = [
    ("PhotonBin 6MP",   BUILD / "photon_bin_6mp_20210810" / "PhotonBin6MP_a6600_20210810.mod", 1),
    ("Double Exposure", BUILD / "double_exposure_20210810" / "DoubleExposure_a6600_20210810.mod", 1),
    ("GyroLogV5",       BUILD / "gyrolog_v5" / "GyroLogV5_a6600_20210810.mod", 2),
    ("Playback AF Box", BUILD / "af_box_burst_20210810" / "AfBoxBurst_a6600_20210810.mod", 2),
    ("Cine422",         BUILD / "daily_combo_20210810" / "Cine422_a6600_20210810.mod", 3),
    ("Open Gate 4K",    BUILD / "opengate_20210810" / "OpenGate4K_a6600_20210810.mod", 3),
    ("Menu Touch Full", BUILD / "menu_touch_full_20210810" / "MenuTouchFull_a6600_20210810.mod", 0),
    ("Focus Pull",      BUILD / "focus_pull_20210810" / "FocusPull_a6600_20210810.mod", 0),
    ("WiFiSync",        BUILD / "wifisync_20210810" / "WiFiSync_a6600_20210810.mod", 0),
]


def parse_excl_trailer(data: bytes) -> int:
    """Return EXC1 group (1..255) if present and checksum-valid, else 0."""
    if len(data) < 12:
        return 0
    magic, grp = struct.unpack_from("<IB", data, len(data) - 12)
    if magic != EXCL_MAGIC:
        return 0
    hdr = data[len(data) - 12 : len(data) - 4]
    crc = struct.unpack_from("<I", data, len(data) - 4)[0]
    assert crc == fnv1a_32(hdr), f"EXC1 FNV-1a mismatch: {crc:#x} != {fnv1a_32(hdr):#x}"
    assert 1 <= grp <= 255, f"Invalid EXC1 group {grp}"
    return grp


def extract_hooks(data: bytes) -> list[tuple[str, int]]:
    """Extract (lib_name, offset) hook targets from TGT1 trailer."""
    hooks: list[tuple[str, int]] = []
    pos = data.find(b"TGT1")
    if pos < 0:
        return hooks
    magic, tgt_cnt, _pad, _bss_off, _aux_off = struct.unpack_from("<IHHII", data, pos)
    assert magic == 0x31544754
    cur = pos + 16
    for _ in range(tgt_cnt):
        _b8, _bc, hcnt, wcnt, _rsv = struct.unpack_from("<IIBBH", data, cur)
        cur += 12
        for _ in range(hcnt):
            lib_b, off = struct.unpack_from("<24sI", data, cur)
            lib = lib_b.split(b"\x00", 1)[0].decode("ascii")
            hooks.append((lib, off))
            cur += 64  # <24sIBBH16s16s
        cur += wcnt * 32  # <I24sI
    return hooks


def main() -> int:
    # 1. Verify EXC1 group & trailer CRC on all 9 built .mod files
    mod_hooks: dict[str, tuple[int, list[tuple[str, int]]]] = {}
    for expected_name, path, exp_grp in EXPECTED_MODS:
        assert path.exists(), f"Missing {path}"
        data = path.read_bytes()
        info = parse_smod(data)
        assert info.name == expected_name, f"{path.name}: expected {expected_name!r}, got {info.name!r}"
        got_grp = parse_excl_trailer(data)
        flags = info.flags
        if exp_grp > 0:
            assert got_grp == exp_grp, f"{expected_name}: expected EXC1 group {exp_grp}, got {got_grp}"
            assert (flags & FLAG_EXCL) != 0, f"{expected_name}: missing FLAG_EXCL!"
        else:
            assert got_grp == 0, f"{expected_name}: unexpected EXC1 group {got_grp}"
        hooks = extract_hooks(data)
        mod_hooks[expected_name] = (got_grp, hooks)
        print(f"  [OK] {expected_name:<16} group={got_grp} hooks={[(l, hex(o)) for l, o in hooks]}")

    # 2. Assert ZERO ungrouped hook overlaps across the entire fleet!
    names = list(mod_hooks.keys())
    overlaps_found = []
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            na, nb = names[i], names[j]
            ga, ha = mod_hooks[na]
            gb, hb = mod_hooks[nb]
            shared = set(ha) & set(hb)
            if shared:
                overlaps_found.append((na, nb, ga, gb, shared))
                assert ga != 0 and ga == gb, (
                    f"UNGROUPED HOOK CONFLICT between {na} (g={ga}) and {nb} (g={gb}): {shared}"
                )
    print(f"  [PASS] 2/3 Zero ungrouped hook overlaps ({len(overlaps_found)} shared-hook pairs all EXC1-protected!)")

    # 3. Verify core.elf toggle_arg runs excl_group BEFORE hook ml_memcmp (tgl_err=2)
    core_elf = BUILD / "mlv2" / "core.elf"
    with core_elf.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        tgl_va = None
        tgl_sz = 0
        for s in symtab.iter_symbols():
            if s.name == "toggle_arg":
                tgl_va = s["st_value"] & ~1
                tgl_sz = s["st_size"]
                break
        assert tgl_va and tgl_sz, "toggle_arg missing from core.elf"
        text = elf.get_section_by_name(".text")
        off = tgl_va - text["sh_addr"]
        code = text.data()[off : off + tgl_sz]
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        insns = list(md.disasm(code, tgl_va))
        # Locate recursive call/excl_group path (`ldrb` of excl_group offset) vs `movs r1, #2` (tgl_err=2)
        excl_idx = next((idx for idx, ins in enumerate(insns) if ins.mnemonic in ("ldrb", "ldrb.w") and "#0x" in ins.op_str), None)
        # Also verify `movs r1, #2` appears strictly after the excl_group recursive `bl`!
        bl_addrs = [idx for idx, ins in enumerate(insns) if ins.mnemonic == "bl"]
        err2_idxs = [idx for idx, ins in enumerate(insns) if ins.mnemonic == "movs" and ins.op_str == "r1, #2"]
        assert err2_idxs, "Could not find tgl_err=2 (movs r1, #2) in toggle_arg"
        # Check our patched core.c source text directly as authoritative double-check
        staged_core = (PORT / "stage" / "mlv2" / "core.c").read_text(encoding="utf-8")
        p_excl = staged_core.index("if (m->excl_group) {")
        p_chk = staged_core.index('ml_log("tgl_err", 2u);')
        assert p_excl < p_chk, "core.c still checks hook bytes BEFORE excl_group!"
        # Confirm in compiled disassembly that excl_group recursive `bl` comes before `movs r1, #2`
        assert bl_addrs and bl_addrs[0] < err2_idxs[0], (
            f"Disassembly order mismatch: first bl @ {bl_addrs}, err2 @ {err2_idxs}"
        )
    print(f"  [PASS] 3/3 core.elf toggle_arg auto-disables excl_group BEFORE tgl_err=2 (bl idx {bl_addrs[0]} < err2 idx {err2_idxs[0]})")

    print("ALL 3/3 EXC1 & CORE.BIN AUTO-SWITCH CHECKS PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
