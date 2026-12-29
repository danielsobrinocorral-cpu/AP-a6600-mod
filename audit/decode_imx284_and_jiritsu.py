#!/usr/bin/env python3
"""Decode all 19 IMX284 sensor modes from ILCE-6600 (FW 1.10) av-cam.bin,
and inspect libJiritsu.so security/path/size/dlopen disassembly + SyncRCCalc.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
AVCAM = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha15_unpacked" / "bin" / "av-cam.bin"
if not AVCAM.exists():
    AVCAM = list((ROOT / "firmware" / "unpacked_a6600").rglob("av-cam.bin"))[0]

OUT_JSON = ROOT / "a6600_port" / "audit" / "imx284_modes_a6600.json"


def main() -> None:
    data = AVCAM.read_bytes()
    base = 0x635C6000
    # From a6400_open_gate.py:
    #   SIZE_ROWS_M16 = 0x63E25430, M17 = 0x63E2547C -> stride = 0x4C (76 bytes)!
    #   On ILCE-6600: M0 base = 0x63E2E0E8, DRIVE_KEYS = 0x63E2E68C!
    # Wait: check whether 0x63E2E0E8 is mode 0 or mode 16!
    size_ref = 0x63E2E0E8
    keys_ref = 0x63E2E68C
    stride = 0x4C

    print("DRIVE_KEYS raw (32 bytes):", data[keys_ref - base : keys_ref - base + 32].hex())
    # Check 0x63E2E0E8 - 16*0x4c vs 0x63E2E0E8
    print("At size_ref (0x63E2E0E8):")
    for idx in range(19):
        va = size_ref + idx * stride
        off = va - base
        if off + stride > len(data):
            break
        row = data[off : off + stride]
        # Unpack key uint16/uint32 offsets (check offset 0x3c = vactive, try finding hactive too)
        u16s = struct.unpack_from("<38H", row, 0)
        # In a6400_open_gate.py: vactive is u16 at +0x3c
        vac_3c = u16s[0x3C // 2]
        vac_3a = u16s[0x3A // 2]
        print(f"  +{idx:2d} ({va:#x}): u16[0..5]={u16s[0:6]}  +0x38..0x42={u16s[28:33]}  vac@3c={vac_3c}")

    print("\nTry size_ref - 16*0x4c (if size_ref was M16 like a6400_open_gate.py):")
    m0_va = size_ref - 16 * stride
    rows_out = []
    keys = list(data[keys_ref - base : keys_ref - base + 19])
    for idx in range(19):
        va = m0_va + idx * stride
        off = va - base
        row = data[off : off + stride]
        u16s = struct.unpack_from("<38H", row, 0)
        # Print plausible fields
        rows_out.append({
            "mode": idx,
            "va": hex(va),
            "drive_key": hex(keys[idx]) if idx < len(keys) else None,
            "u16_0_12": list(u16s[0:12]),
            "u16_24_38": list(u16s[24:38]),
            "raw_hex": row.hex(),
        })
        # Find H/V active-looking values
        print(f"  M{idx:02d} ({va:#x}) key={keys[idx]:#04x}: +0x00={u16s[0]:4d} +0x02={u16s[1]:4d} +0x04={u16s[2]:4d} +0x06={u16s[3]:4d} | +0x34={u16s[26]:4d} +0x38={u16s[28]:4d} +0x3a={u16s[29]:4d} +0x3c={u16s[30]:4d} +0x3e={u16s[31]:4d} +0x40={u16s[32]:4d}")

    # Also check MODE_TO_COL table location & IMX284 Y_START/Y_SIZE / fe_rec_0a for a6600 OpenGate
    OUT_JSON.write_text(json.dumps({"m0_va": hex(m0_va), "drive_keys_va": hex(keys_ref), "stride": stride, "modes": rows_out}, indent=2), encoding="utf-8")
    print(f"\nWROTE {OUT_JSON}")

    # Print libJiritsu deep summary from audit_details_deep.json
    dj = json.loads((ROOT / "a6600_port" / "audit" / "audit_details_deep.json").read_text(encoding="utf-8"))
    print("\n=== LIBJIRITSU: jit_thread_gate ===")
    for ln in dj["libjiritsu_deep"]["jit_thread_gate"]:
        print(" ", ln)
    print("\n=== LIBJIRITSU: adj_cmd_set_file2_tail (dlopen?) ===")
    for ln in dj["libjiritsu_deep"]["adj_cmd_set_file2_tail"]:
        print(" ", ln)
    print("\n=== LIBJIRITSU: cmd_mount ===")
    for ln in dj["libjiritsu_deep"]["cmd_mount"][:30]:
        print(" ", ln)
    print("\n=== LIBJIRITSU: get_access_filename ===")
    for ln in dj["libjiritsu_deep"]["get_access_filename"][:30]:
        print(" ", ln)
    print("\n=== SYNCRCCALC SWITCH ===")
    for ln in dj["syncrc_and_avcam"]["SyncRCCalc_switch"]:
        print(" ", ln)
    print("tbb_bytes_at_0x639389d6:", dj["syncrc_and_avcam"]["tbb_bytes_at_0x639389d6"])


if __name__ == "__main__":
    main()
