#!/usr/bin/env python3
"""Deep offline audit of ILCE-6600 (FW 1.10) video mods, SMOD v2 headers,
OpenGate/BitrateBoost/Cine422 disassembly, all 19 IMX284 sensor modes,
IBIS/gyro strings & RTMD metadata, and dcv_soft feasibility.

100% offline. Never touches USB or camera.
"""
from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
UNPACKED = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
N15 = UNPACKED / "nflasha15_unpacked"
BUILD = ROOT / "a6600_port" / "build"
OUT_JSON = ROOT / "a6600_port" / "audit" / "audit_video_mods.json"

sys.path.insert(0, str(ROOT / "prism-research"))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402


def find_file(name: str) -> Path | None:
    hits = list(UNPACKED.rglob(name))
    return hits[0] if hits else None


def audit_smods() -> dict:
    mods = {
        "BitrateBoost_a6600.mod": BUILD / "bitrate_boost" / "BitrateBoost_a6600.mod",
        "Cine422_a6600.mod": BUILD / "cine422" / "Cine422_a6600.mod",
        "OpenGate4K_a6600.mod": BUILD / "opengate4k" / "OpenGate4K_a6600.mod",
    }
    res = {}
    for name, path in mods.items():
        raw = path.read_bytes()
        try:
            info = parse_smod(raw)
            res[name] = {"size": len(raw), "parsed": info}
        except Exception as exc:
            res[name] = {"size": len(raw), "error": f"{type(exc).__name__}: {exc}", "head_hex": raw[:64].hex()}
    return res


def decode_imx284_modes(avcam: bytes) -> dict:
    """Decode all 19 IMX284 sensor modes from ILCE-6600 av-cam.bin."""
    base_va = 0x635C6000
    size_rows_va = 0x63E2E0E8
    drive_keys_va = 0x63E2E68C
    size_off = size_rows_va - base_va
    key_off = drive_keys_va - base_va

    # Inspect raw bytes around SIZE_ROWS and DRIVE_KEYS to confirm exact stride & layout
    # Also check prism-mods or prism-research definitions for IMX284 row struct
    raw_rows = avcam[size_off : size_off + 19 * 48]
    raw_keys = avcam[key_off : key_off + 19 * 16]

    # Try decoding both candidate strides/layouts by finding plausible dimensions (width 1000..6500, height 600..4200)
    def scan_u16_pairs(buf: bytes, start: int = 0):
        hits = []
        for o in range(start, len(buf) - 4, 2):
            w, h = struct.unpack_from("<HH", buf, o)
            if 640 <= w <= 6500 and 360 <= h <= 4500 and (w % 8 == 0) and (h % 8 == 0):
                ratio = w / h
                if 1.2 <= ratio <= 2.2:
                    hits.append((o, w, h))
        return hits

    return {
        "size_rows_va": hex(size_rows_va),
        "size_rows_file_off": hex(size_off),
        "drive_keys_va": hex(drive_keys_va),
        "drive_keys_file_off": hex(key_off),
        "size_rows_first_160_hex": raw_rows[:160].hex(),
        "drive_keys_first_96_hex": raw_keys[:96].hex(),
        "u16_wh_candidates_first_1024": scan_u16_pairs(avcam[size_off : size_off + 1024])[:60],
    }


def audit_video_sites() -> dict:
    avcam_p = find_file("av-cam.bin")
    libmpr_p = find_file("libmpr.so")
    assert avcam_p and libmpr_p
    avcam = avcam_p.read_bytes()
    libmpr = libmpr_p.read_bytes()

    md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_t.skipdata = True
    avcam_base = 0x635C6000

    res: dict = {}
    # 1. OpenGate4K SyncRCCalc
    sr_off = 0x63938980 - avcam_base
    res["SyncRCCalc_disasm"] = [
        f"{i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}"
        for i in md_t.disasm(avcam[sr_off : sr_off + 0x100], 0x63938980)
    ]

    # 2. libmpr tkhd serializer hook (+0x8376cc)
    tk_off = 0x8376CC
    res["libmpr_tkhd_disasm"] = [
        f"{i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}"
        for i in md_t.disasm(libmpr[tk_off : tk_off + 0xA0], tk_off)
    ]

    # 3. config_start_param_avc (0x63e40080), create_ch_4k (0x63e44a20), create_ch_hd (0x63e44bb0)
    for label, va, span in (
        ("config_start_param_avc", 0x63E40080, 0x80),
        ("create_ch_4k", 0x63E44A20, 0x60),
        ("create_ch_hd", 0x63E44BB0, 0x60),
    ):
        off = va - avcam_base
        res[f"{label}_hex"] = avcam[off : off + span].hex()

    # 4. IMX284 sensor mode table
    res["imx284"] = decode_imx284_modes(avcam)

    # 5. IBIS / Gyro / SteadyShot strings in av-cam.bin & RTMD / gyro in libmpr.so
    avcam_gyro_strs = sorted({
        x.decode("latin1", "replace")
        for x in re.findall(rb"[A-Za-z0-9_.\-/]{3,60}(?:Gyro|gyro|GYRO|Hall|HALL|IBIS|ibis|SteadyShot|STEADY|BisAct|ActSens|BIS|RTMD|rtmd|Imu|IMU)[A-Za-z0-9_.\-/]{0,40}", avcam)
    })
    libmpr_rtmd_strs = sorted({
        x.decode("latin1", "replace")
        for x in re.findall(rb"[A-Za-z0-9_.\-/]{2,60}(?:RTMD|rtmd|Gyro|gyro|GYRO|LensUnit|Stead|STAB|Stabiliz|ImageStab|ExifGyro|Meta)[A-Za-z0-9_.\-/]{0,40}", libmpr)
    })
    res["avcam_gyro_ibis_strings"] = avcam_gyro_strs
    res["libmpr_rtmd_gyro_strings"] = [s for s in libmpr_rtmd_strs if any(w in s.lower() for w in ("rtmd", "gyro", "stab", "stead", "exifgyro"))][:60]

    # 6. Check dcv_soft / movie_nr / slog3_ext clues in av-cam.bin
    dcv_strs = sorted({
        x.decode("latin1", "replace")
        for x in re.findall(rb"dcv_[a-zA-Z0-9_./-]{2,50}", avcam)
    })
    res["dcv_strings_in_avcam"] = dcv_strs[:40]
    return res


def main() -> None:
    report = {
        "smods": audit_smods(),
        "video_sites": audit_video_sites(),
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"WROTE {OUT_JSON}")
    print("\n=== SMODS ===")
    for name, info in report["smods"].items():
        print(name, "->", json.dumps(info, default=str)[:400])
    print("\n=== SyncRCCalc ===")
    for ln in report["video_sites"]["SyncRCCalc_disasm"][:25]:
        print(" ", ln)
    print("\n=== libmpr tkhd ===")
    for ln in report["video_sites"]["libmpr_tkhd_disasm"][:22]:
        print(" ", ln)
    print("\n=== avcam gyro/ibis strings ===")
    for s in report["video_sites"]["avcam_gyro_ibis_strings"][:50]:
        print(" ", s)
    print("\n=== libmpr rtmd/gyro strings ===")
    for s in report["video_sites"]["libmpr_rtmd_gyro_strings"][:40]:
        print(" ", s)
    print("\n=== dcv strings ===")
    for s in report["video_sites"]["dcv_strings_in_avcam"][:20]:
        print(" ", s)


if __name__ == "__main__":
    main()
