#!/usr/bin/env python3
"""Phase 0 offline mapper: locate Gyro, IBIS Hall-effect, Focal Length, and OSS xrefs in ILCE-6600 av-cam.bin.

NOTE: Uses unpacked July 2020 av-cam.bin (38114_02.2020071501) ONLY as a structural map to
understand struct layouts and build read-only signatures for the user's 38114_05.2021081001 camera.
"""
from __future__ import annotations

import struct
from pathlib import Path
from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

AVCAM_PATH = Path(
    r"C:\Users\danie\Downloads\a6600-mod\firmware\unpacked_a6600\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin"
)
VA_BASE = 0x635C6000
PA_BASE = 0x035C6000

TARGETS = [
    b"[ACTSENS_R_I]: %s %d gyro x[%06d],y[%06d],z[%06d]",
    b"Gyro Data >> (yaw:%d, pit:%d, roll:%d)",
    b"api_get_gyro_act_sens_rsrc",
    b"KDGyro_AD_0",
    b"Hall_AD_0",
    b"gyro_sync_id: %u (Sequence input)",
    b"gyro_sync_id: %u (output for TC)",
    b"CallBack_SteadyShotInfo_Com_1st",
    b"GInv,index,execnt,smodOK,flen",
]


def find_all(data: bytes, needle: bytes) -> list[int]:
    out = []
    pos = 0
    while True:
        idx = data.find(needle, pos)
        if idx < 0:
            break
        out.append(idx)
        pos = idx + 1
    return out


def disasm_around(data: bytes, ref_off: int, before: int = 0x120, after: int = 0x40) -> None:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = False
    start = max(0, (ref_off - before) & ~1)
    end = min(len(data), (ref_off + after) & ~1)
    va_start = VA_BASE + start
    # Find nearest PUSH prologue before ref_off if possible
    insns = list(md.disasm(data[start:end], va_start))
    # Print instructions with PC-relative LDR pool resolution
    for ins in insns:
        note = ""
        if ins.mnemonic in ("ldr", "ldr.w") and "[pc," in ins.op_str:
            # Parse immediate offset
            try:
                part = ins.op_str.split("[pc,")[1].split("]")[0].strip().lstrip("#")
                imm = int(part, 0)
                pool_va = ((ins.address + 4) & ~3) + imm
                pool_off = pool_va - VA_BASE
                if 0 <= pool_off <= len(data) - 4:
                    val = struct.unpack_from("<I", data, pool_off)[0]
                    note = f"  ; = {val:#010x}"
                    if VA_BASE <= val < VA_BASE + len(data):
                        s = data[val - VA_BASE : val - VA_BASE + 48]
                        nul = s.find(0)
                        if nul > 0:
                            s = s[:nul]
                        if len(s) >= 4 and all(0x20 <= b < 0x7F for b in s):
                            note += f" \"{s.decode('ascii')}\""
            except Exception:
                pass
        print(f"    {ins.address:#010x}: {ins.mnemonic:10s} {ins.op_str:32s}{note}")


def main() -> None:
    data = AVCAM_PATH.read_bytes()
    print(f"Loaded {AVCAM_PATH.name} ({len(data)} B, VA {VA_BASE:#x}..{VA_BASE+len(data):#x})\n")
    for pat in TARGETS:
        hits = find_all(data, pat)
        print(f"=== {pat.decode('ascii')} (matches={len(hits)}) ===")
        for h in hits[:3]:
            # Walk back to start of NUL-terminated string
            sstart = h
            while sstart > 0 and data[sstart - 1] != 0:
                sstart -= 1
            sva = VA_BASE + sstart
            refs = find_all(data, struct.pack("<I", sva))
            print(f"  str @ off={sstart:#x} va={sva:#010x} (direct u32 refs={len(refs)})")
            for r in refs[:4]:
                print(f"    ref @ off={r:#x} va={VA_BASE+r:#010x}")
                if r < 0x820000:  # inside .text literal pool
                    disasm_around(data, r, before=0xC0, after=0x10)
        print()


if __name__ == "__main__":
    main()
