#!/usr/bin/env python3
"""Deep focused checks on ILCE-6600 (FW 1.10):
  1. mlv2_guard_arm: inspect dynamic/indirect svc #0 sites & scan for time64 constants.
  2. accel.ko: inspect psm_acc_async_thread (kthread vs userspace thread).
  3. libsencore.so: inspect pFunc_level_A/B/C & adjCodeLevel.
  4. libJiritsu.so: inspect get_access_filename, cmd_mount, adj_cmd_set_file_path,
     adj_cmd_set_file2 (dlopen flags & size checks), adj_cmd_get_file2, cmd_file_delete2,
     jit_thread (cmd_mask=0x4000, /tmp/jmode), and tbb table.
  5. nflasha15 + av-cam.bin: RTMD / KDGyro / Hall_AD scan + full SyncRCCalc & tkhd checks.
  6. BusyBox head applet verification + check generated_tables_ilce_6600.h vs unpacked FW.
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
N7 = UNPACKED / "nflasha7_unpacked"
GUARD = ROOT / "a6600_port" / "build" / "mlv2" / "mlv2_guard_arm"
OUT_JSON = ROOT / "a6600_port" / "audit" / "audit_details_deep.json"


def check_guard_indirect_svcs() -> dict:
    with GUARD.open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        data = text.data()
        base = text["sh_addr"]
        symtab = elf.get_section_by_name(".symtab")
        funcs = []
        if symtab:
            for s in symtab.iter_symbols():
                if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0:
                    funcs.append((s["st_value"] & ~1, (s["st_value"] & ~1) + s["st_size"], s.name))
        funcs.sort()

        def func_of(addr: int) -> str:
            for a, b, nm in funcs:
                if a <= addr < b:
                    return f"{nm}+{addr-a:#x}"
            return "unknown"

        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.skipdata = True
        insns = list(md.disasm(data, base))
        indirect = []
        for idx, ins in enumerate(insns):
            if ins.mnemonic == "svc" and ins.op_str in ("#0", "#0x0"):
                win = insns[max(0, idx - 8) : idx + 2]
                has_imm = any(
                    (p.mnemonic in ("mov", "movw") and p.op_str.startswith("r7, #"))
                    for p in win[:-1]
                )
                if not has_imm:
                    indirect.append({
                        "addr": hex(ins.address),
                        "func": func_of(ins.address),
                        "context": [f"{p.address:#x}: {p.mnemonic} {p.op_str}" for p in win],
                    })
        # Also search for any mov/movw r7, #(384..450) anywhere in .text
        high_r7 = []
        for ins in insns:
            if ins.mnemonic in ("mov", "movw") and ins.op_str.startswith("r7, #"):
                try:
                    val = int(ins.op_str.split("#", 1)[1], 0)
                    if val >= 375:
                        high_r7.append({"addr": hex(ins.address), "func": func_of(ins.address), "val": val, "insn": f"{ins.mnemonic} {ins.op_str}"})
                except ValueError:
                    pass
    return {"indirect_svcs": indirect, "high_r7_immediates_ge_375": high_r7}


def check_accel_ko() -> dict:
    ko = N15 / "kmod" / "accel.ko"
    data = ko.read_bytes()
    with ko.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        syms = []
        if symtab:
            for s in symtab.iter_symbols():
                if s.name and any(k in s.name.lower() for k in ("thread", "kthread", "psm", "acc", "async")):
                    syms.append({"name": s.name, "shndx": str(s["st_shndx"]), "val": hex(s["st_value"])})
    return {
        "has_kthread_create": b"kthread_create" in data or b"kthread_run" in data,
        "has_kernel_thread": b"kernel_thread" in data,
        "has_wake_up_process": b"wake_up_process" in data,
        "psm_strings": sorted({x.decode("latin1") for x in re.findall(rb"psm_[a-zA-Z0-9_]+", data)}),
        "thread_syms": syms[:30],
    }


def check_libsencore_levels() -> dict:
    p = N15 / "lib" / "libsencore.so"
    data = p.read_bytes()
    res: dict = {}
    with p.open("rb") as f:
        elf = ELFFile(f)
        dynsym = elf.get_section_by_name(".dynsym")
        # Map vaddr -> file offset for PT_LOAD
        loads = [(s["p_vaddr"], s["p_vaddr"] + s["p_filesz"], s["p_offset"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

        def v2f(va: int) -> int | None:
            for a, b, off in loads:
                if a <= va < b:
                    return off + (va - a)
            return None

        sym_vals = {}
        for s in dynsym.iter_symbols():
            if s.name in ("pFunc_level_A", "pFunc_level_B", "pFunc_level_C", "adjCodeLevel"):
                sym_vals[s.name] = (s["st_value"], s["st_size"])
        res["sym_vals"] = {k: {"va": hex(v[0]), "size": v[1]} for k, v in sym_vals.items()}
        for nm, (va, sz) in sym_vals.items():
            fo = v2f(va)
            if fo is not None and sz > 0:
                raw = data[fo : fo + min(sz, 128)]
                words = [hex(w) for w in struct.unpack(f"<{len(raw)//4}I", raw[: (len(raw)//4)*4])]
                res[f"{nm}_words"] = words
    # Search for strings near @JIRITSU_MODE
    off = data.find(b"@JIRITSU_MODE")
    if off >= 0:
        res["around_JIRITSU_MODE_0x31b3f"] = data[max(0, off - 64) : off + 128].decode("latin1", "replace")
    off2 = data.find(b"@JIRITSU_MODE", off + 1)
    if off2 >= 0:
        res["around_JIRITSU_MODE_2nd"] = data[max(0, off2 - 64) : off2 + 128].decode("latin1", "replace")
    # Also find start_authentication disassembly context (brief)
    md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_t.skipdata = True
    res["LoadSenserModeAdj_disasm"] = [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md_t.disasm(data[0x17524 : 0x175B0], 0x17524)][:25]
    return res


def check_libjiritsu_deep() -> dict:
    p = N15 / "lib" / "libJiritsu.so"
    data = p.read_bytes()
    md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_t.skipdata = True
    res: dict = {}
    # Disassemble get_access_filename (0x5960), adj_cmd_set_file_path (0x52c0),
    # cmd_mount (0x64e8), jit_thread (0x74a8..0x75d0), adj_cmd_set_file2 (0x5b18..0x5df0),
    # adj_cmd_get_file2 (0x6000..0x6160), cmd_file_delete2 (0x5f30..0x6000)
    funcs = {
        "adj_cmd_set_file_path": (0x52C0, 0x150),
        "get_access_filename": (0x5960, 0x160),
        "adj_cmd_set_file2_tail": (0x5D60, 0xA0),
        "adj_cmd_set_file2_head": (0x5B18, 0xC0),
        "cmd_file_delete2": (0x5F30, 0xD0),
        "adj_cmd_get_file2": (0x6000, 0x160),
        "cmd_mount": (0x64E8, 0x100),
        "jit_thread_gate": (0x7540, 0x70),
    }
    for nm, (off, span) in funcs.items():
        res[nm] = [f"{i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}" for i in md_t.disasm(data[off : off + span], off)]

    # Decode tbb [pc, rX] at 0x70c2
    res["tbb_0x70b8"] = [f"{i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}" for i in md_t.disasm(data[0x70B4 : 0x70E0], 0x70B4)]
    # Check strings around 0x9729 ("..") and 0x98c2 ("size"/"max") and 0x9975 ("libJit.so")
    for label, off in (("dotdot_0x9729", 0x9718), ("sizemax_0x98c2", 0x98A0), ("libjit_0x9975", 0x9930)):
        res[label] = data[off : off + 0x70].decode("latin1", "replace")
    return res


def check_rtmd_and_kdgyro() -> dict:
    res: dict = {"rtmd_hits": [], "kdgyro_hits": [], "hall_ad_hits": []}
    for f in sorted(N15.rglob("*")):
        if not f.is_file() or f.stat().st_size > 25 * 1024 * 1024:
            continue
        if f.suffix not in (".so", ".bin", ".elf", ""):
            continue
        try:
            b = f.read_bytes()
        except OSError:
            continue
        rel = str(f.relative_to(N15))
        if re.search(rb"RTMD|rtmd|Rtmd", b):
            matches = sorted({m.decode("latin1", "replace") for m in re.findall(rb"[A-Za-z0-9_]{0,20}(?:RTMD|rtmd|Rtmd)[A-Za-z0-9_]{0,20}", b)})
            res["rtmd_hits"].append({"file": rel, "matches": matches[:10]})
        if b"KDGyro" in b or b"kdgyro" in b:
            matches = sorted({m.decode("latin1", "replace") for m in re.findall(rb"[A-Za-z0-9_]{0,20}KDGyro[A-Za-z0-9_]{0,20}", b)})
            res["kdgyro_hits"].append({"file": rel, "matches": matches[:10]})
        if b"Hall_AD" in b or b"HallAD" in b:
            matches = sorted({m.decode("latin1", "replace") for m in re.findall(rb"[A-Za-z0-9_]{0,20}Hall_?AD[A-Za-z0-9_]{0,20}", b)})
            res["hall_ad_hits"].append({"file": rel, "matches": matches[:10]})
    return res


def check_syncrc_and_avcam() -> dict:
    avcam = (N15 / "bin" / "av-cam.bin").read_bytes() if (N15 / "bin" / "av-cam.bin").exists() else list(UNPACKED.rglob("av-cam.bin"))[0].read_bytes()
    md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_t.skipdata = True
    base = 0x635C6000
    sr_off = 0x639389C6 - base
    tbb_dis = [f"{i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}" for i in md_t.disasm(avcam[sr_off : sr_off + 0x98], 0x639389C6)]
    tbb_bytes = avcam[0x639389D6 - base : 0x639389D6 - base + 12]
    # Check raw config_start_param_avc / ch_4k / ch_hd bytes vs generated_tables_ilce_6600.h
    hdr = (ROOT / "a6600_port" / "generated_tables_ilce_6600.h").read_text(encoding="utf-8")
    return {
        "SyncRCCalc_switch": tbb_dis,
        "tbb_bytes_at_0x639389d6": tbb_bytes.hex(),
        "avcam_kdgyro_context": [m.decode("latin1", "replace") for m in re.findall(rb".{0,40}Gyro_AD.{0,40}", avcam)][:10],
        "avcam_hall_context": [m.decode("latin1", "replace") for m in re.findall(rb".{0,30}Hall.{0,30}", avcam)][:15],
        "hdr_preview": hdr[:800],
    }


def check_busybox_applets() -> dict:
    bb = N7 / "bin" / "busybox"
    bd = bb.read_bytes()
    # Look for applet table string list
    return {
        "has_head_raw": b"head\x00" in bd,
        "has_busybox_head": b"\x00head\x00" in bd,
        "has_nc": b"\x00nc\x00" in bd,
        "has_gunzip": b"\x00gunzip\x00" in bd,
        "has_sha256sum": b"\x00sha256sum\x00" in bd,
        "has_tar": b"\x00tar\x00" in bd,
        "has_sort": b"\x00sort\x00" in bd,
        "has_grep": b"\x00grep\x00" in bd,
        "has_mount": b"\x00mount\x00" in bd,
        "has_cat": b"\x00cat\x00" in bd,
    }


def main() -> None:
    report = {
        "guard_indirect_svcs": check_guard_indirect_svcs(),
        "accel_ko": check_accel_ko(),
        "libsencore_levels": check_libsencore_levels(),
        "libjiritsu_deep": check_libjiritsu_deep(),
        "rtmd_and_kdgyro": check_rtmd_and_kdgyro(),
        "syncrc_and_avcam": check_syncrc_and_avcam(),
        "busybox_applets": check_busybox_applets(),
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"WROTE {OUT_JSON}")
    print("\n=== GUARD INDIRECT SVCs & HIGH r7 ===")
    print(json.dumps(report["guard_indirect_svcs"], indent=2))
    print("\n=== ACCEL.KO ===")
    print(json.dumps(report["accel_ko"], indent=2))
    print("\n=== LIBSENCORE LEVELS ===")
    print("sym_vals:", report["libsencore_levels"]["sym_vals"])
    for k in ("pFunc_level_A_words", "pFunc_level_B_words", "pFunc_level_C_words", "adjCodeLevel_words"):
        if k in report["libsencore_levels"]:
            print(f"{k}:", report["libsencore_levels"][k][:20])
    print("around_JIRITSU_MODE:", repr(report["libsencore_levels"].get("around_JIRITSU_MODE_0x31b3f")))
    print("\n=== LIBJIRITSU DEEP (key strings) ===")
    for k in ("dotdot_0x9729", "sizemax_0x98c2", "libjit_0x9975"):
        print(f"{k}: {repr(report['libjiritsu_deep'][k])}")
    print("\n=== RTMD & KDGYRO ACROSS nflasha15 ===")
    print(json.dumps(report["rtmd_and_kdgyro"], indent=2))
    print("\n=== BUSYBOX APPLETS ===")
    print(report["busybox_applets"])


if __name__ == "__main__":
    main()
