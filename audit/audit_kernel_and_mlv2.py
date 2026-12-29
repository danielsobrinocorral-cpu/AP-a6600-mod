#!/usr/bin/env python3
"""Deep offline audit of ILCE-6600 (FW 1.10) kernel, rootfs, mlv2_guard_arm syscalls,
libtestcmd.so, viewUnified2.so, and libObj.so.

100% offline. Never touches USB or camera.
"""
from __future__ import annotations

import json
import re
import struct
from collections import Counter
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
UNPACKED = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
N15 = UNPACKED / "nflasha15_unpacked"
N7 = UNPACKED / "nflasha7_unpacked"
N3 = UNPACKED / "nflasha3_unpacked"
BUILD_MLV2 = ROOT / "a6600_port" / "build" / "mlv2"

OUT_JSON = ROOT / "a6600_port" / "audit" / "audit_kernel_and_mlv2.json"

ARM_EABI_SYSCALLS = {
    1: "exit", 2: "fork", 3: "read", 4: "write", 5: "open", 6: "close",
    11: "execve", 19: "lseek", 20: "getpid", 21: "mount", 24: "getuid",
    26: "ptrace", 33: "access", 37: "kill", 39: "mkdir", 45: "brk",
    54: "ioctl", 63: "dup2", 64: "getppid", 66: "setsid", 78: "gettimeofday",
    91: "munmap", 104: "setitimer", 106: "stat", 108: "fstat", 114: "wait4",
    120: "clone", 122: "uname", 125: "mprotect", 140: "_llseek", 145: "readv",
    146: "writev", 162: "nanosleep", 174: "rt_sigaction", 175: "rt_sigprocmask",
    192: "mmap2", 195: "stat64", 196: "lstat64", 197: "fstat64", 199: "getuid32",
    200: "getgid32", 201: "geteuid32", 202: "getegid32", 217: "getdents64",
    220: "madvise", 221: "fcntl64", 224: "gettid", 238: "tkill",
    240: "futex", 248: "exit_group", 256: "set_tid_address",
    262: "clock_settime", 263: "clock_gettime", 264: "clock_getres",
    265: "clock_nanosleep", 268: "tgkill", 322: "openat", 327: "fstatat64",
    336: "ppoll", 338: "set_robust_list", 345: "signalfd4", 356: "eventfd2",
    360: "pipe2", 361: "prlimit64", 384: "getrandom", 397: "statx",
    403: "clock_gettime64", 404: "clock_settime64", 405: "clock_adjtime64",
    406: "clock_getres_time64", 407: "clock_nanosleep_time64",
    408: "timer_gettime64", 409: "timer_settime64", 410: "timerfd_gettime64",
    411: "timerfd_settime64", 412: "utimensat_time64", 413: "pselect6_time64",
    414: "ppoll_time64", 416: "io_pgetevents_time64", 418: "recvmmsg_time64",
    419: "mq_timedsend_time64", 420: "mq_timedreceive_time64",
    421: "semtimedop_time64", 422: "rt_sigtimedwait_time64", 423: "futex_time64",
    424: "sched_rr_get_interval_time64", 0xF0005: "ARM_set_tls", 0xF0002: "ARM_cacheflush",
}


def find_file(name: str) -> Path | None:
    hits = list(UNPACKED.rglob(name))
    return hits[0] if hits else None


def audit_kernel_and_rootfs() -> dict:
    res: dict = {}
    vmlinux = find_file("vmlinux.bin")
    res["vmlinux_path"] = str(vmlinux) if vmlinux else None
    if vmlinux:
        data = vmlinux.read_bytes()
        banners = re.findall(rb"Linux version [^\x00\n]{10,200}", data)
        res["linux_banners"] = [b.decode("latin1", "replace") for b in banners[:5]]
        res["vmlinux_size"] = len(data)
        # Check for config / kernel version numbers / SMP / RT
        res["has_proc_mem_strings"] = b"/proc/%d/mem" in data or b"mem_write" in data
        res["has_ptrace"] = b"ptrace" in data

    # Check vermagic in accel.ko and usb_extcmd.ko
    vermagics = {}
    for ko_name in ("accel.ko", "usb_extcmd.ko", "usbg_sen.ko", "dmm.ko"):
        ko = N15 / "kmod" / ko_name
        if ko.exists():
            kd = ko.read_bytes()
            vm = re.findall(rb"vermagic=[^\x00]{1,120}", kd)
            vermagics[ko_name] = [x.decode("latin1", "replace") for x in vm]
            if ko_name == "accel.ko":
                res["accel_ko_thread_strings"] = [
                    x.decode("latin1", "replace")
                    for x in re.findall(rb"psm_[a-zA-Z0-9_]{2,40}", kd)
                ]
    res["vermagics"] = vermagics

    # Check libc.so.6 version in nflasha15/lib
    libc_hits = list(N7.rglob("libc*.so*")) + list(N15.rglob("libc*.so*"))
    libc_info = []
    for lp in libc_hits:
        if lp.is_file() and lp.stat().st_size > 100000:
            ld = lp.read_bytes()
            vers = re.findall(rb"GNU C Library [^\x00\n]{10,120}", ld)
            gl_syms = sorted({x.decode("ascii") for x in re.findall(rb"GLIBC_2\.\d+(?:\.\d+)?", ld)})
            libc_info.append({
                "path": str(lp.relative_to(UNPACKED)),
                "size": len(ld),
                "banners": [v.decode("latin1", "replace") for v in vers[:3]],
                "max_glibc": gl_syms[-1] if gl_syms else None,
                "glibc_versions_count": len(gl_syms),
            })
    res["libc_info"] = libc_info

    # Check busybox version & applets
    bb_hits = [p for p in (list(N7.rglob("busybox")) + list(N15.rglob("busybox"))) if p.is_file()]
    bb_info = []
    for bp in bb_hits:
        bd = bp.read_bytes()
        bvers = re.findall(rb"BusyBox v\d+\.\d+\.\d+[^\x00\n]{0,60}", bd)
        applets_check = {}
        for ap in ("mount", "tar", "sha256sum", "cat", "rm", "mkdir", "rmdir", "mv", "cp", "sleep", "grep", "sort", "head", "gunzip", "nc", "tr", "chmod", "ls"):
            applets_check[ap] = (ap.encode("ascii") + b"\x00") in bd
        bb_info.append({
            "path": str(bp.relative_to(UNPACKED)),
            "size": len(bd),
            "versions": [v.decode("latin1", "replace") for v in bvers[:3]],
            "applets_string_present": applets_check,
        })
    res["busybox_info"] = bb_info

    # Check if /tmp_bt exists in nflasha7 or initrd
    res["tmp_bt_dir_in_n7"] = (N7 / "tmp_bt").exists()
    res["tmp_bt_dir_in_n3_initrd"] = (N3 / "initrd.img_unpacked" / "tmp_bt").exists()
    # Check for psm_dig_level strings in libObj / viewUnified2 / im.elf / accel.ko
    psm_hits = {}
    for fn in ("im.elf", "libObj.so", "viewUnified2.so"):
        fp = find_file(fn)
        if fp:
            fd = fp.read_bytes()
            hits = sorted({x.decode("latin1", "replace") for x in re.findall(rb"psm_dig_level[a-zA-Z0-9_]*", fd)})
            if hits:
                psm_hits[fn] = hits
    res["psm_dig_level_hits"] = psm_hits
    return res


def audit_guard_elf() -> dict:
    path = BUILD_MLV2 / "mlv2_guard_arm"
    res: dict = {"path": str(path), "exists": path.exists()}
    if not path.exists():
        return res
    res["size"] = path.stat().st_size
    with path.open("rb") as f:
        elf = ELFFile(f)
        hdr = elf.header
        res["machine"] = hdr["e_machine"]
        res["type"] = hdr["e_type"]
        res["entry"] = hex(hdr["e_entry"])
        res["e_flags"] = hex(hdr["e_flags"])
        res["eabi_version"] = (hdr["e_flags"] >> 24) & 0xFF
        res["float_abi_hard"] = bool(hdr["e_flags"] & 0x400)
        res["float_abi_soft"] = bool(hdr["e_flags"] & 0x200)
        res["segments"] = [
            {
                "type": seg["p_type"],
                "vaddr": hex(seg["p_vaddr"]),
                "filesz": seg["p_filesz"],
                "memsz": seg["p_memsz"],
                "flags": seg["p_flags"],
            }
            for seg in elf.iter_segments()
        ]
        # Disassemble .text in ARM mode (guard compiled --target=arm-linux-musleabi)
        text = elf.get_section_by_name(".text")
        data = text.data()
        base = text["sh_addr"]
        res["text_addr"] = hex(base)
        res["text_size"] = len(data)
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md_a.skipdata = True
        insns = list(md_a.disasm(data, base))
        svc_count = 0
        syscalls_seen: Counter[str] = Counter()
        high_syscalls: list[dict] = []
        tls_ops: list[str] = []
        r7_val: int | None = None
        window = []
        for ins in insns:
            window.append(ins)
            if len(window) > 10:
                window.pop(0)
            if ins.mnemonic == "mrc" and "c13, c0, #3" in ins.op_str:
                tls_ops.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
            if ins.mnemonic in ("mov", "movw") and ins.op_str.startswith("r7, #"):
                try:
                    r7_val = int(ins.op_str.split("#", 1)[1], 0)
                except ValueError:
                    r7_val = None
            elif ins.mnemonic == "svc" and ins.op_str in ("#0", "#0x0"):
                svc_count += 1
                # Walk back up to 8 instructions to find most recent immediate write to r7
                found_num = None
                for prev in reversed(window[:-1]):
                    if prev.mnemonic in ("mov", "movw") and prev.op_str.startswith("r7, #"):
                        try:
                            found_num = int(prev.op_str.split("#", 1)[1], 0)
                        except ValueError:
                            pass
                        break
                    if prev.mnemonic == "orr" and prev.op_str.startswith("r7, r7, #"):
                        continue
                    if prev.mnemonic in ("bl", "blx", "b"):
                        break
                if found_num is not None:
                    name = ARM_EABI_SYSCALLS.get(found_num, f"sys_{found_num}")
                    syscalls_seen[f"{found_num}:{name}"] += 1
                    if found_num >= 375:
                        high_syscalls.append({
                            "addr": hex(ins.address),
                            "num": found_num,
                            "name": name,
                        })
                else:
                    syscalls_seen["dynamic_or_indirect"] += 1
        res["svc_count"] = svc_count
        res["tls_mrc_count"] = len(tls_ops)
        res["tls_samples"] = tls_ops[:5]
        res["syscalls_static"] = dict(sorted(syscalls_seen.items()))
        res["high_syscalls_ge_375"] = high_syscalls
        # Check for specific time64 / modern strings / __arm_cp15 / __aeabi_read_tp
        raw = path.read_bytes()
        symtab = elf.get_section_by_name(".symtab")
        if symtab:
            time64_syms = sorted({
                s.name for s in symtab.iter_symbols()
                if s.name and any(k in s.name for k in ("time64", "clock_", "nanosleep", "statx", "getrandom", "futex", "ptrace"))
            })
            res["notable_symbols"] = time64_syms[:40]
        res["has_dynamic_interp"] = any(s["type"] == "PT_INTERP" for s in res["segments"])
    return res


def audit_libtestcmd() -> dict:
    p = find_file("libtestcmd.so")
    assert p is not None
    res: dict = {"path": str(p), "size": p.stat().st_size}
    with p.open("rb") as f:
        elf = ELFFile(f)
        loads = []
        for s in elf.iter_segments():
            if s["p_type"] == "PT_LOAD":
                loads.append({
                    "offset": hex(s["p_offset"]),
                    "vaddr": hex(s["p_vaddr"]),
                    "filesz": hex(s["p_filesz"]),
                    "memsz": hex(s["p_memsz"]),
                    "flags": hex(s["p_flags"]),
                    "end_file": hex(s["p_vaddr"] + s["p_filesz"]),
                    "end_page": hex((s["p_vaddr"] + s["p_filesz"] + 0xFFF) & ~0xFFF),
                })
        res["pt_load"] = loads
        if loads:
            rx = loads[0]
            end_file = int(rx["end_file"], 16)
            end_page = int(rx["end_page"], 16)
            res["cave_start"] = "0x2800"
            res["cave_end"] = "0x3000"
            res["cave_clear_of_code"] = end_file <= 0x2800
            res["cave_inside_rx_page"] = 0x3000 <= end_page
            res["gap_before_cave"] = 0x2800 - end_file
    return res


def audit_viewunified2() -> dict:
    p = find_file("viewUnified2.so")
    assert p is not None
    data = p.read_bytes()
    res: dict = {"path": str(p), "size": len(data)}
    md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_t.skipdata = True
    md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)

    hooks = {
        "set_root": 0x5AD024,
        "refresh": 0x5AD450,
        "open_item": 0x5ADA14,
        "menu_refresh": 0x5ADAE0,
    }
    disasms = {}
    for name, off in hooks.items():
        chunk = data[off : off + 0x60]
        disasms[name] = [f"{i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}" for i in md_t.disasm(chunk, off)][:18]
    res["hooks_disasm"] = disasms

    # Longer scan of set_root / refresh / open_item for PAS_MenuListTab offsets
    pas_offsets = {}
    for name, off, span in (("set_root", 0x5AD024, 0x200), ("refresh", 0x5AD450, 0x300), ("open_item", 0x5ADA14, 0x200)):
        txt = "\n".join(f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md_t.disasm(data[off : off + span], off))
        found = {}
        for k in ("#0x1f0", "#0x1f4", "#0x1f8", "#0x470", "#0x5470", "#0x350", "#0x9350", "#0x118", "#0x1118", "#0xc2", "#0x2b", "#0x2c"):
            if k in txt:
                found[k] = [ln for ln in txt.splitlines() if k in ln][:4]
        pas_offsets[name] = found
    res["pas_offsets_seen"] = pas_offsets

    # Decode RECT_PREFIX tables (0x807334 and 0x8073b4): 10 slots x 8 bytes (x, y, w, h u16)
    rects = {}
    for label, start in (("table1", 0x807334), ("table2", 0x8073B4)):
        slots = []
        for idx in range(10):
            s = start + idx * 8
            x, y, w, h = struct.unpack_from("<HHHH", data, s)
            slots.append({"slot": idx, "off": hex(s), "x": x, "y": y, "w": w, "h": h, "raw": data[s:s+8].hex()})
        rects[label] = slots
    res["rect_tables"] = rects

    # Check PLT veneers (setTextDirect 0x14ff2c, setMode 0x1562f0)
    plts = {}
    for label, off in (("setTextDirect", 0x14FF2C), ("setMode", 0x1562F0)):
        veneer = data[off : off + 4]
        arm_stub = [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md_a.disasm(data[off + 4 : off + 16], off + 4)]
        plts[label] = {
            "off": hex(off),
            "veneer_hex": veneer.hex(),
            "is_bx_pc_nop": veneer == bytes.fromhex("7847c046"),
            "arm_stub": arm_stub,
        }
    res["plt_veneers"] = plts

    # Check .bss and v1_anchor
    with p.open("rb") as f:
        elf = ELFFile(f)
        bss = elf.get_section_by_name(".bss")
        res["bss"] = {
            "sh_addr": hex(bss["sh_addr"]),
            "sh_size": hex(bss["sh_size"]),
            "end": hex(bss["sh_addr"] + bss["sh_size"]),
            "v1_anchor": "0xb7e780",
            "tail_before_page_end": 0xB7F000 - (bss["sh_addr"] + bss["sh_size"]),
        }
        # Verify PLT/GOT symbol names via .dynsym if present
        dynsym = elf.get_section_by_name(".dynsym")
        rel_plt = elf.get_section_by_name(".rel.plt")
        target_gots = {0x94A1AC: "setTextDirect", 0x94BF14: "setMode"}
        got_verify = {}
        if rel_plt and dynsym:
            for r in rel_plt.iter_relocations():
                if r["r_offset"] in target_gots:
                    sym = dynsym.get_symbol(r["r_info_sym"])
                    got_verify[hex(r["r_offset"])] = {"expected": target_gots[r["r_offset"]], "actual": sym.name}
        res["got_verify"] = got_verify
    return res


def audit_libobj() -> dict:
    p = find_file("libObj.so")
    assert p is not None
    data = p.read_bytes()
    res: dict = {"path": str(p), "size": len(data)}
    md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    res["znwj_plt_0xfda9c"] = {
        "veneer_hex": data[0xFDA9C : 0xFDAA0].hex(),
        "arm_stub": [f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md_a.disasm(data[0xFDAA0 : 0xFDAAC], 0xFDAA0)],
    }
    res["event_ctor_0x8414dc"] = [
        f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md_t.disasm(data[0x8414DC : 0x8414FC], 0x8414DC)
    ]
    res["evtmgr_push_0x842a88"] = [
        f"{i.address:#x}: {i.mnemonic} {i.op_str}" for i in md_t.disasm(data[0x842A88 : 0x842AA8], 0x842A88)
    ]
    with p.open("rb") as f:
        elf = ELFFile(f)
        dynsym = elf.get_section_by_name(".dynsym")
        rel_plt = elf.get_section_by_name(".rel.plt")
        syms = {}
        for s in dynsym.iter_symbols():
            if s.name in ("_ZN5EventC1Emhh", "_ZN12EventManager4pushEP5Eventb", "g_pEvtMgr"):
                syms[s.name] = hex(s["st_value"])
        res["dynsym_verify"] = syms
        # Also verify _Znwj GOT/PLT target
        znwj_hits = []
        if rel_plt:
            for r in rel_plt.iter_relocations():
                sym = dynsym.get_symbol(r["r_info_sym"])
                if sym.name == "_Znwj":
                    znwj_hits.append({"r_offset": hex(r["r_offset"]), "sym": sym.name})
        res["znwj_rel_plt"] = znwj_hits
    return res


def main() -> None:
    report = {
        "kernel_and_rootfs": audit_kernel_and_rootfs(),
        "mlv2_guard_arm": audit_guard_elf(),
        "libtestcmd": audit_libtestcmd(),
        "viewUnified2": audit_viewunified2(),
        "libObj": audit_libobj(),
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"WROTE {OUT_JSON}")
    print("\n=== KERNEL ===")
    print("banners:", report["kernel_and_rootfs"].get("linux_banners"))
    print("vermagics:", report["kernel_and_rootfs"].get("vermagics"))
    print("accel_ko_thread_strings:", report["kernel_and_rootfs"].get("accel_ko_thread_strings"))
    print("psm_dig_level_hits:", report["kernel_and_rootfs"].get("psm_dig_level_hits"))
    print("libc:", report["kernel_and_rootfs"].get("libc_info"))
    print("busybox:", report["kernel_and_rootfs"].get("busybox_info"))
    print("tmp_bt_dir_in_n7:", report["kernel_and_rootfs"].get("tmp_bt_dir_in_n7"))
    print("\n=== MLV2_GUARD_ARM ===")
    g = report["mlv2_guard_arm"]
    print(f"machine={g['machine']} e_flags={g['e_flags']} eabi={g['eabi_version']} soft={g['float_abi_soft']} hard={g['float_abi_hard']} dyn_interp={g['has_dynamic_interp']}")
    print(f"svc_count={g['svc_count']} tls_mrc_count={g['tls_mrc_count']}")
    print("syscalls_static:", g["syscalls_static"])
    print("HIGH_SYSCALLS >= 375:", g["high_syscalls_ge_375"])
    print("notable_symbols:", g.get("notable_symbols"))
    print("\n=== LIBTESTCMD ===")
    print(json.dumps(report["libtestcmd"], indent=2))
    print("\n=== VIEWUNIFIED2 RECT TABLES ===")
    for tname, rows in report["viewUnified2"]["rect_tables"].items():
        print(tname)
        for r in rows:
            print(f"  slot {r['slot']} ({r['off']}): x={r['x']:3d} y={r['y']:3d} w={r['w']:3d} h={r['h']:3d}  raw={r['raw']}")
    print("\n=== VIEWUNIFIED2 GOT & PLT ===")
    print("got_verify:", report["viewUnified2"]["got_verify"])
    print("plt_veneers:", json.dumps(report["viewUnified2"]["plt_veneers"], indent=2))
    print("bss:", report["viewUnified2"]["bss"])
    print("\n=== LIBOBJ ===")
    print(json.dumps(report["libObj"], indent=2))


if __name__ == "__main__":
    main()
