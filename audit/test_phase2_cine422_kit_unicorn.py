#!/usr/bin/env python3
"""Offline Unicorn verification for the ILCE-6600 Phase-2 Cine422-only RAM kit."""
from __future__ import annotations

import struct
import tarfile
from pathlib import Path

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as A

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
OUT = ROOT / "a6600_port" / "build" / "phase2_cine422"
STAGE = ROOT / "a6600_port" / "stage" / "phase2_cine422"
LIB_DIR = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha15_unpacked" / "lib"

passed: list[str] = []
fails: list[str] = []


def check(cond: bool, msg: str) -> None:
    if cond:
        print("PASS", msg)
        passed.append(msg)
    else:
        print("FAIL", msg)
        fails.append(msg)


def cstr(m: uc.Uc, addr: int) -> str:
    if addr == 0:
        return ""
    buf = bytearray()
    while (b := m.mem_read(addr, 1)[0]) != 0:
        buf.append(b)
        addr += 1
    return buf.decode("utf-8", "replace")


def test_libjit_bt_reuse() -> None:
    so_path = OUT / "libJit_cine422_a6600.so"
    expected_launcher = (STAGE / "ram_launch_cine422_a6600_usb.sh").read_bytes()
    raw = so_path.read_bytes()
    base, stack, stop = 0x42000000, 0x50000000, 0x3F000000
    segs = []
    ctor_va = None
    with so_path.open("rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segs.append((seg["p_vaddr"], seg["p_memsz"], raw[seg["p_offset"] : seg["p_offset"] + seg["p_filesz"]]))
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                for tag in sec.iter_tags():
                    if tag.entry.d_tag == "DT_INIT_ARRAY":
                        ia = tag.entry.d_val
                        for va, _, data in segs:
                            if va <= ia < va + len(data):
                                ctor_va = base + struct.unpack_from("<I", data, ia - va)[0]
    assert ctor_va is not None

    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    max_end = max((va + ms + 0xFFF) & ~0xFFF for va, ms, _ in segs)
    m.mem_map(base, max_end, uc.UC_PROT_ALL)
    for va, _, data in segs:
        m.mem_write(base + va, data)
    m.mem_map(stack - 0x20000, 0x20000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    m.mem_map(stop, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)

    mounts_data = b"rootfs / rootfs ro 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=1024k 0 0\n"
    events = {"mounts": [], "mkdirs": [], "files": {}, "execve": None, "unhandled": []}
    fds = {0: ["stdin", 0], 1: ["stdout", 0], 2: ["stderr", 0]}
    nfd = 3

    def on_intr(uc_m: uc.Uc, _intno: int, _user) -> None:
        nonlocal nfd
        n = uc_m.reg_read(A.UC_ARM_REG_R7)
        r0, r1, r2 = uc_m.reg_read(A.UC_ARM_REG_R0), uc_m.reg_read(A.UC_ARM_REG_R1), uc_m.reg_read(A.UC_ARM_REG_R2)
        def ret(v: int) -> None:
            uc_m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)
        if n == 199: ret(0)
        elif n == 2: ret(0)
        elif n == 66: ret(1234)
        elif n == 1: uc_m.emu_stop()
        elif n == 6: fds.pop(r0, None); ret(0)
        elif n == 63: fds[r1] = fds.get(r0, ["dup", 0]); ret(r1)
        elif n == 5:
            path = cstr(uc_m, r0)
            if path in ("/dev/null", "/proc/mounts"):
                fd = 0 if (path == "/dev/null" and 0 not in fds) else (1 if (path == "/dev/null" and 1 not in fds) else nfd)
                if fd == nfd: nfd += 1
                fds[fd] = [path, 0]; ret(fd)
            elif r1 & 0o100:
                fd = nfd; nfd += 1
                events["files"][path] = bytearray()
                fds[fd] = [path, 0]; ret(fd)
            else:
                ret(-2)
        elif n == 3:
            info = fds.get(r0)
            if info and info[0] == "/proc/mounts":
                ch = mounts_data[info[1] : info[1] + r2]
                uc_m.mem_write(r1, ch); info[1] += len(ch); ret(len(ch))
            else:
                ret(0)
        elif n == 4:
            info = fds.get(r0)
            if info and info[0] in events["files"]:
                events["files"][info[0]].extend(uc_m.mem_read(r1, r2)); ret(r2)
            else:
                ret(-9)
        elif n == 21:
            events["mounts"].append(cstr(uc_m, r1)); ret(0)
        elif n == 39:
            events["mkdirs"].append(cstr(uc_m, r0)); ret(0)
        elif n == 11:
            events["execve"] = cstr(uc_m, r0); uc_m.emu_stop()
        else:
            events["unhandled"].append(n); ret(-38)

    m.hook_add(uc.UC_HOOK_INTR, on_intr)
    m.reg_write(A.UC_ARM_REG_SP, stack - 0x100)
    m.reg_write(A.UC_ARM_REG_LR, stop)
    m.emu_start(ctor_va, stop, count=5_000_000)

    check(events["mounts"] == [], f"libJit_cine422 BT-reuse performs 0 mount() calls: {events['mounts']}")
    check(events["mkdirs"] == ["/tmp_bt/kit"], f"libJit_cine422 creates /tmp_bt/kit: {events['mkdirs']}")
    check(bytes(events["files"].get("/tmp_bt/kit/mlv2_ram_launch.sh", b"")) == expected_launcher,
          f"libJit_cine422 writes exact pinned launcher ({len(expected_launcher)} B)")
    check(events["execve"] == "/bin/sh", f"libJit_cine422 execves /bin/sh: {events['execve']}")
    check(events["unhandled"] == [], f"libJit_cine422 emitted 0 unexpected syscalls")


def test_mlv2_lists_cine422_only() -> None:
    with tarfile.open(OUT / "MLV2_CINE422_A6600.TAR", "r:") as tf:
        core_bytes = tf.extractfile("core.bin").read()
        req_bytes = tf.extractfile("mlv2.req").read()
        cine_bytes = tf.extractfile("Cine422_a6600.mod").read()

    view_file = (LIB_DIR / "viewUnified2.so").read_bytes()
    tc_file = (LIB_DIR / "libtestcmd.so").read_bytes()
    ref_view, ref_tc = 0x155E6000, 0x05660000
    vb, tb = 0x15F00000, 0x05800000
    sr, rf, oi = 0x5AD024, 0x5AD450, 0x5ADA14
    menu, nodes, stubs, stop, mmap0, stack = 0x30000000, 0x31000000, 0x32000000, 0x3F000000, 0x40000000, 0x50000000

    hdr = struct.unpack_from("<9I", req_bytes)
    shim_len, n_v1 = hdr[3], hdr[8]
    shim_off = 36 + 12 * n_v1
    shim = bytearray(req_bytes[shim_off : shim_off + shim_len])
    nrel = struct.unpack_from("<I", req_bytes, shim_off + shim_len)[0]
    for r in struct.unpack_from(f"<{nrel}I", req_bytes, shim_off + shim_len + 4):
        off = r & 0x3FFFFFFF
        w = struct.unpack_from("<I", shim, off)[0] + ((vb - ref_view) if (r >> 30) else (tb - ref_tc))
        struct.pack_into("<I", shim, off, w & 0xFFFFFFFF)
    entries = [e + (tb - ref_tc) for e in hdr[4:7]]

    files = {
        "/tmp_bt/mlv2/core.bin": core_bytes,
        "/tmp_bt/mlv2/sd-managed": b"",
        "/tmp_bt/mods/Cine422_a6600.mod": cine_bytes,
    }
    fds: dict[int, list] = {}
    nfd, mm = 3, mmap0

    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    view_rx = bytearray(view_file[:0x8B1000])
    view_rx[sr : sr + 16] = bytes.fromhex("dff800f0") + struct.pack("<I", entries[0]) + b"\x00\xbf" * 4
    view_rx[rf : rf + 16] = bytes.fromhex("dff800f0") + struct.pack("<I", entries[1]) + b"\x00\xbf" * 4
    view_rx[oi : oi + 12] = bytes.fromhex("dff800f0") + struct.pack("<I", entries[2]) + b"\x00\xbf" * 2
    m.mem_map(vb, 0x8B1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    m.mem_write(vb, bytes(view_rx))
    m.mem_map(vb + 0x8B1000, 0xB80000 - 0x8B1000)
    tc = bytearray(tc_file) + b"\0" * (0x3000 - len(tc_file))
    tc[0x2800 : 0x2800 + shim_len] = shim
    m.mem_map(tb, 0x3000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    m.mem_write(tb, bytes(tc))
    for base, size in ((menu, 0x20000), (nodes, 0x10000), (stubs, 0x1000), (stop, 0x1000), (stack - 0x20000, 0x20000)):
        m.mem_map(base, size)
    m.mem_write(stubs, b"\x00\x20\x70\x47" * 0x100)
    vt = nodes + 0x1000
    m.mem_write(vt, struct.pack("<72I", *[(stubs + 4 * i) | 1 for i in range(72)]))
    tabs = [nodes + 0x3000 + 0x40 * i for i in range(6)]
    for t in tabs:
        m.mem_write(t, struct.pack("<10I", vt, 0, 0, 0, nodes, 2, 1, 0, 0, 0))
    m.mem_write(nodes + 0x2000, struct.pack("<6I", *tabs))
    m.mem_write(nodes, struct.pack("<10I", vt, nodes + 0x2000, 6, 0, 0, 1, 1, 0, 0, 0))

    def on_intr(uc_m: uc.Uc, _intno: int, _user) -> None:
        nonlocal nfd, mm
        r = [uc_m.reg_read(getattr(A, f"UC_ARM_REG_R{i}")) for i in range(8)]
        n = r[7]
        def out(v: int) -> None:
            uc_m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)
        if n == 5:
            path, flags = cstr(uc_m, r[0]), r[1]
            if path in files or path in ("/tmp_bt/mods", "/tmp_bt/mods/") or (flags & 0x40):
                if (flags & 0x40) and path not in files:
                    files[path] = b""
                fd = nfd; nfd += 1; fds[fd] = [path, 0]; out(fd)
            else:
                out(-2)
        elif n == 3:
            f = fds.get(r[0]); data = files.get(f[0], b"")[f[1] : f[1] + r[2]] if f else b""
            uc_m.mem_write(r[1], data)
            if f: f[1] += len(data)
            out(len(data))
        elif n == 4:
            f = fds.get(r[0])
            if f: files[f[0]] = files.get(f[0], b"") + bytes(uc_m.mem_read(r[1], r[2]))
            out(r[2])
        elif n == 6: fds.pop(r[0], None); out(0)
        elif n == 19:
            f = fds.get(r[0])
            if f: f[1] = r[1]
            out(r[1])
        elif n == 10: out(0 if files.pop(cstr(uc_m, r[0]), None) is not None else -2)
        elif n == 217:
            f = fds.get(r[0])
            if not f or f[1]: out(0); return
            blob = bytearray()
            for i, nm in enumerate([".", "..", "Cine422_a6600.mod"]):
                b = nm.encode() + b"\0"
                rl = (19 + len(b) + 7) & ~7
                blob += struct.pack("<QqHB", i + 1, i + 1, rl, 8) + b + b"\0" * (rl - 19 - len(b))
            uc_m.mem_write(r[1], bytes(blob)); f[1] = 1; out(len(blob))
        elif n == 192:
            sz = (r[1] + 0xFFF) & ~0xFFF; a = mm
            uc_m.mem_map(a, sz, uc.UC_PROT_ALL); mm += sz + 0x1000; out(a)
        elif n == 125: uc_m.mem_protect(r[0], r[1], uc.UC_PROT_ALL); out(0)
        elif n in (0xF0002, 241): out(0)
        elif n == 242: uc_m.mem_write(r[2], struct.pack("<I", 1)); out(0)
        else: out(-38)

    def on_code(uc_m: uc.Uc, pc: int, _sz: int, _user) -> None:
        if pc == vb + sr + 0x10:
            uc_m.reg_write(A.UC_ARM_REG_PC, stop)
        elif pc in (vb + 0x14FF2C, vb + 0x1562F0):
            uc_m.reg_write(A.UC_ARM_REG_R0, 0)
            uc_m.reg_write(A.UC_ARM_REG_PC, uc_m.reg_read(A.UC_ARM_REG_LR))

    m.hook_add(uc.UC_HOOK_INTR, on_intr)
    m.hook_add(uc.UC_HOOK_CODE, on_code)
    m.reg_write(A.UC_ARM_REG_R0, menu)
    m.reg_write(A.UC_ARM_REG_R1, nodes)
    m.reg_write(A.UC_ARM_REG_SP, stack - 0x100)
    m.reg_write(A.UC_ARM_REG_LR, stop | 1)
    m.emu_start((vb + sr) | 1, stop, count=20_000_000)

    tab_cnt = struct.unpack("<I", m.mem_read(nodes + 8, 4))[0]
    tab_arr = struct.unpack("<I", m.mem_read(nodes + 4, 4))[0]
    tab7 = struct.unpack("<I", m.mem_read(tab_arr + 6 * 4, 4))[0]
    page0 = struct.unpack("<I", m.mem_read(struct.unpack("<I", m.mem_read(tab7 + 4, 4))[0], 4))[0]
    item_cnt = struct.unpack("<I", m.mem_read(page0 + 8, 4))[0]
    check(tab_cnt == 7, f"MLV2 set_root injected Mods tab #7 (count={tab_cnt})")
    check(item_cnt == 1, f"Mods tab lists ONLY Cine422 (item_cnt={item_cnt})")


def main() -> None:
    test_libjit_bt_reuse()
    test_mlv2_lists_cine422_only()
    print(f"\nSUMMARY: {len(passed)} PASS, {len(fails)} FAIL")
    raise SystemExit(1 if fails else 0)


if __name__ == "__main__":
    main()
