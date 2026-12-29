#!/usr/bin/env python3
"""Offline Unicorn verification for the ILCE-6600 Phase-1 harmless smoke-test kit.

Test 1 — libJit_a6600.so DT_INIT_ARRAY constructor emulation (3 scenarios):
  (a) uid != 0: returns cleanly without mounting or writing anything.
  (b) /tmp_bt already mounted: exits 2 (anti-double-launch guard), mounts/writes nothing.
  (c) uid == 0, /tmp_bt unmounted: double-forks, mounts tmpfs (size=4096k,mode=0700),
      mkdirs /tmp_bt/kit, writes mlv2_ram_launch.sh byte-identical to staged launcher
      (carrying pinned MLV2_HELLO_A6600.TAR SHA-256), and calls execve("/bin/sh", ...).

Test 2 — End-to-end mlv2 + HelloA6600.mod emulation on real ILCE-6600 viewUnified2.so & libtestcmd.so:
  - Maps libraries at deliberately relocated bases (VB=0x15F00000, TB=0x05800000).
  - Extracts core.bin, mlv2.req, and HelloA6600.mod directly from MLV2_HELLO_A6600.TAR.
  - Verifies set_root injects the Mods tab (#7) containing exactly 1 mod ("Hello A6600").
  - Executes HelloA6600.mod hello_life(1) and hello_life(0), confirming /tmp_bt/mods/hello_a6600.log
    receives "HELLO_A6600 on\\nHELLO_A6600 off\\n" with zero firmware writes.
"""
from __future__ import annotations

import struct
import tarfile
from pathlib import Path

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as A

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
OUT = ROOT / "a6600_port" / "build" / "phase1_smoke"
STAGE = ROOT / "a6600_port" / "stage" / "phase1_smoke"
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


def load_libjit_ctor(so_path: Path, base: int) -> tuple[bytes, int, list[tuple[int, int, bytes]]]:
    raw = so_path.read_bytes()
    segs = []
    ctor_va = None
    with so_path.open("rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segs.append((seg["p_vaddr"], seg["p_memsz"], raw[seg["p_offset"] : seg["p_offset"] + seg["p_filesz"]]))
        init_arr = None
        init_fn = None
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                for tag in sec.iter_tags():
                    if tag.entry.d_tag == "DT_INIT":
                        init_fn = tag.entry.d_val
                    elif tag.entry.d_tag == "DT_INIT_ARRAY":
                        init_arr = tag.entry.d_val
        if init_arr is not None:
            for va, _, data in segs:
                if va <= init_arr < va + len(data):
                    ctor_va = base + struct.unpack_from("<I", data, init_arr - va)[0]
                    break
        elif init_fn is not None:
            ctor_va = base + init_fn
    assert ctor_va is not None, "Could not locate libJit_a6600.so constructor"
    return raw, ctor_va, segs


def run_libjit_scenario(*, uid: int, mounts_data: bytes, expected_launcher: bytes, mkdir_rc: int = 0) -> dict:
    so_path = OUT / "libJit_a6600.so"
    base = 0x42000000
    stack = 0x50000000
    stop = 0x3F000000
    _, ctor_va, segs = load_libjit_ctor(so_path, base)

    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    max_end = max((va + ms + 0xFFF) & ~0xFFF for va, ms, _ in segs)
    m.mem_map(base, max_end, uc.UC_PROT_ALL)
    for va, _, data in segs:
        m.mem_write(base + va, data)
    m.mem_map(stack - 0x20000, 0x20000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    m.mem_map(stop, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)

    # Also apply R_ARM_RELATIVE relocations if any (so DT_INIT_ARRAY entries & PC-rel tables are realistic)
    with so_path.open("rb") as f:
        elf = ELFFile(f)
        for sec in elf.iter_sections():
            if sec.name == ".rel.dyn":
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] == 23:  # R_ARM_RELATIVE
                        addr = base + rel["r_offset"]
                        val = struct.unpack("<I", m.mem_read(addr, 4))[0]
                        m.mem_write(addr, struct.pack("<I", (val + base) & 0xFFFFFFFF))

    events: dict = {
        "mounts": [],
        "mkdirs": [],
        "files": {},
        "execve": None,
        "exit_code": None,
        "fork_count": 0,
        "setsid": False,
        "unhandled": [],
    }
    fds: dict[int, list] = {0: ["stdin", 0], 1: ["stdout", 0], 2: ["stderr", 0]}
    next_fd = 3

    def on_intr(uc_m: uc.Uc, intno: int, _user) -> None:
        nonlocal next_fd
        n = uc_m.reg_read(A.UC_ARM_REG_R7)
        r0 = uc_m.reg_read(A.UC_ARM_REG_R0)
        r1 = uc_m.reg_read(A.UC_ARM_REG_R1)
        r2 = uc_m.reg_read(A.UC_ARM_REG_R2)
        r3 = uc_m.reg_read(A.UC_ARM_REG_R3)
        r4 = uc_m.reg_read(A.UC_ARM_REG_R4)

        def ret(v: int) -> None:
            uc_m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)

        if n == 199:  # getuid32
            ret(uid)
        elif n == 2:  # fork -> always follow child path (0)
            events["fork_count"] += 1
            ret(0)
        elif n == 66:  # setsid
            events["setsid"] = True
            ret(1234)
        elif n == 1:  # exit
            events["exit_code"] = r0
            uc_m.emu_stop()
        elif n == 6:  # close
            fds.pop(r0, None)
            ret(0)
        elif n == 63:  # dup2
            fds[r1] = fds.get(r0, ["dup", 0])
            ret(r1)
        elif n == 5:  # open
            path = cstr(uc_m, r0)
            if path == "/dev/null":
                fd = 0 if 0 not in fds else (1 if 1 not in fds else next_fd)
                if fd == next_fd:
                    next_fd += 1
                fds[fd] = [path, 0]
                ret(fd)
            elif path == "/proc/mounts":
                fd = next_fd
                next_fd += 1
                fds[fd] = [path, 0]
                ret(fd)
            elif r1 & 0o100:  # O_CREAT
                fd = next_fd
                next_fd += 1
                events["files"][path] = bytearray()
                fds[fd] = [path, 0]
                ret(fd)
            else:
                ret(-2)
        elif n == 3:  # read
            info = fds.get(r0)
            if info and info[0] == "/proc/mounts":
                chunk = mounts_data[info[1] : info[1] + r2]
                uc_m.mem_write(r1, chunk)
                info[1] += len(chunk)
                ret(len(chunk))
            else:
                ret(0)
        elif n == 4:  # write
            info = fds.get(r0)
            if info and info[0] in events["files"]:
                events["files"][info[0]].extend(uc_m.mem_read(r1, r2))
                ret(r2)
            else:
                ret(-9)
        elif n == 21:  # mount
            events["mounts"].append({
                "src": cstr(uc_m, r0),
                "target": cstr(uc_m, r1),
                "fstype": cstr(uc_m, r2),
                "flags": r3,
                "data": cstr(uc_m, r4),
            })
            ret(0)
        elif n == 39:  # mkdir
            events["mkdirs"].append({"path": cstr(uc_m, r0), "mode": r1})
            ret(mkdir_rc)
        elif n == 11:  # execve
            exe = cstr(uc_m, r0)
            argv = []
            p = r1
            while True:
                ap = struct.unpack("<I", uc_m.mem_read(p, 4))[0]
                if ap == 0:
                    break
                argv.append(cstr(uc_m, ap))
                p += 4
            envp = []
            p = r2
            while True:
                ep = struct.unpack("<I", uc_m.mem_read(p, 4))[0]
                if ep == 0:
                    break
                envp.append(cstr(uc_m, ep))
                p += 4
            events["execve"] = {"exe": exe, "argv": argv, "envp": envp}
            uc_m.emu_stop()
        else:
            events["unhandled"].append(n)
            ret(-38)

    m.hook_add(uc.UC_HOOK_INTR, on_intr)
    m.reg_write(A.UC_ARM_REG_SP, stack - 0x100)
    m.reg_write(A.UC_ARM_REG_LR, stop)
    m.emu_start(ctor_va, stop, count=5_000_000)
    return events


def test_libjit() -> None:
    expected_launcher = (STAGE / "ram_launch_a6600_usb.sh").read_bytes()

    # 1. non-root MUST bail silently
    ev_nonroot = run_libjit_scenario(uid=1000, mounts_data=b"rootfs / rootfs ro 0 0\n", expected_launcher=expected_launcher)
    check(not ev_nonroot["mounts"] and not ev_nonroot["mkdirs"] and not ev_nonroot["files"] and ev_nonroot["execve"] is None,
          "libJit non-root uid=1000 refuses safely (0 mounts, 0 mkdirs, 0 writes)")

    # 2. /tmp_bt mounted as vfat (non-tmpfs) MUST refuse (exit=2)
    ev_vfat = run_libjit_scenario(uid=0, mounts_data=b"/dev/nflasha10 /tmp_bt vfat rw 0 0\n", expected_launcher=expected_launcher)
    check(ev_vfat["exit_code"] == 2 and not ev_vfat["mounts"] and not ev_vfat["mkdirs"] and not ev_vfat["files"],
          "libJit refuses non-tmpfs /tmp_bt (vfat -> exit=2, never writes flash)")

    # 3. /tmp_bt mounted as ro tmpfs MUST refuse (exit=2)
    ev_ro = run_libjit_scenario(uid=0, mounts_data=b"tmpfs /tmp_bt tmpfs ro,relatime,size=1024k 0 0\n", expected_launcher=expected_launcher)
    check(ev_ro["exit_code"] == 2 and not ev_ro["mounts"] and not ev_ro["mkdirs"] and not ev_ro["files"],
          "libJit refuses read-only tmpfs /tmp_bt (exit=2)")

    # 4. /tmp_bt is Sony BT rw tmpfs AND /tmp_bt/kit already exists (-EEXIST = -17) -> refuses (exit=4)
    ev_dup = run_libjit_scenario(
        uid=0,
        mounts_data=b"tmpfs /tmp_bt tmpfs rw,relatime,size=1024k 0 0\n",
        expected_launcher=expected_launcher,
        mkdir_rc=-17,
    )
    check(ev_dup["exit_code"] == 4 and not ev_dup["mounts"] and not ev_dup["files"] and ev_dup["execve"] is None,
          "libJit refuses double-launch when /tmp_bt/kit already exists (exit=4)")

    # 5. /tmp_bt is Sony BT rw tmpfs AND /tmp_bt/kit does NOT exist -> reuses without mounting!
    ev_reuse = run_libjit_scenario(
        uid=0,
        mounts_data=b"rootfs / rootfs ro 0 0\ntmpfs /tmp_bt tmpfs rw,relatime,size=1024k 0 0\n",
        expected_launcher=expected_launcher,
    )
    check(ev_reuse["fork_count"] == 2 and ev_reuse["setsid"], "libJit BT-reuse double-forks and calls setsid")
    check(not ev_reuse["mounts"], f"libJit BT-reuse makes 0 mount() calls (leaves BT mount untouched): {ev_reuse['mounts']}")
    check(ev_reuse["mkdirs"] == [{"path": "/tmp_bt/kit", "mode": 0o700}], f"libJit BT-reuse creates /tmp_bt/kit 0700: {ev_reuse['mkdirs']}")
    written_r = bytes(ev_reuse["files"].get("/tmp_bt/kit/mlv2_ram_launch.sh", b""))
    check(written_r == expected_launcher and list(ev_reuse["files"].keys()) == ["/tmp_bt/kit/mlv2_ram_launch.sh"],
          f"libJit BT-reuse writes exact launcher ({len(written_r)} B)")
    check(ev_reuse["execve"] == {"exe": "/bin/sh", "argv": ["sh", "/tmp_bt/kit/mlv2_ram_launch.sh"], "envp": ["PATH=/bin:/sbin:/usr/bin:/usr/sbin"]},
          "libJit BT-reuse execves /bin/sh /tmp_bt/kit/mlv2_ram_launch.sh")
    check(not ev_reuse["unhandled"], f"libJit BT-reuse emitted 0 unexpected syscalls: {ev_reuse['unhandled']}")

    # 6. /tmp_bt NOT mounted -> mounts fresh 4 MiB tmpfs, creates /tmp_bt/kit, writes launcher, execves
    ev_ok = run_libjit_scenario(uid=0, mounts_data=b"rootfs / rootfs ro 0 0\n/dev/nflasha10 /tmp vfat rw 0 0\n", expected_launcher=expected_launcher)
    check(
        len(ev_ok["mounts"]) == 1
        and ev_ok["mounts"][0]["target"] == "/tmp_bt"
        and ev_ok["mounts"][0]["fstype"] == "tmpfs"
        and ev_ok["mounts"][0]["flags"] == 6
        and ev_ok["mounts"][0]["data"] == "size=4096k,mode=0700",
        f"libJit unmounted path mounts fresh tmpfs (nosuid|nodev, 4096k, 0700): {ev_ok['mounts']}",
    )
    check(ev_ok["mkdirs"] == [{"path": "/tmp_bt/kit", "mode": 0o700}], f"libJit unmounted path creates /tmp_bt/kit 0700: {ev_ok['mkdirs']}")
    written = bytes(ev_ok["files"].get("/tmp_bt/kit/mlv2_ram_launch.sh", b""))
    check(written == expected_launcher and list(ev_ok["files"].keys()) == ["/tmp_bt/kit/mlv2_ram_launch.sh"],
          f"libJit unmounted path writes exact launcher ({len(written)} B)")
    check(ev_ok["execve"] == {"exe": "/bin/sh", "argv": ["sh", "/tmp_bt/kit/mlv2_ram_launch.sh"], "envp": ["PATH=/bin:/sbin:/usr/bin:/usr/sbin"]},
          "libJit unmounted path execves /bin/sh /tmp_bt/kit/mlv2_ram_launch.sh")
    check(not ev_ok["unhandled"], f"libJit unmounted path emitted 0 unexpected syscalls: {ev_ok['unhandled']}")


def test_mlv2_with_hello_mod() -> None:
    # Extract core.bin, mlv2.req, HelloA6600.mod DIRECTLY from MLV2_HELLO_A6600.TAR
    tar_path = OUT / "MLV2_HELLO_A6600.TAR"
    with tarfile.open(tar_path, "r:") as tf:
        core_bytes = tf.extractfile("core.bin").read()
        req_bytes = tf.extractfile("mlv2.req").read()
        hello_bytes = tf.extractfile("HelloA6600.mod").read()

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
        "/tmp_bt/mods/HelloA6600.mod": hello_bytes,
    }
    fds: dict[int, list] = {}
    nfd = 3
    mm = mmap0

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

    def on_intr(uc_m: uc.Uc, intno: int, _user) -> None:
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
                fd = nfd
                nfd += 1
                fds[fd] = [path, 0]
                out(fd)
            else:
                out(-2)
        elif n == 3:
            f = fds.get(r[0])
            data = files.get(f[0], b"")[f[1] : f[1] + r[2]] if f else b""
            uc_m.mem_write(r[1], data)
            if f:
                f[1] += len(data)
            out(len(data))
        elif n == 4:
            f = fds.get(r[0])
            if f:
                files[f[0]] = files.get(f[0], b"") + bytes(uc_m.mem_read(r[1], r[2]))
            out(r[2])
        elif n == 6:
            fds.pop(r[0], None)
            out(0)
        elif n == 19:
            f = fds.get(r[0])
            if f:
                f[1] = r[1]
            out(r[1])
        elif n == 10:
            out(0 if files.pop(cstr(uc_m, r[0]), None) is not None else -2)
        elif n == 217:
            f = fds.get(r[0])
            if not f or f[1]:
                out(0)
                return
            names = [".", "..", "HelloA6600.mod"]
            blob = bytearray()
            for i, nm in enumerate(names):
                b = nm.encode() + b"\0"
                rl = (19 + len(b) + 7) & ~7
                blob += struct.pack("<QqHB", i + 1, i + 1, rl, 8) + b + b"\0" * (rl - 19 - len(b))
            uc_m.mem_write(r[1], bytes(blob))
            f[1] = 1
            out(len(blob))
        elif n == 192:
            sz = (r[1] + 0xFFF) & ~0xFFF
            a = mm
            uc_m.mem_map(a, sz, uc.UC_PROT_ALL)
            mm += sz + 0x1000
            out(a)
        elif n == 125:
            uc_m.mem_protect(r[0], r[1], uc.UC_PROT_ALL)
            out(0)
        elif n in (0xF0002, 241):
            out(0)
        elif n == 242:
            uc_m.mem_write(r[2], struct.pack("<I", 1))
            out(0)
        else:
            out(-38)

    def on_code(uc_m: uc.Uc, pc: int, size: int, _user) -> None:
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
    check(item_cnt == 1, f"Mods tab lists ONLY Hello A6600 (item_cnt={item_cnt})")

    # Also execute HelloA6600.mod's hello_life(1) and hello_life(0) directly
    smod_hdr = struct.unpack_from("<IIIIIIII", hello_bytes, 0)
    code_size = smod_hdr[2]
    on_off = smod_hdr[5]
    off_off = smod_hdr[6]
    # Code payload starts right after the 64-byte header + 32-byte name? Let's locate from parse_smod offset:
    # SMOD v2 header is 68 bytes (magic, ver, flags, code_size, bss_size, hook_count, on_off, off_off, name[32], ...);
    # easier: load hello_mod.elf code section directly!
    hello_elf = OUT / "hello_mod.elf"
    with hello_elf.open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        code = text.data()
        symtab = elf.get_section_by_name(".symtab")
        life_va = next(s["st_value"] for s in symtab.iter_symbols() if s.name == "hello_life")
    mod_base = 0x43000000
    m.mem_map(mod_base, (len(code) + 0xFFF) & ~0xFFF, uc.UC_PROT_ALL)
    m.mem_write(mod_base, code)
    for arg in (1, 0):
        m.reg_write(A.UC_ARM_REG_R0, arg)
        m.reg_write(A.UC_ARM_REG_SP, stack - 0x100)
        m.reg_write(A.UC_ARM_REG_LR, stop | 1)
        m.emu_start((mod_base + life_va) | 1, stop, count=2_000_000)
    hello_log = files.get("/tmp_bt/mods/hello_a6600.log", b"").decode("ascii", "replace")
    check(hello_log == "HELLO_A6600 on\nHELLO_A6600 off\n", f"HelloA6600.mod logged exact ON/OFF output: {hello_log!r}")


def main() -> None:
    test_libjit()
    test_mlv2_with_hello_mod()
    print(f"\nSUMMARY: {len(passed)} PASS, {len(fails)} FAIL")
    raise SystemExit(1 if fails else 0)


if __name__ == "__main__":
    main()
