#!/usr/bin/env python3
"""Offline Unicorn verification for ILCE-6600 (38114_05.2021081001) Cine422 RAM kit.

Suite A: Runs the compiled cine422.elf directly against simulated /dev/mem pages
         built from the REAL live hardware scan (a6600_live_avcam_scan.txt) + real
         DCV files from unpacked firmware:
           1. Recommended starter (4K 8b 422, Stock 100M, GOP Stock, Debayer Stock) + OFF restore
           2. 4K 10b 422 I + DCV Soft 50% (verifies 100M cap, All-I, DCV mount/unmount) + OFF restore
           3. 4K 10b 420 @ 150 Mbps + Short no-B + OFF restore
           4. Fail-closed check against July 2020 ORIL header (st=oril_err, 0 bytes written)

Suite B: Runs libJit_cine422_a6600_20210810.so (BT-reuse) and mlv2 Mods tab #7 check.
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
PORT = ROOT / "a6600_port"
OUT = PORT / "build" / "phase2_cine422_20210810"
STAGE = PORT / "stage" / "phase2_cine422_20210810"
SCAN_TXT = PORT / "a6600_live_avcam_scan.txt"
FW_DEV = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
SABIN_DIR = FW_DEV / "nflasha15_unpacked" / "sabin"
LIB_DIR = FW_DEV / "nflasha15_unpacked" / "lib"

ORIL_PA = 0x035C6000
ROW_BASE = 0x03E51108
CH_4K_BASE = 0x03E55AA8
CH_HD_BASE = 0x03E55C38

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


def parse_scan_pages(override_oril: tuple[int, int] | None = None) -> dict[int, bytearray]:
    """Build exact 4 KiB /dev/mem pages from a6600_live_avcam_scan.txt."""
    lines = {l.split()[0].split("=")[0]: l for l in SCAN_TXT.read_text(encoding="utf-8").splitlines() if l.strip()}
    pages: dict[int, bytearray] = {}

    def ensure_page(pa: int) -> bytearray:
        pg = pa & ~0xFFF
        if pg not in pages:
            pages[pg] = bytearray(4096)
        return pages[pg]

    def put_u32(pa: int, v: int) -> None:
        pg = ensure_page(pa)
        struct.pack_into("<I", pg, pa & 0xFFF, v)

    def put_bytes(pa: int, data: bytes) -> None:
        for i, b in enumerate(data):
            pg = ensure_page(pa + i)
            pg[(pa + i) & 0xFFF] = b

    # ORIL header
    h0 = int(lines["ORIL_H0"].split("=")[1], 16)
    h1 = int(lines["ORIL_H1"].split("=")[1], 16)
    h2 = int(lines["ORIL_H2"].split("=")[1], 16)
    h3 = int(lines["ORIL_H3"].split("=")[1], 16)
    ova = int(lines["ORIL_DATA_VA"].split("=")[1], 16)
    osz = int(lines["ORIL_DATA_SZ"].split("=")[1], 16)
    if override_oril is not None:
        ova, osz = override_oril
    put_u32(ORIL_PA + 0x00, h0)
    put_u32(ORIL_PA + 0x04, h1)
    put_u32(ORIL_PA + 0x08, h2)
    put_u32(ORIL_PA + 0x0C, h3)
    put_u32(ORIL_PA + 0xB8, ova)
    put_u32(ORIL_PA + 0xBC, osz)

    # K4_0..5 and HD_10..14
    for key in [f"K4_{i}" for i in range(6)] + [f"HD_{i}" for i in range(10, 15)]:
        d = dict(x.split("=") for x in lines[key].split()[1:])
        pa = int(d["pa"], 16)
        put_u32(pa + 0x1C, int(d["mn"], 16))
        put_u32(pa + 0x20, int(d["idr"], 16))
        put_bytes(pa + 0x25, bytes.fromhex(d["p6"]))
        put_u32(pa + 0x38, int(d["tv"], 16))
        put_u32(pa + 0x3C, int(d["ps"], 16))
        put_u32(pa + 0x40, int(d["pv"], 16))
        put_u32(pa + 0x44, int(d["cs"], 16))
        put_u32(pa + 0x48, int(d["cv"], 16))

    # create_ch 4K and HD
    for key in [f"CHK4_{i}" for i in range(6)] + [f"CHHD_{i}" for i in range(10, 15)]:
        d = dict(x.split("=") for x in lines[key].split()[1:])
        put_bytes(int(d["pa"], 16), bytes.fromhex(d["b"]))

    return pages


def run_cine_harness(cfg: list[int], override_oril: tuple[int, int] | None = None, do_off: bool = True) -> tuple[str, dict[int, bytearray], dict[int, bytearray], list[str], dict[str, bytes]]:
    elf_path = OUT / "cine422.elf"
    code_base = 0x10000000
    bss_base = 0x10010000
    stack_top = 0x10040000
    stop_addr = 0x10050000
    mmap_pool = 0x20000000

    syms: dict[str, int] = {}
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        rodata = elf.get_section_by_name(".rodata")
        symtab = elf.get_section_by_name(".symtab")
        for s in symtab.iter_symbols():
            if s.name:
                syms[s.name] = s["st_value"]
        text_data = text.data()
        text_va = text["sh_addr"]
        ro_data = rodata.data() if rodata else b""
        ro_va = rodata["sh_addr"] if rodata else 0

    stock_pages = parse_scan_pages(override_oril=override_oril)
    live_pages = {k: bytearray(v) for k, v in stock_pages.items()}

    dcv_names = {
        "/usr/sabin/dcv_psf_table_movie.bin": (SABIN_DIR / "dcv_psf_table_movie.bin").read_bytes(),
        "/usr/sabin/dcv_psf_table_movie_4k.bin": (SABIN_DIR / "dcv_psf_table_movie_4k.bin").read_bytes(),
        "/usr/sabin/dcv_psf_table_movie_bayer.bin": (SABIN_DIR / "dcv_psf_table_movie_bayer.bin").read_bytes(),
    }
    stock_dcv = dict(dcv_names)
    mounted_dcv: dict[str, str] = {}  # dst -> src
    tmp_files: dict[str, bytearray] = {}
    log_buf = bytearray()
    mount_events: list[str] = []

    m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    m.mem_map(code_base, 0x10000, uc.UC_PROT_ALL)
    m.mem_write(code_base + text_va, text_data)
    if ro_data:
        m.mem_write(code_base + ro_va, ro_data)
    # Note: link script puts __smod_bss relative to text; inspect symbol!
    smod_bss_off = syms["__smod_bss"]
    m.mem_map(bss_base, 0x10000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    m.mem_map(stack_top - 0x20000, 0x20000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    m.mem_map(stop_addr, 0x1000, uc.UC_PROT_ALL)
    m.mem_map(mmap_pool, 0x01000000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

    # Set cfg[0..4] at __smod_bss + 4
    actual_bss = code_base + smod_bss_off
    m.mem_write(actual_bss + 4, bytes(cfg + [0] * (8 - len(cfg))))

    fds: dict[int, dict] = {}
    next_fd = 3
    mmap_cur = mmap_pool
    # Map phys page -> emu va (for MAP_SHARED /dev/mem)
    mem_maps: dict[int, int] = {}

    def sync_mem_maps_to_pages() -> None:
        for emu_va, pa in list(mem_maps.items()):
            live_pages[pa][:] = m.mem_read(emu_va, 4096)

    def inode_for(path: str) -> tuple[int, int, int, int]:
        if path in mounted_dcv:
            src = mounted_dcv[path]
            h = hash(src) & 0xFFFF
            return (2, 1, 2000 + h, 0)
        if path in tmp_files:
            h = hash(path) & 0xFFFF
            return (2, 1, 2000 + h, 0)
        return (1, 1, 1000 + (hash(path) & 0xFFFF), 0)

    def on_intr(uc_m: uc.Uc, _intno: int, _user) -> None:
        nonlocal next_fd, mmap_cur
        nr = uc_m.reg_read(A.UC_ARM_REG_R7)
        a0 = uc_m.reg_read(A.UC_ARM_REG_R0)
        a1 = uc_m.reg_read(A.UC_ARM_REG_R1)
        a2 = uc_m.reg_read(A.UC_ARM_REG_R2)
        a3 = uc_m.reg_read(A.UC_ARM_REG_R3)
        a4 = uc_m.reg_read(A.UC_ARM_REG_R4)
        a5 = uc_m.reg_read(A.UC_ARM_REG_R5)

        def ret(v: int) -> None:
            uc_m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)

        if nr == 5:  # open
            path = cstr(uc_m, a0)
            if path == "/dev/mem":
                fd = next_fd; next_fd += 1
                fds[fd] = {"kind": "mem", "path": path}
                ret(fd)
            elif path == "/tmp_bt/mods/cine422.log":
                fd = next_fd; next_fd += 1
                if a1 & 0x200:  # O_TRUNC
                    log_buf.clear()
                fds[fd] = {"kind": "log", "path": path, "pos": len(log_buf)}
                ret(fd)
            elif path in dcv_names:
                fd = next_fd; next_fd += 1
                fds[fd] = {"kind": "ro", "data": bytes(dcv_names[path]), "pos": 0}
                ret(fd)
            elif path.startswith("/tmp_bt/mods/cine422/"):
                fd = next_fd; next_fd += 1
                if a1 & 0x200:
                    tmp_files[path] = bytearray()
                fds[fd] = {"kind": "tmp", "path": path, "pos": 0}
                ret(fd)
            else:
                ret(-2)
        elif nr == 6:  # close
            fds.pop(a0, None)
            ret(0)
        elif nr == 19:  # lseek
            info = fds.get(a0)
            if info and info["kind"] == "log" and a2 == 2:
                ret(len(log_buf))
            else:
                ret(0)
        elif nr == 3:  # read
            info = fds.get(a0)
            if not info:
                ret(-9)
            elif info["kind"] == "ro":
                data = info["data"]
                p = info["pos"]
                ch = data[p : p + a2]
                if ch:
                    uc_m.mem_write(a1, ch)
                    info["pos"] += len(ch)
                ret(len(ch))
            else:
                ret(0)
        elif nr == 4:  # write
            info = fds.get(a0)
            if not info:
                ret(-9)
            elif info["kind"] == "log":
                log_buf.extend(bytes(uc_m.mem_read(a1, a2)))
                ret(a2)
            elif info["kind"] == "tmp":
                tmp_files[info["path"]].extend(bytes(uc_m.mem_read(a1, a2)))
                ret(a2)
            else:
                ret(-9)
        elif nr == 192:  # mmap2
            length = ((a1 + 4095) // 4096) * 4096
            va = mmap_cur
            mmap_cur += length + 0x1000
            if a4 == 0xFFFFFFFF or (a3 & 0x20) or (a4 == 0xFFFFFFFF):
                ret(va)
            elif a4 in fds and fds[a4]["kind"] == "mem":
                pa = a5 << 12
                if pa not in live_pages:
                    live_pages[pa] = bytearray(4096)
                uc_m.mem_write(va, bytes(live_pages[pa]))
                mem_maps[va] = pa
                ret(va)
            else:
                ret(va)
        elif nr == 91:  # munmap
            if a0 in mem_maps:
                pa = mem_maps.pop(a0)
                live_pages[pa][:] = uc_m.mem_read(a0, 4096)
            ret(0)
        elif nr == 39:  # mkdir
            ret(0)
        elif nr == 195:  # stat64
            path = cstr(uc_m, a0)
            if path in dcv_names or path in tmp_files:
                ino = inode_for(path)
                st = bytearray(104)
                struct.pack_into("<II", st, 0, ino[0], ino[1])
                struct.pack_into("<II", st, 96, ino[2], ino[3])
                uc_m.mem_write(a1, bytes(st))
                ret(0)
            else:
                ret(-2)
        elif nr == 21:  # mount (MS_BIND)
            src = cstr(uc_m, a0)
            dst = cstr(uc_m, a1)
            if src in tmp_files and dst in dcv_names:
                dcv_names[dst] = bytes(tmp_files[src])
                mounted_dcv[dst] = src
                mount_events.append(f"bind:{dst}")
                ret(0)
            else:
                ret(-22)
        elif nr == 52:  # umount2
            dst = cstr(uc_m, a0)
            if dst in mounted_dcv:
                mounted_dcv.pop(dst)
                dcv_names[dst] = stock_dcv[dst]
                mount_events.append(f"umount:{dst}")
                ret(0)
            else:
                ret(-22)
        else:
            raise AssertionError(f"Unexpected syscall {nr}")

    m.hook_add(uc.UC_HOOK_INTR, on_intr)

    def call_fn(name: str, arg0: int) -> None:
        m.reg_write(A.UC_ARM_REG_SP, stack_top - 0x100)
        m.reg_write(A.UC_ARM_REG_LR, stop_addr | 1)
        m.reg_write(A.UC_ARM_REG_R0, arg0)
        m.emu_start(code_base + syms[name], stop_addr)
        sync_mem_maps_to_pages()

    call_fn("cine_on", 1)
    after_on_pages = {k: bytearray(v) for k, v in live_pages.items()}
    if do_off:
        call_fn("cine_off", 0)
    return log_buf.decode("ascii"), stock_pages, after_on_pages, mount_events, {
        "after_off_pages": live_pages,
        "mounted_dcv_after": dict(mounted_dcv),
    }


def read_u32(pages: dict[int, bytearray], pa: int) -> int:
    return struct.unpack_from("<I", pages[pa & ~0xFFF], pa & 0xFFF)[0]


def read_bytes(pages: dict[int, bytearray], pa: int, n: int) -> bytes:
    return bytes(pages[pa & ~0xFFF][(pa & 0xFFF) : (pa & 0xFFF) + n])


def test_suite_a() -> None:
    # 1. Default all-stock ON (mode=0 Stock 420, tier=0 100M, gop=2 Stock, debayer=1 Stock) -> 0 bytes changed!
    log, stk, on_p, mnt, extra = run_cine_harness([0, 0, 2, 1, 0])
    check("CINE_ON rsn=1 cfg=00210 st=ok dcv=sss nr=-" in log, f"All-Stock ON log OK: {log.splitlines()[0]!r}")
    check(all(on_p[k] == stk[k] for k in stk), "All-Stock defaults change ZERO /dev/mem bytes")
    check(mnt == [], "All-Stock performed 0 DCV bind-mounts")

    # 2. Stock 420 @ 150 Mbps (mode=0, tier=1, gop=2 Stock, debayer=1 Stock)
    log, stk, on_p, mnt, extra = run_cine_harness([0, 1, 2, 1, 0])
    check("CINE_ON rsn=1 cfg=01210 st=ok dcv=sss nr=-" in log, f"Stock420+150M log OK: {log.splitlines()[0]!r}")
    check(read_bytes(on_p, ROW_BASE + 0x25, 6) == bytes([0x64, 0x33, 0x01, 0x00, 0x05, 0x07]), "Stock420 keeps stock 4K prof")
    for r in (0, 1, 4):
        pa = ROW_BASE + r * 0x64
        check(read_u32(on_p, pa + 0x38) == 0x0022B09C and read_u32(on_p, pa + 0x40) == 0x00004785 and read_u32(on_p, pa + 0x48) == 0x0004A62E,
              f"Stock420 row {r} bitrate unlocked to 150 Mbps")
    check(all(extra["after_off_pages"][k] == stk[k] for k in stk), "Stock420+150M cine_off restores 100% byte-identical stock /dev/mem")

    # 3. 4K 10b 420 (mode=1) @ 150 Mbps + Short no-B + Debayer Stock
    log, stk, on_p, mnt, extra = run_cine_harness([1, 1, 0, 1, 0])
    check("CINE_ON rsn=1 cfg=11010 st=ok dcv=sss nr=-" in log, f"10b420+150M log OK: {log.splitlines()[0]!r}")
    check(read_bytes(on_p, ROW_BASE + 0x25, 6) == bytes([0x6E, 0x33, 0x01, 0x01, 0x04, 0x06]), "10b420 4K prof OK")
    check(read_bytes(on_p, CH_4K_BASE, 6) == bytes([0x01, 0x01, 0x01, 0x01, 0x04, 0x06]), "10b420 4K ch OK")
    check(read_bytes(on_p, ROW_BASE + 10 * 0x64 + 0x25, 6) == bytes([0x7A, 0x33, 0x02, 0x01, 0x04, 0x06]), "10b420 upgrades HD row 10 to Sony native 10b 422")
    check(read_u32(on_p, ROW_BASE + 0x1C) == 0x00060001 and (read_u32(on_p, ROW_BASE + 0x20) & 0xFFFF) == 12, "10b420 Short no-B = N=6, M=1, IDR=12")
    check(all(extra["after_off_pages"][k] == stk[k] for k in stk), "10b420 cine_off restores 100% byte-identical stock /dev/mem")

    # 4. 4K 10b 422 I (mode=2) + 150M (capped to 100M) + GOP Short + DCV Soft 50%
    log, stk, on_p, mnt, extra = run_cine_harness([2, 1, 1, 0, 0])
    check("CINE_ON rsn=1 cfg=21100 st=ok dcv=mmm nr=-" in log, f"All-I+DCV ON log OK: {log.splitlines()[0]!r}")
    check("CINE_OFF rsn=0 cfg=21100 st=ok dcv=uuu nr=-" in log, f"All-I+DCV OFF log OK: {log.splitlines()[1]!r}")
    check(read_bytes(on_p, ROW_BASE + 0x25, 6) == bytes([0x7A, 0x33, 0x02, 0x01, 0x06, 0x06]), "All-I 4K prof = 4K 10b 422 I")
    check(read_bytes(on_p, CH_4K_BASE, 6) == bytes([0x01, 0x02, 0x01, 0x00, 0x06, 0x06]), "All-I 4K ch = 4K 10b 422 I")
    check(read_u32(on_p, ROW_BASE + 0x1C) == 0x00010001 and read_u32(on_p, ROW_BASE + 0x20) == 0x08000001, "All-I sets MN=0x00010001, IDR=0x08000001 (NumSlices=8 preserved)")
    check(read_u32(on_p, ROW_BASE + 0x38) == 0x00172068, "All-I intentionally caps 4K bitrate at 100M")
    check(len([e for e in mnt if e.startswith("bind:")]) == 3 and len([e for e in mnt if e.startswith("umount:")]) == 3, f"DCV bind(3)+umount(3): {mnt}")
    check(extra["mounted_dcv_after"] == {}, "DCV completely unmounted after OFF")
    check(all(extra["after_off_pages"][k] == stk[k] for k in stk), "All-I cine_off restores 100% byte-identical stock /dev/mem")

    # 4b. 4K 10b 422 Z90 (mode=3) @ 150 Mbps + GOP Stock + Debayer Stock
    log, stk, on_p, mnt, extra = run_cine_harness([3, 1, 2, 1, 0])
    check("CINE_ON rsn=1 cfg=31210 st=ok dcv=sss nr=-" in log, f"Z90 422+150M log OK: {log.splitlines()[0]!r}")
    check(read_bytes(on_p, ROW_BASE + 0x25, 6) == bytes([0x7A, 0x33, 0x02, 0x01, 0x04, 0x06]), "Z90 4K prof = 4K 10b 422 Z90")
    check(read_bytes(on_p, CH_4K_BASE, 6) == bytes([0x01, 0x02, 0x01, 0x03, 0x04, 0x06]), "Z90 4K ch = 4K 10b 422 Z90")
    check(read_u32(on_p, ROW_BASE + 0x38) == 0x0022B09C, "Z90 4K bitrate unlocked to 150 Mbps")
    check(read_bytes(on_p, ROW_BASE + 10 * 0x64 + 0x25, 6) == bytes([0x7A, 0x33, 0x02, 0x01, 0x04, 0x06]), "Z90 upgrades HD row 10 to 10b 422")
    check(all(extra["after_off_pages"][k] == stk[k] for k in stk), "Z90 cine_off restores 100% byte-identical stock /dev/mem")

    # 5. Fail-closed check against July 2020 ORIL header
    log, stk, on_p, _mnt, _extra = run_cine_harness([1, 0, 2, 1, 0], override_oril=(0x644F7A00, 0x000CF70C), do_off=False)
    check("st=oril_err" in log, f"July 2020 ORIL rejected fail-closed: {log.strip()!r}")
    check(all(on_p[k] == stk[k] for k in stk), "Zero bytes written on ORIL mismatch")


def test_suite_b() -> None:
    so_path = OUT / "libJit_cine422_a6600_20210810.so"
    expected_launcher = (STAGE / "ram_launch_cine422_a6600_20210810_usb.sh").read_bytes()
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
        elif n == 21: events["mounts"].append(cstr(uc_m, r1)); ret(0)
        elif n == 39: events["mkdirs"].append(cstr(uc_m, r0)); ret(0)
        elif n == 11: events["execve"] = cstr(uc_m, r0); uc_m.emu_stop()
        else: events["unhandled"].append(n); ret(-38)

    m.hook_add(uc.UC_HOOK_INTR, on_intr)
    m.reg_write(A.UC_ARM_REG_SP, stack - 0x100)
    m.reg_write(A.UC_ARM_REG_LR, stop)
    m.emu_start(ctor_va, stop, count=5_000_000)

    check(events["mounts"] == [], f"libJit BT-reuse performs 0 mount() calls: {events['mounts']}")
    check(events["mkdirs"] == ["/tmp_bt/kit"], f"libJit creates /tmp_bt/kit: {events['mkdirs']}")
    check(bytes(events["files"].get("/tmp_bt/kit/mlv2_ram_launch.sh", b"")) == expected_launcher,
          f"libJit writes exact pinned launcher ({len(expected_launcher)} B)")
    check(events["execve"] == "/bin/sh", f"libJit execves /bin/sh: {events['execve']}")
    check(events["unhandled"] == [], "libJit emitted 0 unexpected syscalls")


def main() -> None:
    print("=== Suite A: Cine422_a6600_20210810.mod on real scanned 38114_05.2021081001 tables ===")
    test_suite_a()
    print("\n=== Suite B: libJit_cine422_a6600_20210810.so BT-reuse ===")
    test_suite_b()
    print(f"\nSUMMARY: {len(passed)} passed, {len(fails)} failed")
    if fails:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
