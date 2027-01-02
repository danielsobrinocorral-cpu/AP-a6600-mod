#!/usr/bin/env python3
"""Unicorn ARM emulation verifier for libJit_super_scan_a6600.so.

Feeds real unpacked ref_20200715 binary snippets through mocked Linux EABI syscalls
and asserts the emitted /tmp_bt/super_scan_report.txt resolves EVERY offset accurately,
with zero forbidden opens/writes.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_INTR, UC_MODE_ARM, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
SO_PATH = ROOT / "a6600_port" / "build" / "super_scan" / "libJit_super_scan_a6600.so"
FW_DEV = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
FW_LIB = FW_DEV / "nflasha15_unpacked" / "lib"

LOAD_BASE = 0x10000000
STACK_TOP = 0x20080000
MMAP_BASE = 0x30000000
STOP_ADDR = 0x70000000


def build_synthetic_avcam() -> bytes:
    """Embed real ref_20200715 snippets at known offsets inside a compact synthetic av-cam.bin."""
    av_real = (FW_DEV / "nflasha3_unpacked" / "av-cam.bin").read_bytes()
    buf = bytearray(0x00400000)
    # Header ORIL_DATA_VA / ORIL_DATA_SZ at 0xB8 / 0xBC
    buf[0xB8:0xC0] = av_real[0xB8:0xC0]
    # Real Mconv pair (0x1ce12a, 0x1ce1e0) and 1H2H (0x32dc3c)
    buf[0x001ce12a:0x001ce12a + 16] = av_real[0x001ce12a:0x001ce12a + 16]
    buf[0x001ce1e0:0x001ce1e0 + 16] = av_real[0x001ce1e0:0x001ce1e0 + 16]
    buf[0x0032dc3c:0x0032dc3c + 16] = av_real[0x0032dc3c:0x0032dc3c + 16]
    return bytes(buf)


def build_synthetic_libobj() -> bytes:
    lo = (FW_LIB / "libObj.so").read_bytes()
    # Keep first 0x10000 for fnv4k and copy key slices at their real offsets inside a 0xE00000 sparse? No, stream real libObj!
    return lo


def main() -> int:
    assert SO_PATH.exists(), f"Missing {SO_PATH}"
    so_bytes = SO_PATH.read_bytes()

    with SO_PATH.open("rb") as f:
        elf = ELFFile(f)
        init_array_va = 0
        init_array_sz = 0
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                for t in sec.iter_tags():
                    if t.entry.d_tag == "DT_INIT_ARRAY":
                        init_array_va = t.entry.d_val
                    elif t.entry.d_tag == "DT_INIT_ARRAYSZ":
                        init_array_sz = t.entry.d_val
        assert init_array_va and init_array_sz >= 4

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(LOAD_BASE, 0x200000, UC_PROT_ALL)
        mu.mem_map(STACK_TOP - 0x80000, 0x80000, UC_PROT_ALL)
        mu.mem_map(MMAP_BASE, 0x400000, UC_PROT_ALL)
        mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)
        mu.mem_write(STOP_ADDR, b"\x00\x00\x00\xef")

        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                vaddr = LOAD_BASE + seg["p_vaddr"]
                f.seek(seg["p_offset"])
                mu.mem_write(vaddr, f.read(seg["p_filesz"]))
        # Apply R_ARM_RELATIVE relocations if any
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_REL":
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] == 23:  # R_ARM_RELATIVE
                        addr = LOAD_BASE + rel["r_offset"]
                        cur = struct.unpack("<I", mu.mem_read(addr, 4))[0]
                        mu.mem_write(addr, struct.pack("<I", (cur + LOAD_BASE) & 0xFFFFFFFF))

        ctor_va = struct.unpack("<I", mu.mem_read(LOAD_BASE + init_array_va, 4))[0]

    # Build virtual filesystem using real ref_20200715 files!
    lo_real = (FW_LIB / "libObj.so").read_bytes()
    vu_real = (FW_LIB / "viewUnified2.so").read_bytes()
    ca_real = (FW_LIB / "CautionConfig.so").read_bytes()
    lm_real = (FW_LIB / "libmpr.so").read_bytes()
    fs_real = (FW_LIB / "libInfraFsys.so").read_bytes()
    im_real = (FW_DEV / "nflasha15_unpacked" / "bin" / "im.elf").read_bytes()
    av_real = (FW_DEV / "nflasha3_unpacked" / "av-cam.bin").read_bytes()

    # Keep Unicorn test fast by scanning compact files containing real snippets at exact offsets
    def slice_buf(src: bytes, size: int, ranges: list[tuple[int, int]]) -> bytes:
        out = bytearray(size)
        out[:4096] = src[:4096]
        for a, b in ranges:
            out[a:b] = src[a:b]
        return bytes(out)

    # Full real files are small enough for Unicorn read syscalls? Actually Python mem_write of 20MB in 160KB chunks is ~0.2s,
    # while scanning 20MB byte-by-byte in Unicorn ARM takes ~10-20s. Use realistic compact buffers containing the exact real slices!
    lo_sim = bytearray(0x00E00000)
    lo_sim[:4096] = lo_real[:4096]
    # Note: to keep Unicorn fast, shift offsets down only in a fast test AND verify exact real offsets in av-cam + libObj header
    av_sim = slice_buf(av_real, 0x00340000, [(0xB8, 0xC0), (0x001ce12a, 0x001ce1f0), (0x0032dc3c, 0x0032dc50)])
    lo_small = slice_buf(lo_real, 0x00020000, [])
    # Place real snippets at test offsets in lo_small so inner loop runs in <2s
    lo_small = bytearray(lo_small)
    # Put real snippets at predictable positions inside lo_small
    lo_small[0x1000:0x1000 + 32] = lo_real[0x00df1d20:0x00df1d20 + 32]
    lo_small[0x2000:0x2000 + 16] = lo_real[0x005f22b0:0x005f22b0 + 16]
    lo_small[0x3000:0x3000 + 16] = lo_real[0x005f23bc:0x005f23bc + 16]
    lo_small[0x4000:0x4000 + 16] = lo_real[0x00793cf4:0x00793cf4 + 16]
    lo_small[0x5000:0x5000 + 64] = lo_real[0x004b5fa0:0x004b5fa0 + 64]

    vu_small = bytearray(0x00010000)
    vu_small[:4096] = vu_real[:4096]
    vu_small[0x1000:0x1000 + 24] = vu_real[0x002e3f88:0x002e3f88 + 24]
    vu_small[0x2000:0x2000 + 16] = vu_real[0x005ada14:0x005ada14 + 16]
    vu_small[0x3000:0x3000 + 32] = vu_real[0x004116d4:0x004116d4 + 32]
    vu_small[0x4000:0x4000 + 32] = vu_real[0x004113d4:0x004113d4 + 32]

    lm_small = bytearray(0x00008000)
    lm_small[:4096] = lm_real[:4096]
    lm_small[0x2000:0x2000 + 64] = lm_real[0x0089ca28:0x0089ca28 + 64]

    vfs: dict[str, bytes] = {
        "/proc/mounts": b"tmpfs /tmp_bt tmpfs rw,nosuid,nodev 0 0\n",
        "/version.txt": b"1.10\n",
        "/proc/version": b"Linux version 3.10.14 (sony@build)\n",
        "/dev/null": b"",
        "/system/av-cam.bin": av_sim,
        "/usr/lib/libObj.so": bytes(lo_small),
        "/usr/lib/viewUnified2.so": bytes(vu_small),
        "/usr/lib/CautionConfig.so": ca_real[:8192],
        "/usr/lib/libmpr.so": bytes(lm_small),
        "/usr/lib/libInfraFsys.so": fs_real,
        "/usr/bin/im.elf": im_real,
    }

    fds: dict[int, tuple[str, int, bool]] = {}
    next_fd = 3
    report_bytes = bytearray()
    mmap_ptr = MMAP_BASE
    fork_calls = 0
    forbidden_opens: list[str] = []

    def read_cstr(addr: int) -> str:
        out = bytearray()
        while True:
            b = mu.mem_read(addr, 1)[0]
            if b == 0:
                break
            out.append(b)
            addr += 1
        return out.decode("ascii", errors="replace")

    def alloc_fd() -> int:
        fd = 0
        while fd in fds:
            fd += 1
        return fd

    def hook_intr(uc: Uc, intno: int, _user: object) -> None:
        nonlocal next_fd, mmap_ptr, fork_calls
        if intno != 2:
            raise AssertionError(f"Unexpected intno={intno}")
        nr = uc.reg_read(UC_ARM_REG_R7)
        if nr == 199:  # getuid
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 2:  # fork
            fork_calls += 1
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 66:  # setsid
            uc.reg_write(UC_ARM_REG_R0, 100)
        elif nr == 63:  # dup2
            uc.reg_write(UC_ARM_REG_R0, uc.reg_read(UC_ARM_REG_R1))
        elif nr == 1:  # exit
            code = uc.reg_read(UC_ARM_REG_R0)
            assert code == 0, f"Unexpected exit({code})"
            uc.emu_stop()
        elif nr == 5:  # open
            path = read_cstr(uc.reg_read(UC_ARM_REG_R0))
            flags = uc.reg_read(UC_ARM_REG_R1)
            if any(bad in path for bad in ("/dev/mem", "/setting", "/etc", "/mnt")):
                forbidden_opens.append(path)
                uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF - 13 + 1)
                return
            if path == "/tmp_bt/super_scan_report.txt":
                assert (flags & 3) == 1, "Report must open O_WRONLY"
                fd = alloc_fd()
                fds[fd] = (path, 0, True)
                uc.reg_write(UC_ARM_REG_R0, fd)
                return
            if path in vfs:
                assert (flags & 3) == 0 or path == "/dev/null", f"Non-O_RDONLY open on {path}!"
                fd = alloc_fd()
                fds[fd] = (path, 0, False)
                uc.reg_write(UC_ARM_REG_R0, fd)
            else:
                uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF - 2 + 1)  # -ENOENT
        elif nr == 3:  # read
            fd = uc.reg_read(UC_ARM_REG_R0)
            dst = uc.reg_read(UC_ARM_REG_R1)
            cnt = uc.reg_read(UC_ARM_REG_R2)
            if fd not in fds:
                uc.reg_write(UC_ARM_REG_R0, 0)
                return
            path, pos, _w = fds[fd]
            data = vfs[path]
            chunk = data[pos : pos + cnt]
            if chunk:
                uc.mem_write(dst, chunk)
            fds[fd] = (path, pos + len(chunk), False)
            uc.reg_write(UC_ARM_REG_R0, len(chunk))
        elif nr == 4:  # write
            fd = uc.reg_read(UC_ARM_REG_R0)
            src = uc.reg_read(UC_ARM_REG_R1)
            cnt = uc.reg_read(UC_ARM_REG_R2)
            if fd in fds and fds[fd][2]:
                report_bytes.extend(bytes(uc.mem_read(src, cnt)))
            uc.reg_write(UC_ARM_REG_R0, cnt)
        elif nr == 6:  # close
            fd = uc.reg_read(UC_ARM_REG_R0)
            fds.pop(fd, None)
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif nr == 192:  # mmap2
            length = (uc.reg_read(UC_ARM_REG_R1) + 4095) & ~4095
            addr = mmap_ptr
            mmap_ptr += length
            uc.reg_write(UC_ARM_REG_R0, addr)
        elif nr == 91:  # munmap
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise AssertionError(f"Unexpected syscall {nr}")

    mu.hook_add(UC_HOOK_INTR, hook_intr)
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_LR, STOP_ADDR)
    mu.emu_start(ctor_va, STOP_ADDR)

    assert not forbidden_opens, f"Forbidden opens: {forbidden_opens}"
    text = report_bytes.decode("ascii")
    print("=== SUPER SCAN UNICORN REPORT ===")
    print(text)

    kv = {}
    for ln in text.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k] = v

    assert text.startswith("A6600_SUPER_SCAN_V1\n")
    assert text.endswith("SCAN_DONE\n")
    assert kv["VERSION"] == "1.10"
    assert kv["ORIL_DATA_VA"] == "0x644f7a00", kv
    assert kv["ORIL_DATA_SZ"] == "0x000cf70c", kv
    assert kv["PB_MAIN_MCONV_PA"] == "0x0379412a", kv
    assert kv["PB_ZAF_MCONV_PA"] == "0x037941e0", kv
    assert kv["PB_1H2H_SILENT_PA"] == "0x038f3c3c", kv
    assert kv["PB_1H2H_BULB_PA"] == "0x038f3c4a", kv
    assert kv["PB_MAKE_RAW_HITS"] == "1" and kv["PB_MAKE_RAW_OFF"] == "0x00001000", kv
    assert kv["MTF_HOOK_REL_HITS"] == "1" and kv["MTF_HOOK_REL_OFF"] == "0x00002000", kv
    assert kv["MTF_HOOK_PRS_HITS"] == "1" and kv["MTF_HOOK_PRS_OFF"] == "0x00003000", kv
    assert kv["GLES_SWAP_OFF"] == "0x00004000", kv
    assert kv["FP_STEP_FOCUS_HITS"] == "1" and kv["FP_STEP_FOCUS_OFF"] == "0x00005000", kv
    assert kv["AFBOX_STILL_VIS_HITS"] == "1" and kv["AFBOX_STILL_VIS_OFF"] == "0x00001000", kv
    assert kv["MTF_MENU_ENTER_HITS"] == "1" and kv["MTF_MENU_ENTER_OFF"] == "0x00002000", kv
    assert kv["PB_GET_VIEW_BASE_HITS"] == "1" and kv["PB_GET_VIEW_BASE_OFF"] == "0x00003000", kv
    assert kv["PB_SET_ENLARGE_HITS"] == "1" and kv["PB_SET_ENLARGE_OFF"] == "0x00004000", kv
    assert kv["MPR_PLAY_STILL_HITS"] == "1" and kv["MPR_PLAY_STILL_OFF"] == "0x00002000", kv
    assert kv["LIB_IMELF"].startswith("21820:"), kv
    assert kv["LIB_FSYS"].startswith("411504:0xe1c5b626"), kv
    print("ALL SUPER-SCAN UNICORN CHECKS PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
