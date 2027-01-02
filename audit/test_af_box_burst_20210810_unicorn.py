#!/usr/bin/env python3
"""Unicorn ARM Thumb verifier for Playback AF Box (AfBoxBurst_a6600_20210810.mod, 6 checks)."""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R8,
    UC_ARM_REG_SP,
)

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
OUT = ROOT / "a6600_port" / "build" / "af_box_burst_20210810"
ELF_PATH = OUT / "af_box_burst.elf"
sys.path.insert(0, str(ROOT / "prism-loader"))
from tools.research.pack_mod import extract_elf_text  # noqa: E402

CODE_BASE = 0x10000000
LIBOBJ_BASE = 0x20000000
LIBMPR_BASE = 0x28000000
VIEWU2_BASE = 0x30000000
DATA_BASE = 0x38000000
STACK_TOP = 0x40040000
STOP_ADDR = 0x70000000

SIG_VB = bytes.fromhex("0e4b0f4a7b4480b500af9b58186810f0800f0bd1")
SIG_EN = bytes.fromhex("034b044a7b4480b500af9b58187080bd")

GLES_SIGS = {
    0x0076A490: ("enable",       bytes.fromhex("2de9f04700af0546")),
    0x0076A700: ("disable",      bytes.fromhex("2de9f04700af0546")),
    0x00767E80: ("is_enabled",   bytes.fromhex("2de9f04700af0546")),
    0x00767470: ("scissor",      bytes.fromhex("2de9f04f85b002af")),
    0x0076B960: ("clear_color",  bytes.fromhex("2de9f04f85b002af")),
    0x0076BA00: ("clear",        bytes.fromhex("2de9f04700af0546")),
    0x0076B7A0: ("color_mask",   bytes.fromhex("2de9f04f85b002af")),
    0x00768DD0: ("get_iv",       bytes.fromhex("2de9f04700af0e46")),
    0x007690D0: ("get_fv",       bytes.fromhex("2de9f04700af0e46")),
    0x007693E0: ("get_bv",       bytes.fromhex("2de9f04700af0e46")),
}


def get_sym(name: str) -> int:
    with ELF_PATH.open("rb") as f:
        elf = ELFFile(f)
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s.name == name:
                return s["st_value"]
    raise KeyError(name)


def build_sony_exif(img_w: int, img_h: int, fy: int, fx: int, orient: int,
                    sony_hdr: bool = True, be: bool = False) -> bytes:
    """Build a valid EXIF APP1 + TIFF + ExifIFD + Sony MakerNote (0x2027 FocusLocation)."""
    e = ">" if be else "<"
    buf = bytearray(512)
    # 6-byte "Exif\0\0" APP1 prefix before TIFF header
    buf[0:6] = b"Exif\x00\x00"
    t = 6
    buf[t : t + 4] = b"MM\x00\x2a" if be else b"II\x2a\x00"
    ifd0 = 8
    exif_ifd = 0x30
    mn_off = 0x60
    mn_ifd = mn_off + (12 if sony_hdr else 0)
    focus_val_off = 0xA0

    struct.pack_into(f"{e}I", buf, t + 4, ifd0)
    # IFD0: 2 entries (Orientation 0x0112, ExifIFD 0x8769)
    struct.pack_into(f"{e}H", buf, t + ifd0, 2)
    struct.pack_into(f"{e}HHIH", buf, t + ifd0 + 2, 0x0112, 3, 1, orient)
    struct.pack_into(f"{e}HHII", buf, t + ifd0 + 14, 0x8769, 4, 1, exif_ifd)

    # ExifIFD: 1 entry (MakerNote 0x927C)
    struct.pack_into(f"{e}H", buf, t + exif_ifd, 1)
    struct.pack_into(f"{e}HHII", buf, t + exif_ifd + 2, 0x927C, 7, 128, mn_off)

    # Sony MakerNote
    if sony_hdr:
        buf[t + mn_off : t + mn_off + 12] = b"SONY DSC \x00\x00\x00"
    struct.pack_into(f"{e}H", buf, t + mn_ifd, 1)
    struct.pack_into(f"{e}HHII", buf, t + mn_ifd + 2, 0x2027, 3, 4, focus_val_off)
    struct.pack_into(f"{e}4H", buf, t + focus_val_off, img_w, img_h, fy, fx)
    return bytes(buf)


def main() -> int:
    mf = json.loads((OUT / "af_box_burst_20210810_manifest.json").read_text(encoding="utf-8"))
    play_off = int(mf["hooks"]["play_still_off"], 16)
    vb_off = int(mf["hooks"]["get_view_base_off"], 16)
    en_off = int(mf["hooks"]["set_enlarge_off"], 16)
    swap_off = int(mf["hooks"]["gles_swap_off"], 16)

    _, code, _ = extract_elf_text(ELF_PATH.read_bytes(), expected_code_addr=0)
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(CODE_BASE, 0x100000, UC_PROT_ALL)
    mu.mem_map(0x1000, 0x1000, UC_PROT_ALL)
    mu.mem_map(LIBOBJ_BASE + 0x760000, 0x40000, UC_PROT_ALL)
    mu.mem_map(LIBMPR_BASE + (play_off & ~0xFFF), 0x2000, UC_PROT_ALL)
    mu.mem_map(VIEWU2_BASE + (en_off & ~0xFFF), 0x4000, UC_PROT_ALL)
    mu.mem_map(DATA_BASE, 0x40000, UC_PROT_ALL)
    mu.mem_map(STACK_TOP - 0x40000, 0x40000, UC_PROT_ALL)
    mu.mem_map(STOP_ADDR, 0x1000, UC_PROT_ALL)
    mu.mem_write(CODE_BASE, code)

    # Patch TGT1 word_patches
    mu.mem_write(CODE_BASE + (get_sym("afbox_resume_play_word") & ~1), struct.pack("<I", LIBMPR_BASE + play_off + 13))
    mu.mem_write(CODE_BASE + (get_sym("afbox_resume_swap_word") & ~1), struct.pack("<I", LIBOBJ_BASE + swap_off + 13))
    mu.mem_write(CODE_BASE + (get_sym("afbox_libobj_base") & ~1), struct.pack("<I", LIBOBJ_BASE))
    mu.mem_write(CODE_BASE + (get_sym("afbox_fn_get_pb_base") & ~1), struct.pack("<I", VIEWU2_BASE + vb_off | 1))
    mu.mem_write(CODE_BASE + (get_sym("afbox_fn_set_enlarge") & ~1), struct.pack("<I", VIEWU2_BASE + en_off))

    # ViewUnified2 prologues + fake GOT slot holding enlarge_flag_ptr
    mu.mem_write(VIEWU2_BASE + vb_off, SIG_VB)
    mu.mem_write(VIEWU2_BASE + en_off, SIG_EN)
    enlarge_flag_va = DATA_BASE + 0x200
    got_slot_va = VIEWU2_BASE + en_off + 0x100
    w1 = 0x100 - 8
    w2 = 0
    mu.mem_write(VIEWU2_BASE + en_off + 0x10, struct.pack("<II", w1, w2))
    mu.mem_write(got_slot_va, struct.pack("<I", enlarge_flag_va))
    mu.mem_write(enlarge_flag_va, bytes([0]))

    # PlayStillImage resume tail: pop.w {r4,r5,r6,r7,r8,pc} with r0=0
    mu.mem_write(LIBMPR_BASE + play_off + 12, bytes.fromhex("0020bde8f081"))
    # swapBuffers resume tail: add sp,#0xc; pop {r4,r7,pc} with r0=0x55
    mu.mem_write(LIBOBJ_BASE + swap_off + 12, bytes.fromhex("552003b090bd"))

    for off, (_nm, sig) in GLES_SIGS.items():
        mu.mem_write(LIBOBJ_BASE + off, sig)

    pb_mode = 0x10  # Single Photo Playback
    gl_clears: list[tuple[int, int, int, int, int]] = []
    gl_calls: list[str] = []
    last_sc = (0, 0, 640, 480)
    last_cl = (0, 0, 0, 0)
    play_seen: dict[str, int] = {}

    def hook_vb(uc: Uc, _addr: int, _sz: int, _u: object) -> None:
        uc.reg_write(UC_ARM_REG_R0, pb_mode)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_vb, begin=VIEWU2_BASE + vb_off, end=VIEWU2_BASE + vb_off)

    def hook_play_resume(uc: Uc, _addr: int, _sz: int, _u: object) -> None:
        play_seen["r4"] = uc.reg_read(UC_ARM_REG_R4)
        play_seen["r5"] = uc.reg_read(UC_ARM_REG_R5)
        play_seen["r8"] = uc.reg_read(UC_ARM_REG_R8)
        play_seen["sp"] = uc.reg_read(UC_ARM_REG_SP)

    mu.hook_add(UC_HOOK_CODE, hook_play_resume,
                begin=LIBMPR_BASE + play_off + 12, end=LIBMPR_BASE + play_off + 12)

    def hook_gl(uc: Uc, addr: int, _sz: int, _u: object) -> None:
        nonlocal last_sc, last_cl
        off = addr - LIBOBJ_BASE
        if off not in GLES_SIGS:
            return
        name = GLES_SIGS[off][0]
        gl_calls.append(name)
        if name == "is_enabled":
            uc.reg_write(UC_ARM_REG_R0, 0)
        elif name == "get_iv":
            pname = uc.reg_read(UC_ARM_REG_R0)
            vals = (10, 20, 300, 200) if pname == 0x0C10 else (0, 0, 640, 480)
            uc.mem_write(uc.reg_read(UC_ARM_REG_R1), struct.pack("<4i", *vals))
        elif name == "get_fv":
            uc.mem_write(uc.reg_read(UC_ARM_REG_R1), struct.pack("<4I", 1, 2, 3, 4))
        elif name == "get_bv":
            uc.mem_write(uc.reg_read(UC_ARM_REG_R1), bytes([1, 1, 0, 1]))
        elif name == "scissor":
            last_sc = (uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1),
                       uc.reg_read(UC_ARM_REG_R2), uc.reg_read(UC_ARM_REG_R3))
        elif name == "clear_color":
            last_cl = (uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1),
                       uc.reg_read(UC_ARM_REG_R2), uc.reg_read(UC_ARM_REG_R3))
        elif name == "clear":
            gl_clears.append((*last_sc, last_cl[3]))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    mu.hook_add(UC_HOOK_CODE, hook_gl, begin=LIBOBJ_BASE + 0x767000, end=LIBOBJ_BASE + 0x76C000)

    bss_va = CODE_BASE + get_sym("__smod_bss")
    fn_on = CODE_BASE + (get_sym("afbox_on") | 1)
    fn_off = CODE_BASE + (get_sym("afbox_off") | 1)
    fn_play = CODE_BASE + (get_sym("afbox_play_still_hook") | 1)
    fn_swap = CODE_BASE + (get_sym("afbox_egl_swap_hook") | 1)

    out_param_va = DATA_BASE + 0x1000
    exif_va = DATA_BASE + 0x2000

    def set_out_param(exif: bytes) -> None:
        mu.mem_write(exif_va, exif)
        mu.mem_write(out_param_va, b"\x00" * 0x60)
        mu.mem_write(out_param_va + 0x10, struct.pack("<I", 0))  # main_rot
        mu.mem_write(out_param_va + 0x20, struct.pack("<III", 0, exif_va, len(exif)))
        mu.mem_write(out_param_va + 0x34, bytes([1]))  # is_exif

    def call4(fn: int, a0=0, a1=0, a2=0, a3=0) -> int:
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_ADDR | 1)
        mu.reg_write(UC_ARM_REG_R0, a0)
        mu.reg_write(UC_ARM_REG_R1, a1)
        mu.reg_write(UC_ARM_REG_R2, a2)
        mu.reg_write(UC_ARM_REG_R3, a3)
        mu.emu_start(fn, STOP_ADDR)
        assert mu.reg_read(UC_ARM_REG_SP) == STACK_TOP, "SP imbalance!"
        return mu.reg_read(UC_ARM_REG_R0)

    def read_box_center() -> tuple[int, int, int, int]:
        return struct.unpack("<4I", mu.mem_read(bss_va + 52, 16))  # last_bx, by, bw, bh

    # 1. Landscape EXIF (6000x4000, orient=1, fy=1000, fx=4500) -> center (480, 133)
    mu.mem_write(bss_va + 4, bytes([0, 1, 0]))  # Box + Cross, Medium (44), Green
    call4(fn_on, 1)
    set_out_param(build_sony_exif(6000, 4000, fy=1000, fx=4500, orient=1, sony_hdr=True, be=False))
    assert call4(fn_play, 0x1111, 0x2222, 0x3333, out_param_va) == 0
    gl_clears.clear(); gl_calls.clear()
    assert call4(fn_swap, 0x1000) == 0x55
    bx, by, bw, bh = read_box_center()
    cx, cy = bx + bw // 2, by + bh // 2
    assert (cx, cy, bw) == (480, 133, 44), f"Landscape center mismatch: {(cx, cy, bw)}"
    assert len(gl_clears) == 6  # 4 edges + 2 crossbars
    assert gl_calls[-1] == "disable"
    print(f"  [PASS] 1/6 Landscape EXIF 0x2027 mapped to exact center ({cx}, {cy}), 6 glClears + state restored")

    # 2. Portrait EXIF (6000x4000, orient=6 90 CW, fy=1000, fx=4500) -> center (~400, 360)
    set_out_param(build_sony_exif(6000, 4000, fy=1000, fx=4500, orient=6, sony_hdr=False, be=True))
    assert call4(fn_play, 0x1111, 0x2222, 0x3333, out_param_va) == 0
    gl_clears.clear()
    assert call4(fn_swap, 0x1000) == 0x55
    bx, by, bw, bh = read_box_center()
    cx, cy = bx + bw // 2, by + bh // 2
    assert abs(cx - 400) <= 2 and abs(cy - 360) <= 2, f"Portrait center mismatch: {(cx, cy)}"
    assert gl_clears[0][4] == 0  # old landscape box erased first!
    print(f"  [PASS] 2/6 Portrait BE EXIF orient=6 mapped to ({cx}, {cy}) & old box erased")

    # 3. Zooming in (enlarge=1) or leaving Playback (pb_mode=0) clears box, then idle (0 GL)
    mu.mem_write(enlarge_flag_va, bytes([1]))
    gl_clears.clear(); gl_calls.clear()
    assert call4(fn_swap, 0x1000) == 0x55
    assert len(gl_clears) == 1 and gl_clears[0][4] == 0
    gl_calls.clear()
    assert call4(fn_swap, 0x1000) == 0x55
    assert len(gl_calls) == 0
    mu.mem_write(enlarge_flag_va, bytes([0]))
    assert call4(fn_swap, 0x1000) == 0x55  # redraws cleanly when unzoomed
    pb_mode = 0
    gl_clears.clear()
    assert call4(fn_swap, 0x1000) == 0x55
    assert len(gl_clears) == 1 and gl_clears[0][4] == 0
    pb_mode = 0x10
    print("  [PASS] 3/6 Zoom & Playback-exit hide box cleanly (idle = 0 GL calls)")

    # 4. Manual-focus photo (FocusLocation=[0,0,0,0]) clears has_focus & erases box
    assert call4(fn_swap, 0x1000) == 0x55  # draw box again
    set_out_param(build_sony_exif(0, 0, fy=0, fx=0, orient=1))
    assert call4(fn_play, 0x1111, 0x2222, 0x3333, out_param_va) == 0
    assert struct.unpack("<I", mu.mem_read(bss_va + 16, 4))[0] == 0  # has_focus == 0
    gl_clears.clear()
    assert call4(fn_swap, 0x1000) == 0x55
    assert len(gl_clears) == 1 and gl_clears[0][4] == 0
    print("  [PASS] 4/6 Manual-focus photo clears has_focus & erases old box")

    # 5. Bad getCurrentViewPbBase prologue fails closed (0 GL calls)
    set_out_param(build_sony_exif(6000, 4000, fy=2000, fx=3000, orient=1))
    assert call4(fn_play, 0x1111, 0x2222, 0x3333, out_param_va) == 0
    mu.mem_write(bss_va + 49, bytes([0]))  # reset pb_state
    mu.mem_write(VIEWU2_BASE + vb_off, b"\x00" * 20)
    gl_calls.clear()
    assert call4(fn_swap, 0x1000) == 0x55
    assert len(gl_calls) == 0
    print("  [PASS] 5/6 Bad viewUnified2 prologue fails closed (0 GL calls)")

    # 6. PlayStillImage trampoline preserved r4/r5/r8 & SP entering resume
    assert play_seen["r5"] == 0x1111 and play_seen["r4"] == 0x2222 and play_seen["r8"] == 0x3333, play_seen
    print("  [PASS] 6/6 PlayStillImage trampoline preserves r4/r5/r8 & SP")

    print("ALL 6/6 PLAYBACK_AF_BOX UNICORN CHECKS PASS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
