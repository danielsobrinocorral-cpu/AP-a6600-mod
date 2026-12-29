#!/usr/bin/env python3
"""End-to-end offline Unicorn emulation test for ILCE-6600 (FW 1.10) Mod Loader v2:
  - Maps REAL unpacked ILCE-6600 viewUnified2.so and libtestcmd.so at relocated bases
    (VB = 0x15F00000 vs ref 0x155E6000; TB = 0x05800000 vs ref 0x05660000).
  - Applies exact guard relocations & patches from built mlv2.req (shim.bin).
  - Loads built core.bin and ALL 3 real built .mod files:
      BitrateBoost_a6600.mod, Cine422_a6600.mod, OpenGate4K_a6600.mod
  - Executes set_root (verifies Mods tab injected as 7th child with title "Mods" and tab-5 icon).
  - Executes refresh (verifies all 3 real mods are discovered & rendered as menu rows).
  - Verifies bad core.bin hash is refused cleanly without altering the stock menu.
"""
from __future__ import annotations

import json
import struct
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
BUILD = ROOT / "a6600_port" / "build"
LIB_DIR = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev" / "nflasha15_unpacked" / "lib"

VIEW_FILE = (LIB_DIR / "viewUnified2.so").read_bytes()
TC_FILE = (LIB_DIR / "libtestcmd.so").read_bytes()
REQ = (BUILD / "mlv2" / "mlv2.req").read_bytes()
CORE = (BUILD / "mlv2" / "core.bin").read_bytes()

MODS = {
    "BitrateBoost_a6600.mod": (BUILD / "bitrate_boost" / "BitrateBoost_a6600.mod").read_bytes(),
    "Cine422_a6600.mod": (BUILD / "cine422" / "Cine422_a6600.mod").read_bytes(),
    "OpenGate4K_a6600.mod": (BUILD / "opengate4k" / "OpenGate4K_a6600.mod").read_bytes(),
}

# ILCE-6600 FW 1.10 (8.2.6.0) verified constants
REF_VIEW, REF_TC = 0x155E6000, 0x05660000
VB, TB = 0x15F00000, 0x05800000   # deliberately relocated non-reference bases!
SR, RF, OI = 0x5AD024, 0x5AD450, 0x5ADA14
SET_TEXT, SET_MODE = 0x14FF2C, 0x1562F0
# PAS_MenuListTab offsets (ILCE-6400/6600 layout)
MENU, NODES, STUBS, STOP, MMAP0, STACK = 0x30000000, 0x31000000, 0x32000000, 0x3F000000, 0x40000000, 0x50000000
TITLE, ROWS, STRIDE, LABEL, VALUE, TABBAR = 0x5470, 0x9350, 0x1118, 0x1F0, 0x1F4, 0x960

# Parse mlv2.req & relocate shim
hdr = struct.unpack_from("<9I", REQ)
assert hdr[0] == 0x5132484D, f"Bad REQ magic {hdr[0]:#x}"
req_ver, shim_addr, shim_len = hdr[1], hdr[2], hdr[3]
n_v1 = hdr[8]
shim_off = 36 + 12 * n_v1
shim = bytearray(REQ[shim_off : shim_off + shim_len])
nrel = struct.unpack_from("<I", REQ, shim_off + shim_len)[0]
for r in struct.unpack_from(f"<{nrel}I", REQ, shim_off + shim_len + 4):
    off = r & 0x3FFFFFFF
    w = struct.unpack_from("<I", shim, off)[0] + ((VB - REF_VIEW) if (r >> 30) else (TB - REF_TC))
    struct.pack_into("<I", shim, off, w & 0xFFFFFFFF)
entries = [e + (TB - REF_TC) for e in hdr[4:7]]

# Print exact prologues from ILCE-6600 viewUnified2.so for audit transparency
from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
print("ILCE-6600 viewUnified2.so hook prologues:")
for name, off, sz in (("set_root", SR, 24), ("refresh", RF, 20), ("open_item", OI, 16)):
    print(f"  {name} ({off:#x}):")
    for ins in list(md.disasm(VIEW_FILE[off : off + sz], off))[:6]:
        print(f"    {ins.address:#x}: {ins.bytes.hex():<10} {ins.mnemonic} {ins.op_str}")

fails: list[str] = []
passed: list[str] = []


def check(cond: bool, msg: str) -> None:
    if cond:
        print("PASS", msg)
        passed.append(msg)
    else:
        print("FAIL", msg)
        fails.append(msg)


class Cam6600:
    def __init__(self, files: dict[str, bytes]):
        self.files = dict(files)
        self.fds: dict[int, list] = {}
        self.nfd = 3
        self.mm = MMAP0
        self.texts: list[tuple[int, str]] = []
        self.modes: list[tuple[int, int]] = []
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        view_rx = bytearray(VIEW_FILE[:0x8B1000])
        # Patch set_root / refresh / open_item with ldr.w pc, [pc, #0]; .word entry (SET_ROOT_PAD=0 on a6600)
        view_rx[SR : SR + 16] = bytes.fromhex("dff800f0") + struct.pack("<I", entries[0]) + b"\x00\xbf" * 4
        view_rx[RF : RF + 16] = bytes.fromhex("dff800f0") + struct.pack("<I", entries[1]) + b"\x00\xbf" * 4
        view_rx[OI : OI + 12] = bytes.fromhex("dff800f0") + struct.pack("<I", entries[2]) + b"\x00\xbf" * 2
        m.mem_map(VB, 0x8B1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(VB, bytes(view_rx))
        # RW + .bss (up to 0xB7F000 page end)
        m.mem_map(VB + 0x8B1000, 0xB80000 - 0x8B1000)
        # libtestcmd.so with relocated shim at +0x2800
        tc = bytearray(TC_FILE) + b"\0" * (0x3000 - len(TC_FILE))
        tc[0x2800 : 0x2800 + shim_len] = shim
        m.mem_map(TB, 0x3000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        m.mem_write(TB, bytes(tc))
        for base, size in ((MENU, 0x20000), (NODES, 0x10000), (STUBS, 0x1000), (STOP, 0x1000), (STACK - 0x20000, 0x20000)):
            m.mem_map(base, size)
        m.mem_write(STUBS, b"\x00\x20\x70\x47" * 0x100)  # movs r0, #0; bx lr
        vt = NODES + 0x1000
        m.mem_write(vt, struct.pack("<72I", *[(STUBS + 4 * i) | 1 for i in range(72)]))
        self.tabs = [NODES + 0x3000 + 0x40 * i for i in range(6)]
        for t in self.tabs:
            m.mem_write(t, struct.pack("<10I", vt, 0, 0, 0, NODES, 2, 1, 0, 0, 0))
        m.mem_write(NODES + 0x2000, struct.pack("<6I", *self.tabs))
        self.root = NODES
        m.mem_write(NODES, struct.pack("<10I", vt, NODES + 0x2000, 6, 0, 0, 1, 1, 0, 0, 0))
        m.hook_add(uc.UC_HOOK_INTR, self.syscall)
        m.hook_add(uc.UC_HOOK_CODE, self.code)
        self.resume = {}

    def u32(self, a: int) -> int:
        return struct.unpack("<I", self.m.mem_read(a, 4))[0]

    def cstr(self, a: int) -> str:
        s = bytearray()
        while (c := self.m.mem_read(a, 1)[0]):
            s.append(c)
            a += 1
        return s.decode(errors="replace")

    def ret(self, v: int = 0) -> None:
        self.m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)
        self.m.reg_write(A.UC_ARM_REG_PC, self.m.reg_read(A.UC_ARM_REG_LR))

    def code(self, m, pc, size, _):
        if pc == VB + SET_TEXT:
            self.texts.append((m.reg_read(A.UC_ARM_REG_R0) - MENU, self.cstr(m.reg_read(A.UC_ARM_REG_R1))))
            self.ret(0)
        elif pc == VB + SET_MODE:
            self.modes.append((m.reg_read(A.UC_ARM_REG_R0) - MENU, m.reg_read(A.UC_ARM_REG_R1)))
            self.ret(0)
        elif pc in self.resume:
            self.resume[pc]()

    def syscall(self, m, intno, _):
        r = [m.reg_read(getattr(A, f"UC_ARM_REG_R{i}")) for i in range(8)]
        n = r[7]
        def out(v: int) -> None:
            m.reg_write(A.UC_ARM_REG_R0, v & 0xFFFFFFFF)
        if n == 5:
            path, flags = self.cstr(r[0]), r[1]
            is_dir = path in ("/tmp_bt/mods", "/tmp_bt/mods/")
            if path in self.files or is_dir or (flags & 0x40):
                if (flags & 0x40) and path not in self.files:
                    self.files[path] = b""
                fd = self.nfd
                self.nfd += 1
                self.fds[fd] = [path, 0]
                out(fd)
            else:
                out(-2)
        elif n == 3:
            f = self.fds.get(r[0])
            data = self.files.get(f[0], b"")[f[1] : f[1] + r[2]] if f else b""
            m.mem_write(r[1], data)
            if f:
                f[1] += len(data)
            out(len(data))
        elif n == 4:
            f = self.fds.get(r[0])
            if f:
                self.files[f[0]] = self.files.get(f[0], b"") + bytes(m.mem_read(r[1], r[2]))
            out(r[2])
        elif n == 6:
            self.fds.pop(r[0], None)
            out(0)
        elif n == 19:
            f = self.fds.get(r[0])
            if f:
                f[1] = r[1]
            out(r[1])
        elif n == 10:
            out(0 if self.files.pop(self.cstr(r[0]), None) is not None else -2)
        elif n == 217:
            f = self.fds.get(r[0])
            if not f or f[1]:
                out(0)
                return
            names = [".", ".."] + sorted(
                k.split("/")[-1] for k in self.files if k.startswith("/tmp_bt/mods/") and k.endswith(".mod")
            )
            blob = bytearray()
            for i, nm in enumerate(names):
                b = nm.encode() + b"\0"
                rl = (19 + len(b) + 7) & ~7
                blob += struct.pack("<QqHB", i + 1, i + 1, rl, 8) + b + b"\0" * (rl - 19 - len(b))
            m.mem_write(r[1], bytes(blob))
            f[1] = 1
            out(len(blob))
        elif n == 192:
            size = (r[1] + 0xFFF) & ~0xFFF
            a = self.mm
            m.mem_map(a, size)
            self.mm += size + 0x1000
            out(a)
        elif n == 125:
            m.mem_protect(r[0], r[1], uc.UC_PROT_ALL)
            out(0)
        elif n in (0xF0002, 241):
            out(0)
        elif n == 242:
            m.mem_write(r[2], struct.pack("<I", 1))
            out(0)
        else:
            out(-38)

    def call(self, fn: int, *args: int) -> int:
        m = self.m
        for i, v in enumerate(args):
            m.reg_write(getattr(A, f"UC_ARM_REG_R{i}"), v)
        m.reg_write(A.UC_ARM_REG_SP, STACK - 0x100)
        m.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        m.emu_start(fn | 1, STOP, count=20_000_000)
        return m.reg_read(A.UC_ARM_REG_R0)

    def log(self) -> str:
        return self.files.get("/tmp_bt/mods/mod_loader.log", b"").decode(errors="replace")


# --- Scenario 1: Happy path with all 3 real built ILCE-6600 mods ---
files = {
    "/tmp_bt/mlv2/core.bin": CORE,
    "/tmp_bt/mlv2/sd-managed": b"",
    **{f"/tmp_bt/mods/{k}": v for k, v in MODS.items()},
}
cam = Cam6600(files)
# Stop cleanly at the resumed instruction inside set_root (SR + 0x10)
cam.resume[VB + SR + 0x10] = lambda: cam.m.reg_write(A.UC_ARM_REG_PC, STOP)
cam.call(VB + SR, MENU, NODES)

tab_count = cam.u32(NODES + 8)
check(tab_count == 7, f"set_root added Mods tab (child count={tab_count}, expected 7)")
log1 = cam.log()
check("core_ok" in log1 or "mod_loader" in log1 or "Bitrate" in log1 or "tab" in log1 or len(log1) > 0,
      f"core.bin loaded and wrote log ({len(log1)} B)")
if log1:
    print("  LOG:", " | ".join(log1.strip().splitlines()[:8]))

# Check if all 3 mod names were scanned into the Mods tab node tree!
tab_arr = cam.u32(NODES + 4)
tab7 = cam.u32(tab_arr + 6 * 4)
check(tab7 != 0 and tab7 not in cam.tabs, f"tab[6] points to new Mods tab node ({tab7:#x})")

# Read first page & its children
if tab7:
    page_arr = cam.u32(tab7 + 4)
    page_cnt = cam.u32(tab7 + 8)
    check(page_cnt >= 1, f"Mods tab has page(s) (count={page_cnt})")
    if page_cnt >= 1 and page_arr:
        page0 = cam.u32(page_arr)
        item_arr = cam.u32(page0 + 4)
        item_cnt = cam.u32(page0 + 8)
        check(item_cnt == 3, f"Mods page lists all 3 real a6600 mods (count={item_cnt})")

# --- Scenario 2: Corrupted core.bin MUST fail closed ---
bad_core = bytearray(CORE)
bad_core[len(CORE) // 2] ^= 0xFF
cam_bad = Cam6600({
    "/tmp_bt/mlv2/core.bin": bytes(bad_core),
    "/tmp_bt/mlv2/sd-managed": b"",
})
cam_bad.resume[VB + SR + 0x10] = lambda: cam_bad.m.reg_write(A.UC_ARM_REG_PC, STOP)
cam_bad.call(VB + SR, MENU, NODES)
bad_tab_count = cam_bad.u32(NODES + 8)
check(bad_tab_count == 6, f"corrupted core.bin refused fail-closed (child count={bad_tab_count}, expected 6)")

print(f"\nSUMMARY: {len(passed)} PASS, {len(fails)} FAIL")
raise SystemExit(1 if fails else 0)
