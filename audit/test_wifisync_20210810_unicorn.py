#!/usr/bin/env python3
"""Unicorn Cortex-A5 CPU + SMOD v2 verification for WiFiSync_a6600_20210810.mod."""
from __future__ import annotations

import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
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
PORT = ROOT / "a6600_port"
OUT = PORT / "build" / "wifisync_20210810"
ELF_PATH = OUT / "wifisync.elf"
MOD_PATH = OUT / "WiFiSync_a6600_20210810.mod"
TAR_PATH = OUT / "MLV2_WIFISYNC_A6600_20210810.TAR"
LIBJIT_PATH = OUT / "libJit_wifisync_a6600_20210810.so"
MANIFEST_PATH = OUT / "wifisync_20210810_manifest.json"

sys.path.insert(0, str(ROOT / "prism-research"))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

MOD_BASE = 0x20000000
STACK_BASE = 0x2F000000
STACK_SIZE = 0x20000
SCRATCH_BASE = 0x2E000000
RET_SENTINEL = 0x0000F100


def load_elf() -> tuple[bytes, dict[str, int]]:
    with ELF_PATH.open("rb") as f:
        elf = ELFFile(f)
        # Flatten all PT_LOAD segments into a single image starting at vaddr 0
        end = 0
        segs = []
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segs.append((seg["p_vaddr"], seg.data()))
                end = max(end, seg["p_vaddr"] + seg["p_memsz"])
        img = bytearray(end)
        for va, data in segs:
            img[va : va + len(data)] = data
        symtab = elf.get_section_by_name(".symtab")
        syms = {s.name: s["st_value"] for s in symtab.iter_symbols() if s.name}
    return bytes(img), syms


def make_uc(img: bytes, bss_size: int) -> Uc:
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    total = ((len(img) + bss_size + 0xFFF) & ~0xFFF)
    mu.mem_map(MOD_BASE, total)
    mu.mem_write(MOD_BASE, img)
    mu.mem_map(STACK_BASE, STACK_SIZE)
    mu.mem_map(SCRATCH_BASE, 0x10000)
    mu.mem_map(0x0000F000, 0x2000)
    mu.mem_write(RET_SENTINEL, b"\x00\xbf\xfe\xe7")
    return mu


def call_thumb(mu: Uc, fn_va: int, args: list[int], stack_args: list[int] | None = None) -> int:
    sp = STACK_BASE + STACK_SIZE - 0x400
    if stack_args:
        sp -= 4 * len(stack_args)
        for i, val in enumerate(stack_args):
            mu.mem_write(sp + 4 * i, struct.pack("<I", val & 0xFFFFFFFF))
    for i in range(4):
        mu.reg_write([UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3][i],
                     (args[i] & 0xFFFFFFFF) if i < len(args) else 0)
    mu.reg_write(UC_ARM_REG_SP, sp)
    mu.reg_write(UC_ARM_REG_LR, RET_SENTINEL | 1)
    mu.emu_start(fn_va | 1, RET_SENTINEL, count=5_000_000)
    return mu.reg_read(UC_ARM_REG_R0)


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    mod_bytes = MOD_PATH.read_bytes()
    smod = parse_smod(mod_bytes)

    # TEST 1: SMOD v2 + RLC1 + SMNU packaging integrity
    assert smod.name == "WiFiSync" and smod.lifecycle
    assert manifest["mod"]["total_mem_bytes"] <= 1024 * 1024
    assert manifest["mod"]["reloc_word_count"] == 22
    assert manifest["mod"]["submenu_items"] == 3
    assert manifest["mod"]["audit"]["bad_helpers"] == []
    assert manifest["mod"]["audit"]["tbb_hits"] == 0
    assert manifest["mod"]["audit"]["neon_hits"] == 0
    dry_run = bool(manifest.get("dry_run_probe", False))
    assert b"ilce6600-fw110-20210810" in mod_bytes
    if not dry_run:
        assert b"38114_05.2021081001" in mod_bytes
    print(
        f"[PASS 1/5] SMOD v2 + RLC1 (22 libmpr.so words) + SMNU (3 items) + 0 NEON/TBB/helpers "
        f"(code={manifest['mod']['code_bytes']} B, bss={manifest['mod']['bss_aligned']} B)"
    )

    img, syms = load_elf()
    bss_aligned = manifest["mod"]["bss_aligned"]

    # TEST 2: ws_identity_parse + ws_trust_decide on real 38114_05.2021081001 strings
    mu = make_uc(img, bss_aligned)
    sys_va = SCRATCH_BASE + 0x100
    kver_va = SCRATCH_BASE + 0x200
    id_va = SCRATCH_BASE + 0x400
    dec_va = SCRATCH_BASE + 0x600

    sys_str = b"38114_05.2021081001\n"
    kver_str = b"Linux version 3.0.76 (Sony CE Linux 8.2.6.0) #1 SMP PREEMPT\n"
    mu.mem_write(sys_va, sys_str + b"\x00")
    mu.mem_write(kver_va, kver_str + b"\x00")

    call_thumb(mu, MOD_BASE + syms["ws_identity_parse"], [id_va, sys_va, len(sys_str), kver_va], [len(kver_str)])
    body_code = struct.unpack("<I", bytes(mu.mem_read(id_va, 4)))[0]
    assert body_code == 38114, f"Expected body_code=38114, got {body_code}"
    id_raw = bytes(mu.mem_read(id_va, 128))
    assert b"38114_05.2021081001" in id_raw and b"8.2.6.0" in id_raw and b"ILCE-6600" in id_raw

    # All 5 resolved bits (FSYS|CAPTURE|SUSPEND|PIN|RADIO = 0x1F)
    call_thumb(mu, MOD_BASE + syms["ws_trust_decide"], [dec_va, id_va, 0, 0x1F])
    trust, mode, reason, on_ok, cap_ok, susp_ok, watch_ok = struct.unpack("<7I", bytes(mu.mem_read(dec_va, 28)))
    if dry_run:
        # Strict read-only probe: MUST refuse ON with WS_MODE_DRY_RUN (mode=1, on_ok=0, cap_ok=0, susp_ok=0)!
        assert trust == 0 and mode == 1 and reason == 1 and on_ok == 0 and cap_ok == 0 and susp_ok == 0, (
            f"Expected strict WS_MODE_DRY_RUN in dry-run probe build, got {(trust, mode, reason, on_ok, cap_ok, susp_ok)}"
        )
        print("[PASS 2/5] Unicorn ws_identity_parse + ws_trust_decide PASS (STRICT READ-ONLY WS_MODE_DRY_RUN: on_allowed=0!)")
    else:
        assert trust == 1 and mode == 3 and on_ok == 1 and cap_ok == 1 and susp_ok == 1 and watch_ok == 0, (
            f"Unexpected trust_decide(0x1F): {(trust, mode, reason, on_ok, cap_ok, susp_ok, watch_ok)}"
        )
        # Without CAPTURE bit (0x02 cleared -> 0x1D) -> WS_MODE_WATCHER (2)
        call_thumb(mu, MOD_BASE + syms["ws_trust_decide"], [dec_va, id_va, 0, 0x1D])
        trust2, mode2, _r2, on2, cap2, susp2, watch2 = struct.unpack("<7I", bytes(mu.mem_read(dec_va, 28)))
        assert mode2 == 2 and on2 == 1 and cap2 == 0 and watch2 == 1

        # Without PIN bit (0x08 cleared -> 0x17) -> WS_MODE_REFUSED (0)
        call_thumb(mu, MOD_BASE + syms["ws_trust_decide"], [dec_va, id_va, 0, 0x17])
        _t3, mode3, _r3, on3 = struct.unpack("<4I", bytes(mu.mem_read(dec_va, 16)))
        assert mode3 == 0 and on3 == 0

        # Sysver fallback when /proc/version omits "Sony CE Linux ..."
        mu.mem_write(kver_va, b"Linux version 3.0.76 #1 SMP\x00")
        call_thumb(mu, MOD_BASE + syms["ws_identity_parse"], [id_va, sys_va, len(sys_str), kver_va], [27])
        assert b"8.2.6.0" in bytes(mu.mem_read(id_va, 128)), "Expected sysver fallback to resolve 8.2.6.0 for 38114_05.2021081001"
        print("[PASS 2/5] Unicorn ws_identity_parse + ws_trust_decide PASS for ILCE-6600 38114_05.2021081001")

    # TEST 3: camera_profile_pick selects profile #10 (1-based idx 11) for live 38114_05.2021081001 fingerprints!
    pick_va = MOD_BASE + syms["camera_profile_pick"]
    idx_2021 = call_thumb(mu, pick_va, [411504, 0xE1C5B626, 12665872, 0x409F7B77], [38114])
    assert idx_2021 == 11, f"Expected profile idx 11 (ilce6600-fw110-20210810), got {idx_2021}"
    idx_2020 = call_thumb(mu, pick_va, [411504, 0xE1C5B626, 12741872, 0xE3AC9758], [38114])
    assert idx_2020 == 5, f"Expected profile idx 5 (ilce6600-fw110-8260), got {idx_2020}"
    idx_bad = call_thumb(mu, pick_va, [411504, 0xE1C5B626, 12665872, 0xDEADBEEF], [38114])
    assert idx_bad == 0, f"Expected fail-closed 0 on libmpr mismatch, got {idx_bad}"
    print("[PASS 3/5] Unicorn camera_profile_pick PASS (20210810->#10, 20200715->#4, bad->0 fail-closed)")

    # TEST 4: ws_capture_hook_10 trampoline executes cleanly after RLC1 relocation to live libmpr.so base!
    mu4 = make_uc(img, bss_aligned)
    MPR_REF_BASE = 0x07144000
    MPR_LIVE_BASE = 0x44000000
    CON_PUT_OFF = 0x00869D24
    LIVE_LIT_VA = MPR_LIVE_BASE + CON_PUT_OFF + 0x10C
    LIVE_RESUME_VA = MPR_LIVE_BASE + CON_PUT_OFF + 0x0C

    # Relocate the two words at the end of ws_capture_hook_10 (simulating core.bin RLC1!)
    hook10_off = syms["ws_capture_hook_10"] & ~1
    # Scan 64 bytes from hook10_off for reference lit/resume words
    reloc_found = 0
    for delta in range(0, 64, 4):
        w = struct.unpack("<I", bytes(mu4.mem_read(MOD_BASE + hook10_off + delta, 4)))[0]
        if w == 0x079ADE30:
            mu4.mem_write(MOD_BASE + hook10_off + delta, struct.pack("<I", LIVE_LIT_VA))
            reloc_found += 1
        elif w == 0x079ADD31:
            mu4.mem_write(MOD_BASE + hook10_off + delta, struct.pack("<I", LIVE_RESUME_VA | 1))
            reloc_found += 1
    assert reloc_found == 2, f"Expected 2 reloc words in ws_capture_hook_10, found {reloc_found}"

    # Map simulated live libmpr.so page containing literal word + resume stub
    mu4.mem_map(MPR_LIVE_BASE + (CON_PUT_OFF & ~0xFFF), 0x3000)
    mu4.mem_write(LIVE_LIT_VA, struct.pack("<I", 0x44AABBCC))
    mu4.mem_write(LIVE_RESUME_VA, b"\x00\xbf\xfe\xe7")

    # Handle clock_gettime(CLOCK_MONOTONIC) inside ws_hook_note
    def on_svc(uc: Uc, intno: int, _ud: object) -> None:
        nr = uc.reg_read(7 + 65) if False else None  # unused
        # UC_ARM_REG_R7 = 73
        r7 = uc.reg_read(UC_ARM_REG_R7)
        if r7 == 263:
            r1 = uc.reg_read(UC_ARM_REG_R1)
            uc.mem_write(r1, struct.pack("<II", 42, 123456000))
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise RuntimeError(f"Unexpected syscall {r7} in ws_hook_note")

    mu4.hook_add(UC_HOOK_INTR, on_svc)

    sp0 = STACK_BASE + STACK_SIZE - 0x400
    mu4.reg_write(UC_ARM_REG_R0, 0x11223344)
    mu4.reg_write(UC_ARM_REG_R1, 0x55667788)
    mu4.reg_write(UC_ARM_REG_R2, 0x99AABBCC)
    mu4.reg_write(UC_ARM_REG_R3, 0xDDEEFF00)
    mu4.reg_write(UC_ARM_REG_SP, sp0)
    mu4.reg_write(UC_ARM_REG_LR, RET_SENTINEL | 1)
    mu4.emu_start((MOD_BASE + hook10_off) | 1, LIVE_RESUME_VA, count=1_000_000)

    assert mu4.reg_read(UC_ARM_REG_R4) == 0x11223344
    assert mu4.reg_read(UC_ARM_REG_R5) == 0x55667788
    assert mu4.reg_read(UC_ARM_REG_R1) == 0x44AABBCC, f"Literal load failed: {mu4.reg_read(UC_ARM_REG_R1):#x}"
    assert mu4.reg_read(UC_ARM_REG_R7) == sp0 - 24  # push.w {r4,r5,r6,r7,r8,lr} = 24 bytes
    print("[PASS 4/5] Unicorn ws_capture_hook_10 trampoline PASS (r4/r5/r7/SP exact, live literal 0x44AABBCC loaded!)")

    # TEST 5: TAR + libJit SHA-256 pinning & offline a6600_ram_launch --check
    tar_sha = hashlib.sha256(TAR_PATH.read_bytes()).hexdigest()
    assert tar_sha.encode("ascii") in LIBJIT_PATH.read_bytes()
    chk = subprocess.run(
        [
            sys.executable, str(PORT / "a6600_ram_launch.py"),
            "--archive", str(TAR_PATH),
            "--libjit", str(LIBJIT_PATH),
            "--check",
        ],
        capture_output=True, text=True, check=True,
    )
    chk_obj = json.loads(chk.stdout)
    assert chk_obj["ok"] is True and chk_obj["usb_contact"] is False and chk_obj["libjit"]["embeds_exact_archive_sha256"]
    print(f"[PASS 5/5] TAR + libJit SHA-256 pinning + offline --check PASS ({chk_obj['chunk_count']} chunks, {chk_obj['archive']['bytes']} B)")
    print("ALL 5/5 WIFISYNC_A6600_20210810 UNICORN & PACKAGING TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
