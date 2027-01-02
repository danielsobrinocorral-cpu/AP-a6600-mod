#!/usr/bin/env python3
"""Offline builder for Sony ILCE-6600 (38114_05.2021081001) WiFiSync (SMOD v2 + RLC1 + SMNU).

Compiles AlphaPrism's WiFiSync cleanly from source on Windows using Zig (zero WSL needed!),
staging all edits under a6600_port/stage/wifisync_20210810/ (never mutating prism-mods/).

Adds native profile #10 (`ilce6600-fw110-20210810`) locked to the user's live-verified
Aug 2021 factory ILCE-6600 sub-build (`38114_05.2021081001`):
  * body_code      = 38114 (ILCE-6600), build 8.2.6.0
  * libmpr.so      = 12665872 B, fnv4k = 0x409f7b77 (byte-identical to physically tested
                     ilce6400-fw200-8260 & ilce6100-fwunk-8260 -> ConPutWriteStill @ +0x00869d24!)
  * libInfraFsys.so= 411504 B, fnv4k = 0xe1c5b626 (all 6 Fsys entries live-verified on camera!)
  * im.elf         = 21820 B (8.2.6.0 suspend hook, verified fail-closed via 4 FNV-1a ranges!)
  * WL_REG_ON      = group 9, bit 18 (also read dynamically from Backup 0x00F905ED/EE at ON!)
  * Radio NVRAM    = high/bcm4339_H_14.txt (5 GHz Ch 36 / 80 MHz AP default: A6600-5G-SYNC)

Builds:
  a6600_port/build/wifisync_20210810/WiFiSync_a6600_20210810.mod
  a6600_port/build/wifisync_20210810/wifisync.elf
  a6600_port/build/wifisync_20210810/MLV2_WIFISYNC_A6600_20210810.TAR
  a6600_port/build/wifisync_20210810/libJit_wifisync_a6600_20210810.so
  a6600_port/build/wifisync_20210810/wifisync_20210810_manifest.json
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
import struct
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "wifisync_20210810"
OUT = PORT / "build" / "wifisync_20210810"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
SRC_WS = ROOT / "prism-mods" / "mods" / "wifisync"
MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
STAGE_P1 = PORT / "stage" / "phase1_smoke"
LOADER_ROOT = ROOT / "prism-loader"
RESEARCH_ROOT = ROOT / "prism-research"
MOD_LD = PORT / "stage" / "mlv2" / "mod_v2.ld"
RELOC_LAYOUT = MLV2_SRC / "reference_layout_ilce6400.txt"

sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

# Live-verified ILCE-6600 FW 1.10 build 38114_05.2021081001 loader inputs (exact pinned SHA-256)
PINNED_LOADER_INPUTS = {
    "guard": (
        PORT / "build" / "phase1_smoke" / "guard",
        "a915cf101486967b57c54a8b092344201dd95f7315d9839254a54d411818eef3",
        0o700,
    ),
    "mlv2.req": (
        PORT / "build" / "mlv2" / "mlv2.req",
        "49f4c2329dff4b5e55283220d3b3770d2fb0eff039b7032a4814275ff77fe251",
        0o600,
    ),
    "core.bin": (
        PORT / "build" / "mlv2" / "core.bin",
        "52069f645c6ea38be406b25e1a4a6459378a11aee42bdbda39011e137f72971c",
        0o600,
    ),
}

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38, 43, 44, 47, 48}  # ABS32, GOT*, PLT32, JUMP_SLOT, GLOB_DAT, TARGET1, MOVW/T*
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(__aeabi_[a-z0-9_]+|memcpy|memset|memmove|memcmp|strlen|strcmp)$")

# Profile #10: Sony ILCE-6600 FW 1.10 factory Aug 2021 sub-build 38114_05.2021081001
PROFILE_10_C = r'''    /* 10. ilce6600-fw110-20210810: ILCE-6600 FW 1.10, Sony CE Linux 8.2.6.0 (Aug 2021 live-verified) */
    { "ilce6600-fw110-20210810", "ilce_6600", "8.2.6.0", "ILCE-6600", "1.10",
      "high/bcm4339_H_14.txt",
      0x2d46u, 0xa644u, 38114u, 9u, 18u,   /* WL_REG_ON group 9, bit 18 */
      { 12665872u, 0x7b77u, 0x409fu },   /* libmpr.so (live 38114_05.2021081001 = 8.2.6.0) */
      { 411504u, 0xb626u, 0xe1c5u },     /* libInfraFsys.so (live-verified) */
      { 0x00869d24u, 12u, 0xb16fu, 0x955cu },   /* ConPutWriteStill */
      {
        { 0x0001bf84u,  6u, 0xe8e5u, 0x7a7eu },   /* Fsys_Open */
        { 0x00018588u,  6u, 0x8b36u, 0x99beu },   /* Fsys_Read */
        { 0x00018388u,  8u, 0x947eu, 0xc97cu },   /* Fsys_Close */
        { 0x0001a544u,  6u, 0x3b2cu, 0x536eu },   /* Fsys_Stat */
        { 0x00019478u,  6u, 0x8eccu, 0xebefu },   /* Fsys_FindFirst */
        { 0x00019634u,  6u, 0xbc6au, 0x3713u },   /* Fsys_FindNext */
      },
      1u, { 0xed01u, 0xab7eu, {   /* im.elf 21820 bytes, SHA-256 ab7eed01e7ac204f... */
        { 0x000093d8u,   92u, 0x56dfu, 0x30bcu },   /* suspend_fn */
        { 0x0000bf5eu,   17u, 0x4459u, 0xed5eu },   /* path */
        { 0x00008e6cu,   12u, 0x950du, 0x379au },   /* open_plt */
        { 0x00009024u,   12u, 0x2f4eu, 0xfcd3u },   /* close_plt */
      }, 0x00014c20u, 0x00014cacu } },
'''


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print("CMD FAILED:", " ".join(str(c) for c in cmd), file=sys.stderr)
        if res.stdout:
            print("STDOUT:\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("STDERR:\n" + res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)
    return res


def audit_obj_relocs(obj_path: Path) -> None:
    with obj_path.open("rb") as f:
        elf = ELFFile(f)
        bad = []
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection):
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] in STRICT_BAD_RELOC_TYPES:
                        bad.append((sec.name, hex(rel["r_offset"]), rel["r_info_type"]))
        assert not bad, f"Forbidden PIC relocations in {obj_path.name}: {bad}"


def audit_elf(elf_path: Path) -> dict[str, Any]:
    bad_helpers: list[str] = []
    neon_hits: list[str] = []
    tbb_hits: list[str] = []
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        if symtab:
            for s in symtab.iter_symbols():
                if s.name and BAD_HELPER_RE.match(s.name) and s["st_shndx"] == "SHN_UNDEF":
                    bad_helpers.append(s.name)
        md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        for sec in elf.iter_sections():
            if not (sec["sh_flags"] & 0x4):
                continue
            data = sec.data()
            base = sec["sh_addr"]
            maps = []
            if symtab:
                for s in symtab.iter_symbols():
                    nm = s.name or ""
                    if nm in ("$t", "$a", "$d") or nm.startswith(("$t.", "$a.", "$d.")):
                        va = s["st_value"]
                        if base <= va < base + len(data):
                            maps.append((va, nm[:2]))
            if maps:
                maps.sort()
                for idx, (va, kind) in enumerate(maps):
                    end_va = maps[idx + 1][0] if idx + 1 < len(maps) else base + len(data)
                    if kind == "$d" or end_va <= va:
                        continue
                    md = md_t if kind == "$t" else md_a
                    for ins in md.disasm(data[va - base : end_va - base], va):
                        if ins.mnemonic in ("tbb", "tbh"):
                            tbb_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
                        if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                            neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
            else:
                for ins in md_t.disasm(data, base):
                    if ins.mnemonic in ("tbb", "tbh"):
                        tbb_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
                    if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                        neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    assert not bad_helpers, f"Bad runtime helpers in {elf_path.name}: {bad_helpers}"
    assert not tbb_hits, f"TBB/TBH jump tables in {elf_path.name}: {tbb_hits[:10]}"
    assert not neon_hits, f"NEON hits in {elf_path.name}: {neon_hits[:10]}"
    return {"elf": elf_path.name, "bad_helpers": bad_helpers, "tbb_hits": len(tbb_hits), "neon_hits": len(neon_hits)}


def read_symbol_u32(elf_path: Path, sym_name: str) -> int:
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        va = None
        for s in symtab.iter_symbols():
            if s.name == sym_name:
                va = s["st_value"]
                break
        assert va is not None, f"Symbol {sym_name} missing from {elf_path}"
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                v0 = seg["p_vaddr"]
                if v0 <= va < v0 + seg["p_filesz"]:
                    fo = seg["p_offset"] + (va - v0)
                    f.seek(fo)
                    return struct.unpack("<I", f.read(4))[0]
    raise RuntimeError(f"Could not locate {sym_name} in PT_LOAD")


def pin_launcher_lf(raw_text: str, digest: str) -> bytes:
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert text.startswith("#!/bin/sh\n")
    head, sep, body = text.partition("\nset -eu\n")
    assert sep
    return f"{head}\nset -- {digest}{sep}{body}".encode("ascii")


def c_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return f"static const unsigned char {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"


def stage_sources(*, dry_run: bool = False) -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    # Copy all WiFiSync C/H/S sources into stage (never touch prism-mods/)
    for ext in ("*.c", "*.h", "*.S"):
        for src in SRC_WS.glob(ext):
            shutil.copy2(src, STAGE / src.name)

    # 1. Generate embedded wifisync_ap_script.h from canonical wifisync_ap.sh
    run(
        [sys.executable, "-m", "tools.research.wifisync_embed", "--out", str(STAGE / "wifisync_ap_script.h")],
        cwd=RESEARCH_ROOT,
    )
    assert (STAGE / "wifisync_ap_script.h").exists()

    # 2. Patch staged wifisync_camera_profiles.h: add profile #10 (ilce6600-fw110-20210810)
    hdr_p = STAGE / "wifisync_camera_profiles.h"
    hdr = hdr_p.read_text(encoding="utf-8")
    old_tramp = "    WS_CAPTURE_TRAMPOLINE 9, 0x079e184c, 0x079e174d"
    new_tramp = (
        "    WS_CAPTURE_TRAMPOLINE 9, 0x079e184c, 0x079e174d ; \\\n"
        "    WS_CAPTURE_TRAMPOLINE 10, 0x079ade30, 0x079add31"
    )
    assert old_tramp in hdr, "Missing trampoline 9 anchor in wifisync_camera_profiles.h"
    hdr = hdr.replace(old_tramp, new_tramp, 1)

    old_offs = "    .word ws_capture_hook_9 - ws_capture_hooks"
    new_offs = (
        "    .word ws_capture_hook_9 - ws_capture_hooks ; \\\n"
        "    .word ws_capture_hook_10 - ws_capture_hooks"
    )
    assert old_offs in hdr, "Missing offset 9 anchor in wifisync_camera_profiles.h"
    hdr = hdr.replace(old_offs, new_offs, 1)

    assert "#define WS_CAMERA_PROFILE_COUNT 10u" in hdr
    hdr = hdr.replace("#define WS_CAMERA_PROFILE_COUNT 10u", "#define WS_CAMERA_PROFILE_COUNT 11u", 1)

    end_anchor = "      }, 0x000151e8u, 0x000151d0u } },\n};"
    assert end_anchor in hdr, "Missing profile array end anchor"
    hdr = hdr.replace(
        end_anchor,
        "      }, 0x000151e8u, 0x000151d0u } },\n" + PROFILE_10_C + "};",
        1,
    )
    hdr_p.write_text(hdr, encoding="utf-8", newline="\n")

    # 3. Patch staged wifisync_trust.c:
    #    - Normal mode: register 38114_05.2021081001 as WS_TRUST_OFFLINE (after live probe confirms all addresses)
    #    - Dry-run probe mode (--dry-run): remove ILCE-6600 (38114) from ws_trust_table so ws_on() runs the
    #      complete live read-only symbol resolver + Backup WL_REG_ON pin read, logs every live address/pin
    #      to /tmp_bt/wifisync/log, and exits with on_refused_dry_run (ZERO patches, ZERO GPIO/Wi-Fi writes!).
    trust_p = STAGE / "wifisync_trust.c"
    trust = trust_p.read_text(encoding="utf-8")
    t_anchor = '    { 38114u, WS_TRUST_OFFLINE, "8.2.6.0", "38114_02.2020071501" },   /* ILCE-6600 1.10 */'
    assert t_anchor in trust, "Missing ILCE-6600 row in wifisync_trust.c"
    if dry_run:
        trust = trust.replace(
            t_anchor,
            '    /* 38114 (ILCE-6600) intentionally omitted in --dry-run probe mode -> strict read-only WS_MODE_DRY_RUN! */',
            1,
        )
    else:
        trust = trust.replace(
            t_anchor,
            t_anchor + '\n    { 38114u, WS_TRUST_OFFLINE, "8.2.6.0", "38114_05.2021081001" },   /* ILCE-6600 1.10 Aug 2021 */',
            1,
        )
    trust_p.write_text(trust, encoding="utf-8", newline="\n")

    # 4. Set clean ILCE-6600 default SSID & PSK in staged wifisync_mod.c (overridable via mods/wifisync.cfg!)
    #    Also map GCC-only __attribute__((noipa, used)) -> __attribute__((noinline, used)) for Clang/Zig.
    mod_p = STAGE / "wifisync_mod.c"
    mod_c = mod_p.read_text(encoding="utf-8")
    assert '"A6400-5G-SYNC"' in mod_c and '"a6400-wifisync"' in mod_c
    mod_c = mod_c.replace('"A6400-5G-SYNC"', '"A6600-5G-SYNC"', 1)
    mod_c = mod_c.replace('"a6400-wifisync"', '"a6600-wifisync"', 1)
    mod_c = mod_c.replace("__attribute__((noipa, used))", "__attribute__((noinline, used))")
    mod_p.write_text(mod_c, encoding="utf-8", newline="\n")


def main() -> None:
    ap = argparse.ArgumentParser(description="Build WiFiSync_a6600_20210810.mod from source.")
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Strict read-only probe build (WS_MODE_DRY_RUN: resolves & logs all live addresses/pin, writes NOTHING)",
    )
    args = ap.parse_args()
    stage_sources(dry_run=args.dry_run)

    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mno-unaligned-access",
        "-mfloat-abi=softfp",
        "-fno-jump-tables",
        "-O2", "-g0",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
        "-I", str(STAGE),
    ]

    units = [
        "wifisync_core.c",
        "wifisync_mod.c",
        "wifisync_hook.S",
        "wifisync_resolver.c",
        "wifisync_trampoline.c",
        "wifisync_trust.c",
        "wifisync_pin.c",
        "wifisync_pin_rs.c",
    ]
    objs: list[Path] = []
    for u in units:
        obj = OUT / (Path(u).stem + ".o")
        run([*common, "-c", str(STAGE / u), "-o", str(obj)])
        audit_obj_relocs(obj)
        objs.append(obj)

    elf_out = OUT / "wifisync.elf"
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD), *[str(o) for o in objs], "-o", str(elf_out)])
    elf_audit = audit_elf(elf_out)

    bss_raw = read_symbol_u32(elf_out, "ws_bss_size_bytes")
    bss_aligned = ((bss_raw + 4095) // 4096) * 4096
    assert bss_raw > 0 and bss_aligned < 1024 * 1024, f"Unexpected BSS size: {bss_raw}"

    mod_out = OUT / "WiFiSync_a6600_20210810.mod"
    pack_res = run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(elf_out),
            "--name", "WiFiSync",
            "--on", "ws_on", "--off", "ws_on",
            "--bss", str(bss_aligned),
            "--submenu-bss-off", "4",
            "--submenu-cfg", "ws_cfg",
            "--reloc-layout", str(RELOC_LAYOUT),
            "--data-symbol", "ws_ap_script",
            "--submenu-item", "Standby Mode:0:Low-Power Wi-Fi|Deep Sleep (BLE)",
            "--submenu-item", "AP Width:0:80 MHz|40 MHz|20 MHz",
            "--submenu-item", "AP Channel:0:Ch 36|Ch 40|Ch 44|Ch 48",
            "--out", str(mod_out),
        ],
        cwd=LOADER_ROOT,
    )
    pack_info = json.loads(pack_res.stdout)
    code_bytes = int(pack_info["code_bytes"])
    assert code_bytes + bss_aligned <= 1024 * 1024, f"code({code_bytes}) + bss({bss_aligned}) > 1 MiB!"

    # Verify exact RLC1 relocation words: 22 libmpr.so words (2 per profile * 11 profiles, zero spurious words!)
    reloc_words = pack_info.get("reloc_words", [])
    reloc_libs = {w["lib"] for w in reloc_words}
    assert pack_info.get("hooks") == 0, f"Expected 0 hook records, got {pack_info.get('hooks')}"
    assert reloc_libs == {"libmpr.so"}, f"Unexpected relocated libs: {reloc_libs}"
    assert len(reloc_words) == 22, f"Expected 22 libmpr.so reloc words (11 profiles x 2), got {len(reloc_words)}: {reloc_words}"

    mod_bytes = mod_out.read_bytes()
    mod_sha = sha256_bytes(mod_bytes)
    smod_info = parse_smod(mod_bytes)
    assert smod_info.name == "WiFiSync" and smod_info.lifecycle and pack_info.get("submenu_items") == 3

    # Bundle standalone RAM-only TAR + pinned libJit for isolated A-cam bringup!
    verified: dict[str, dict[str, Any]] = {}
    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("WiFiSync_a6600_20210810.mod", (mod_out, mod_sha, 0o600)),
    ]
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        actual_sha = sha256_bytes(data)
        assert actual_sha == expected_sha, f"SHA-256 mismatch for {name}: {actual_sha} != {expected_sha}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": actual_sha}

    tar_path = OUT / "MLV2_WIFISYNC_A6600_20210810.TAR"
    with tarfile.open(tar_path, "w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, (path, _sha, mode) in all_members:
            data = path.read_bytes()
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))

    tar_bytes = tar_path.read_bytes()
    tar_sha = sha256_bytes(tar_bytes)

    launcher_raw = (MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8")
    launcher_bytes = pin_launcher_lf(launcher_raw, tar_sha)
    assert b"\r" not in launcher_bytes
    blobs_h = (
        "/* Generated by build_wifisync_20210810_kit.py for ILCE-6600 38114_05.2021081001. */\n"
        f"/* archive sha256: {tar_sha} */\n"
        f"/* launcher sha256: {sha256_bytes(launcher_bytes)} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes)
    )
    (STAGE / "ram_kit_blobs.h").write_text(blobs_h, encoding="ascii", newline="\n")
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")

    libjit_so = OUT / "libJit_wifisync_a6600_20210810.so"
    run([
        str(ZIG), "cc",
        "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-tree-vectorize",
        "-fPIC", "-shared", "-nostdlib",
        "-Wall", "-Wextra", "-Werror",
        "-Wl,-soname,libJit.so,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        "-s",
        "-I", str(STAGE),
        str(STAGE / "ram_kit_a6600_usb.c"),
        "-o", str(libjit_so),
    ])
    libjit_bytes = libjit_so.read_bytes()
    libjit_sha = sha256_bytes(libjit_bytes)
    assert tar_sha.encode("ascii") in libjit_bytes, "libJit missing pinned TAR SHA-256!"

    manifest = {
        "target": "ILCE-6600 (38114_05.2021081001)",
        "dry_run_probe": bool(args.dry_run),
        "kit": (
            "WiFiSync STRICT READ-ONLY PROBE (WS_MODE_DRY_RUN — logs live addresses & pin, 0 writes)"
            if args.dry_run
            else "WiFiSync 5 GHz AP + Background HTTP/1.1 Transfer (standalone RAM test kit)"
        ),
        "default_ap": {"ssid": "A6600-5G-SYNC", "psk": "a6600-wifisync", "channel": 36, "width_mhz": 80, "ip": "192.168.122.1", "port": 8765},
        "mod": {
            "path": str(mod_out),
            "bytes": len(mod_bytes),
            "sha256": mod_sha,
            "code_bytes": code_bytes,
            "bss_raw": bss_raw,
            "bss_aligned": bss_aligned,
            "total_mem_bytes": code_bytes + bss_aligned,
            "reloc_word_count": len(reloc_words),
            "submenu_items": pack_info.get("submenu_items"),
            "audit": elf_audit,
        },
        "archive": {
            "path": str(tar_path),
            "bytes": len(tar_bytes),
            "sha256": tar_sha,
            "chunk_count": (len(tar_bytes) + 15999) // 16000,
            "members": verified,
        },
        "libjit": {
            "path": str(libjit_so),
            "bytes": len(libjit_bytes),
            "sha256": libjit_sha,
        },
    }
    (OUT / "wifisync_20210810_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
