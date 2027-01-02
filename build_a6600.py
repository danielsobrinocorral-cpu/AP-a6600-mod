#!/usr/bin/env python3
"""Offline Zig/LLVM build pipeline for Sony ILCE-6600 (FW 1.10 / 8.2.6.0).

Stages ILCE-6600 target definitions under a6600_port/stage/ (keeping upstream
prism-loader and prism-mods repos completely clean), builds:
  1. Mod Loader v2 (mlv2): shim.elf, shim-reloc.elf, shim.bin, core.elf, core.bin, mlv2.req, mlv2_guard_arm
  2. BitrateBoost_a6600.mod
  3. Cine422_a6600.mod
  4. OpenGate4K_a6600.mod

Runs strict PIC relocation, runtime-helper, and NEON audits on every output.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage"
BUILD = PORT / "build"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
LOADER_ROOT = ROOT / "prism-loader"
MODS_ROOT = ROOT / "prism-mods" / "mods"

sys.path.insert(0, str(LOADER_ROOT))
from tools.research.pack_mod import extract_elf_text, fnv1a_32  # noqa: E402

# Verified ILCE-6600 FW 1.10 (8.2.6.0, 38114_02.2020071501) constants
REF_VIEW_BASE = 0x155E6000
REF_TESTCMD_BASE = 0x05660000
REF_SHIM_ADDR = 0x05662800
SHIM_CAP = 2048
SHIM_MOVE = 0x1000
VIEW_MOVE = 0x10000
CORE_MAGIC = 0x52434C4D
CORE_VERSION = 2
CORE_MAX = 64 * 1024
REQ_MAGIC = 0x5132484D

# viewUnified2.so (637457e0...)
SET_TEXT_OFF = 0x14FF2C      # Thumb veneer 7847c046 -> 0x14ff30
SET_MODE_OFF = 0x1562F0      # Thumb veneer 7847c046 -> 0x1562f4
HOOK_SET_ROOT_OFF = 0x5AD024
HOOK_REFRESH_OFF = 0x5AD450
HOOK_OPEN_ITEM_OFF = 0x5ADA14
MENU_REFRESH_OFF = 0x5ADAE0  # open_item + 0xcc, calls refresh 0x5ad450
RECT_TBL1_OFF = 0x807364
RECT_TBL2_OFF = 0x8073E4
V1_ANCHOR_OFF = 0xB7E780

# av-cam.bin (c17bdd14...) & libmpr.so (0a57805b...)
ORIL_DATA_VA = 0x644F7A00
ORIL_DATA_SZ = 0x000CF70C
AVC_ROW_BASE_PA = 0x03E40080
CH_4K_BASE_PA = 0x03E44A20
CH_HD_BASE_PA = 0x03E44BB0
TKHD_HOOK_VA = 0x0797B6CC    # libmpr ref 0x07144000 + 0x008376CC

BAD_RELOC_NAMES = {
    2: "R_ARM_ABS32",
    3: "R_ARM_REL32",
    21: "R_ARM_GLOB_DAT",
    22: "R_ARM_JUMP_SLOT",
    24: "R_ARM_GOTOFF32",
    25: "R_ARM_GOTPC",
    26: "R_ARM_GOT32",
    27: "R_ARM_PLT32",
    38: "R_ARM_TARGET1",
}
STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38}  # ABS32, GLOB_DAT, JUMP_SLOT, GOT32, PLT32, TARGET1

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|__aeabi_.*div.*)$")


def run(cmd: list[str], cwd: Path | None = None) -> None:
    res = subprocess.run([str(c) for c in cmd], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print("CMD FAILED:", " ".join(str(c) for c in cmd), file=sys.stderr)
        if res.stdout:
            print("STDOUT:\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("STDERR:\n" + res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)


def audit_obj_relocs(obj_path: Path) -> None:
    with obj_path.open("rb") as f:
        elf = ELFFile(f)
        bad = []
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection):
                for rel in sec.iter_relocations():
                    rtype = rel["r_info_type"]
                    if rtype in STRICT_BAD_RELOC_TYPES:
                        bad.append((sec.name, hex(rel["r_offset"]), BAD_RELOC_NAMES.get(rtype, rtype)))
        if bad:
            raise SystemExit(f"Forbidden PIC relocations in {obj_path.name}: {bad}")


def audit_elf(elf_path: Path, *, check_neon: bool = True, check_helpers: bool = True) -> dict[str, Any]:
    bad_helpers = []
    neon_hits = []
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        if check_helpers and symtab:
            for s in symtab.iter_symbols():
                if s["st_shndx"] == "SHN_UNDEF" and s.name and BAD_HELPER_RE.match(s.name):
                    bad_helpers.append(s.name)
                if s["st_shndx"] != "SHN_UNDEF" and s.name and BAD_HELPER_RE.match(s.name):
                    # Flag linked helpers too unless guard binary
                    bad_helpers.append(f"defined:{s.name}")
        if check_neon:
            # Disassemble executable sections using symbol table to distinguish ARM vs Thumb
            func_modes: list[tuple[int, int]] = []
            if symtab:
                for s in symtab.iter_symbols():
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0:
                        val = s["st_value"]
                        func_modes.append((val & ~1, 1 if (val & 1) else 0))
            md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
            md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
            for sec in elf.iter_sections():
                if not (sec["sh_flags"] & 0x4):  # SHF_EXECINSTR
                    continue
                data = sec.data()
                base = sec["sh_addr"]
                # Use symbol ranges if present, else assume Thumb for small freestanding ELFs
                ranges = [(a, sz, 1 if (v & 1) else 0) for a, sz, v in []]
                if symtab:
                    items = []
                    for s in symtab.iter_symbols():
                        if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0:
                            va = s["st_value"] & ~1
                            if base <= va < base + len(data):
                                items.append((va, s["st_size"], s["st_value"] & 1))
                    if items:
                        for va, sz, is_t in sorted(items):
                            md = md_t if is_t else md_a
                            chunk = data[va - base : va - base + sz]
                            for ins in md.disasm(chunk, va):
                                if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                                    neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
                    else:
                        for ins in md_t.disasm(data, base):
                            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                                neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    if check_helpers and bad_helpers:
        raise SystemExit(f"Unexpected runtime helper(s) in {elf_path.name}: {bad_helpers}")
    if check_neon and neon_hits:
        raise SystemExit(f"NEON instruction(s) in {elf_path.name}: {neon_hits[:10]}")
    return {"elf": elf_path.name, "bad_helpers": bad_helpers, "neon_hits": len(neon_hits)}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stage_mlv2() -> Path:
    d = STAGE / "mlv2"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    for fn in ("mlv2.h", "mlv2_sys.h", "shim.c", "shim.ld", "core.c", "core.ld",
               "mlv2_trampoline.S", "mlv2_guard.c", "mod_v2.ld"):
        shutil.copy2(MLV2_SRC / fn, d / fn)
    # mods_tab_look_layout.h is included as "../mods_tab_look_layout.h" from core.c
    mtl = MLV2_SRC.parent / "mods_tab_look_layout.h"
    if mtl.exists():
        shutil.copy2(mtl, STAGE / "mods_tab_look_layout.h")
    else:
        # Check prism-mods/mods/mods_tab_look or create minimal fallback? Fail loudly if missing!
        alt = list(ROOT.rglob("mods_tab_look_layout.h"))
        if not alt:
            raise FileNotFoundError("Could not locate mods_tab_look_layout.h")
        shutil.copy2(alt[0], STAGE / "mods_tab_look_layout.h")

    # Inject MLV2_TARGET_ILCE6600 into staged mlv2.h
    h_txt = (d / "mlv2.h").read_text(encoding="utf-8")
    anchor = "#elif defined(MLV2_TARGET_ILCE7RM4A)"
    assert anchor in h_txt, "mlv2.h anchor missing"
    h_insert = (
        "#elif defined(MLV2_TARGET_ILCE6600)\n"
        "/* ILCE-6600 1.10 (8.2.6.0, viewUnified2.so 637457e0...); ILCE-6400 PAS_MenuListTab offsets. */\n"
        f"#define MLV2_REF_VIEW_BASE    {REF_VIEW_BASE:#x}u\n"
        f"#define MLV2_REF_TESTCMD_BASE {REF_TESTCMD_BASE:#x}u\n"
        f"#define MLV2_SET_TEXT_OFF     {SET_TEXT_OFF:#x}u\n"
        f"#define MLV2_SET_MODE_OFF     {SET_MODE_OFF:#x}u\n"
        f"#define MLV2_MENU_REFRESH_OFF {MENU_REFRESH_OFF:#x}u\n"
        f"#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + {V1_ANCHOR_OFF:#x}u)\n"
        f"#define MLV2_REF_SHIM_ADDR    {REF_SHIM_ADDR:#x}u\n"
    )
    (d / "mlv2.h").write_text(h_txt.replace(anchor, h_insert + anchor, 1), encoding="utf-8")

    # Inject MLV2_TARGET_ILCE6600 into staged mlv2_trampoline.S
    s_txt = (d / "mlv2_trampoline.S").read_text(encoding="utf-8")
    assert anchor in s_txt, "mlv2_trampoline.S anchor missing"
    s_insert = (
        "#elif defined(MLV2_TARGET_ILCE6600)\n"
        f"#define HOOK_SET_ROOT_OFF  {HOOK_SET_ROOT_OFF:#x}\n"
        f"#define HOOK_REFRESH_OFF   {HOOK_REFRESH_OFF:#x}\n"
        f"#define HOOK_OPEN_ITEM_OFF {HOOK_OPEN_ITEM_OFF:#x}\n"
    )
    (d / "mlv2_trampoline.S").write_text(s_txt.replace(anchor, s_insert + anchor, 1), encoding="utf-8")

    # Inject MLV2_TARGET_ILCE6600 into staged mlv2_guard.c
    g_txt = (d / "mlv2_guard.c").read_text(encoding="utf-8")
    skip_anchor = "#if defined(MLV2_TARGET_ILCE7RM4A) && !defined(MLV2_FREEZE_SKIP_COMM)"
    assert skip_anchor in g_txt, "mlv2_guard.c skip anchor missing"
    g_txt = g_txt.replace(
        skip_anchor,
        "#if (defined(MLV2_TARGET_ILCE7RM4A) || defined(MLV2_TARGET_ILCE6600)) && !defined(MLV2_FREEZE_SKIP_COMM)",
        1,
    )
    assert anchor in g_txt, "mlv2_guard.c target anchor missing"
    g_insert = (
        "#elif defined(MLV2_TARGET_ILCE6600)\n"
        "/* ILCE-6600 1.10 (8.2.6.0, viewUnified2.so 637457e0...); ILCE-6400 hook bytes. */\n"
        f"#define HOOK_SET_ROOT         (REF_VIEW_BASE + {HOOK_SET_ROOT_OFF:#x}u)\n"
        f"#define HOOK_REFRESH          (REF_VIEW_BASE + {HOOK_REFRESH_OFF:#x}u)\n"
        f"#define HOOK_OPEN_ITEM        (REF_VIEW_BASE + {HOOK_OPEN_ITEM_OFF:#x}u)\n"
        f"#define RECT_TBL1_SLOT6       (REF_VIEW_BASE + {RECT_TBL1_OFF:#x}u)\n"
        f"#define RECT_TBL2_SLOT6       (REF_VIEW_BASE + {RECT_TBL2_OFF:#x}u)\n"
        f"#define RECT_TBL1_SLOT6_FW200 (REF_VIEW_BASE + {RECT_TBL1_OFF:#x}u)\n"
        f"#define RECT_TBL2_SLOT6_FW200 (REF_VIEW_BASE + {RECT_TBL2_OFF:#x}u)\n"
    )
    (d / "mlv2_guard.c").write_text(g_txt.replace(anchor, g_insert + anchor, 1), encoding="utf-8")

    # Patch staged core.c so excl_group auto-disables conflicting active mods BEFORE checking hook bytes!
    core_c = (d / "core.c").read_text(encoding="utf-8")
    old_tgl = (
        "        for (uint32_t h = 0; h < m->hook_count; h++)\n"
        "            if (ml_memcmp((void *)m->hooks[h].target, m->hooks[h].orig, m->hooks[h].size)) {\n"
        "                ml_log(\"tgl_err\", 2u);   /* target bytes differ: another patch is present */\n"
        "                m->invalid = 1;\n"
        "                return;\n"
        "            }\n"
        "        if (m->excl_group) {\n"
        "            Ctx *c = ctx_get();\n"
        "            for (uint32_t i = 0; i < c->mod_count; i++) {\n"
        "                Mod *o = &c->mods[i];\n"
        "                if (o != m && o->enabled && o->excl_group == m->excl_group) {\n"
        "                    toggle_arg(o, 0);\n"
        "                    if (o->enabled) return;\n"
        "                }\n"
        "            }\n"
        "        }"
    )
    new_tgl = (
        "        if (m->excl_group) {\n"
        "            Ctx *c = ctx_get();\n"
        "            for (uint32_t i = 0; i < c->mod_count; i++) {\n"
        "                Mod *o = &c->mods[i];\n"
        "                if (o != m && o->enabled && o->excl_group == m->excl_group) {\n"
        "                    toggle_arg(o, 0);\n"
        "                    if (o->enabled) return;\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "        for (uint32_t h = 0; h < m->hook_count; h++)\n"
        "            if (ml_memcmp((void *)m->hooks[h].target, m->hooks[h].orig, m->hooks[h].size)) {\n"
        "                ml_log(\"tgl_err\", 2u);   /* target bytes differ: another patch is present */\n"
        "                m->invalid = 1;\n"
        "                return;\n"
        "            }"
    )
    assert old_tgl in core_c, "core.c toggle_arg excl_group anchor missing"
    (d / "core.c").write_text(core_c.replace(old_tgl, new_tgl, 1), encoding="utf-8")

    # Relocatable shim linker script (+0x1000)
    shim_ld = (d / "shim.ld").read_text(encoding="utf-8")
    shim_ld_rel = shim_ld.replace("0x05662800", "0x05663800").replace("0x05663000", "0x05664000")
    (d / "shim-reloc.ld").write_text(shim_ld_rel, encoding="utf-8")
    return d


def stage_opengate() -> Path:
    d = STAGE / "opengate"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    shutil.copy2(PORT / "generated_tables_ilce_6600.h", d / "generated_tables_ilce_6600.h")
    # Stage opengate_v3.c pointing at generated_tables_ilce_6600.h and forcing gate_hd_on = 0u
    c_txt = (MODS_ROOT / "opengate_v3" / "opengate_v3.c").read_text(encoding="utf-8")
    c_txt = c_txt.replace(
        '#ifdef TARGET_ILCE6400_8257\n#include "generated_tables_ilce_6400_8257.h"\n#else\n#include "generated_tables_ilce_6400.h"\n#endif',
        '#include "generated_tables_ilce_6600.h"',
        1,
    )
    c_txt = c_txt.replace(
        "uint32_t gate_hd_on = (c_hd == CFG_HD_M10) ? 1u : 0u;",
        "(void)c_hd;\n    uint32_t gate_hd_on = 0u; /* HD M10 not yet ported for ILCE-6600 */",
        1,
    )
    c_txt = c_txt.replace(
        "if (c_hd == CFG_HD_M10) {",
        "if (0) { /* HD M10 not yet ported for ILCE-6600 */",
        1,
    )
    (d / "opengate_v3.c").write_text(c_txt, encoding="utf-8")
    # Stage opengate_v3_trampoline.S pointing at generated_tables_ilce_6600.h
    s_txt = (MODS_ROOT / "opengate_v3" / "opengate_v3_trampoline.S").read_text(encoding="utf-8")
    s_txt = s_txt.replace(
        '#ifdef TARGET_ILCE6400_8257\n#include "generated_tables_ilce_6400_8257.h"\n#else\n#include "generated_tables_ilce_6400.h"\n#endif',
        '#include "generated_tables_ilce_6600.h"',
        1,
    )
    (d / "opengate_v3_trampoline.S").write_text(s_txt, encoding="utf-8")
    return d


def build_mlv2(d: Path) -> dict[str, Any]:
    out = BUILD / "mlv2"
    out.mkdir(parents=True, exist_ok=True)
    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Xclang", "-target-feature", "-Xclang", "+no-movt",
        "-Os", "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
        "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-DMLV2_TARGET_ILCE6600=1",
    ]
    # Shim (linked at two addresses for relocation discovery)
    run(common + ["-fno-pic", "-c", str(d / "shim.c"), "-o", str(out / "shim.o")])
    run(common + ["-fno-pic", "-c", str(d / "mlv2_trampoline.S"), "-o", str(out / "tramp.o")])
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(d / "shim.ld"),
         str(out / "shim.o"), str(out / "tramp.o"), "-o", str(out / "shim.elf")])

    run(common + ["-fno-pic", f"-DMLV2_SHIM_ADDR={REF_SHIM_ADDR + SHIM_MOVE:#x}u",
                  f"-DMLV2_VIEW_BASE={REF_VIEW_BASE + VIEW_MOVE:#x}u",
                  "-c", str(d / "shim.c"), "-o", str(out / "shim-reloc.o")])
    run(common + ["-fno-pic", f"-DMLV2_VIEW_BASE={REF_VIEW_BASE + VIEW_MOVE:#x}u",
                  "-c", str(d / "mlv2_trampoline.S"), "-o", str(out / "tramp-reloc.o")])
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(d / "shim-reloc.ld"),
         str(out / "shim-reloc.o"), str(out / "tramp-reloc.o"), "-o", str(out / "shim-reloc.elf")])

    # Core (PIC)
    run(common + ["-fpie", "-fvisibility=hidden", "-c", str(d / "core.c"), "-o", str(out / "core.o")])
    audit_obj_relocs(out / "core.o")
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(d / "core.ld"),
         str(out / "core.o"), "-o", str(out / "core.elf")])

    # Audit both
    audit_elf(out / "shim.elf", check_neon=True, check_helpers=True)
    audit_elf(out / "core.elf", check_neon=True, check_helpers=True)

    # Package shim.bin, core.bin, mlv2.req (exact package.py logic)
    shim_addr, shim, ssyms = extract_elf_text((out / "shim.elf").read_bytes(), expected_code_addr=REF_SHIM_ADDR)
    if len(shim) > SHIM_CAP or shim[:4] != b"\0\0\0\0":
        raise SystemExit(f"shim too large ({len(shim)} B > {SHIM_CAP}) or slot word not zero")
    entries = {k: ssyms[k] for k in ("ml_hook_set_root", "ml_hook_refresh", "ml_hook_open_item")}
    if not all((v & 1) and REF_SHIM_ADDR < v < REF_SHIM_ADDR + len(shim) for v in entries.values()):
        raise SystemExit(f"bad shim entries {entries}")
    (out / "shim.bin").write_bytes(shim)

    _, shim_b, _ = extract_elf_text((out / "shim-reloc.elf").read_bytes(), expected_code_addr=REF_SHIM_ADDR + SHIM_MOVE)
    if len(shim_b) != len(shim):
        raise SystemExit(f"reloc link changed shim size ({len(shim)} vs {len(shim_b)})")
    relocs = []
    for off in range(0, len(shim), 4):
        a = struct.unpack_from("<I", shim, off)[0]
        b = struct.unpack_from("<I", shim_b, off)[0]
        if a == b:
            continue
        delta = (b - a) & 0xFFFFFFFF
        if delta == SHIM_MOVE:
            relocs.append(off)
        elif delta == VIEW_MOVE:
            relocs.append(off | (1 << 30))
        else:
            raise SystemExit(f"shim word {off:#x} differs by {delta:#x}")

    core_addr, core, csyms = extract_elf_text((out / "core.elf").read_bytes(), expected_code_addr=0)
    init = csyms.get("core_init", 0)
    if init != 1 or len(core) > CORE_MAX:
        raise SystemExit(f"core_init must be 1 (got {init:#x}); core size={len(core)}")
    core_bin = struct.pack("<5I", CORE_MAGIC, CORE_VERSION, len(core), fnv1a_32(core), init) + core
    (out / "core.bin").write_bytes(core_bin)

    e_list = [entries[k] for k in ("ml_hook_set_root", "ml_hook_refresh", "ml_hook_open_item")]
    req = struct.pack("<9I", REQ_MAGIC, 2, REF_SHIM_ADDR, len(shim), *e_list, fnv1a_32(shim), 1)
    req += struct.pack("<3I", 0, 0, 0) + shim
    req += struct.pack(f"<{1 + len(relocs)}I", len(relocs), *relocs)
    (out / "mlv2.req").write_bytes(req)

    # Static ARM musl guard
    run([
        str(ZIG), "cc",
        "--target=arm-linux-musleabi",
        "-static", "-O2", "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Wall", "-Wextra", "-Werror",
        "-DMLV2_TARGET_ILCE6600=1",
        str(d / "mlv2_guard.c"),
        "-o", str(out / "mlv2_guard_arm"),
    ])
    audit_elf(out / "mlv2_guard_arm", check_neon=True, check_helpers=False)

    info = {
        "target": "ilce_6600",
        "shim": {
            "addr": hex(shim_addr), "bytes": len(shim), "cap": SHIM_CAP,
            "fnv1a_32": hex(fnv1a_32(shim)), "sha256": sha256_file(out / "shim.bin"),
            "entries": {k: hex(v) for k, v in entries.items()},
            "relocs": {
                "testcmd": [hex(r) for r in relocs if not (r >> 30)],
                "view": [hex(r & 0x3FFFFFFF) for r in relocs if (r >> 30)],
            },
        },
        "core": {
            "bytes": len(core), "file_bytes": len(core_bin),
            "fnv1a_32": hex(fnv1a_32(core)), "sha256": sha256_file(out / "core.bin"),
        },
        "request": {"bytes": len(req), "sha256": sha256_file(out / "mlv2.req")},
        "guard": {"bytes": (out / "mlv2_guard_arm").stat().st_size, "sha256": sha256_file(out / "mlv2_guard_arm")},
    }
    (out / "build.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return info


def build_mod_common() -> list[str]:
    return [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mno-unaligned-access",
        "-mfloat-abi=softfp",
        "-Xclang", "-target-feature", "-Xclang", "+no-movt", "-Os",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
    ]


def pack_mod(args: list[str], cwd: Path) -> dict[str, Any]:
    res = subprocess.run([sys.executable, "-m", "tools.research.pack_mod_v2"] + args,
                         cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        print("pack_mod_v2 FAILED:", res.stdout, res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)
    return json.loads(res.stdout)


def build_bitrate_boost(mod_ld: Path) -> dict[str, Any]:
    out = BUILD / "bitrate_boost"
    out.mkdir(parents=True, exist_ok=True)
    src = MODS_ROOT / "bitrate_boost" / "bitrate_boost.c"
    flags = [
        f"-DORIL_DATA_VA_EXP={ORIL_DATA_VA:#x}u",
        f"-DORIL_DATA_SZ_EXP={ORIL_DATA_SZ:#x}u",
        f"-DBB_ROW_BASE_PA={AVC_ROW_BASE_PA:#x}u",
    ]
    # Note: bitrate_boost.c defines ORIL_DATA_VA_EXP without #ifndef; stage a 2-line clean override
    st_src = STAGE / "bitrate_boost_a6600.c"
    txt = src.read_text(encoding="utf-8")
    old = '#define ORIL_DATA_VA_EXP    0x644D3380u /* 8.2.5.7 av-cam.bin 90d515cf... */\n#define ORIL_DATA_SZ_EXP    0x000CEE64u'
    new = f'#define ORIL_DATA_VA_EXP    {ORIL_DATA_VA:#x}u /* ILCE-6600 1.10 c17bdd14... */\n#define ORIL_DATA_SZ_EXP    {ORIL_DATA_SZ:#x}u'
    assert old in txt, "bitrate_boost.c ORIL anchor missing"
    st_src.write_text(txt.replace(old, new, 1), encoding="utf-8")
    run(build_mod_common() + [f"-DBB_ROW_BASE_PA={AVC_ROW_BASE_PA:#x}u", "-c", str(st_src), "-o", str(out / "bb.o")])
    audit_obj_relocs(out / "bb.o")
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(mod_ld), str(out / "bb.o"), "-o", str(out / "bb.elf")])
    audit_elf(out / "bb.elf", check_neon=True, check_helpers=True)
    mod_path = out / "BitrateBoost_a6600.mod"
    pack_info = pack_mod([
        "--elf", str(out / "bb.elf"),
        "--name", "Bitrate Boost",
        "--on", "bb_on", "--off", "bb_off",
        "--bss", "64",
        "--submenu-bss-off", "4",
        "--submenu-cfg", "bb_cfg",
        "--submenu-item", "HD 24-60p:0:100 Mbps|Stock 50 Mbps",
        "--submenu-item", "4K 24-30p:0:Stock 100 Mbps|150 Mbps|200 Mbps|240 Mbps",
        "--submenu-item", "HD Slices:0:Stock (4)|8 (as 120p)",
        "--submenu-item", "GOP:0:Stock|Short|Short no-B",
        "--out", str(mod_path),
    ], cwd=LOADER_ROOT)
    pack_info["sha256"] = sha256_file(mod_path)
    return pack_info


def build_cine422(mod_ld: Path) -> dict[str, Any]:
    out = BUILD / "cine422"
    out.mkdir(parents=True, exist_ok=True)
    src = MODS_ROOT / "cine422" / "cine422.c"
    st_src = STAGE / "cine422_a6600.c"
    txt = src.read_text(encoding="utf-8")
    old = (
        '#elif defined(TARGET_A6100)\n'
        '#define ORIL_DATA_VA_EXP    0x644F1000u /* ILCE-6100 1.00 av-cam.bin 58b2118d... */\n'
        '#define ORIL_DATA_SZ_EXP    0x000D0798u\n'
        '#define CINE_NO_NR          1\n'
        '#define CINE_NO_HD1080      1\n'
        '#ifndef CINE_ROW_BASE_PA\n'
        '#define CINE_ROW_BASE_PA    0x03E36C50u /* config_start_param_avc row 0 */\n'
        '#endif\n'
        '#define CINE_ROW_STRIDE     0x64u\n'
        '#define CINE_CH_4K_BASE_PA  0x03E3B5F0u /* 4K create_ch rows 0..5, stride 0x28 */\n'
        '#define CINE_CH_HD_BASE_PA  0x03E3B780u /* HD create_ch rows 10..14, stride 0x28 */'
    )
    new = (
        '#elif defined(TARGET_A6100)\n'
        f'#define ORIL_DATA_VA_EXP    {ORIL_DATA_VA:#x}u /* ILCE-6600 1.10 c17bdd14... */\n'
        f'#define ORIL_DATA_SZ_EXP    {ORIL_DATA_SZ:#x}u\n'
        '#define CINE_NO_NR          1\n'
        '#define CINE_NO_HD1080      1\n'
        '#ifndef CINE_ROW_BASE_PA\n'
        f'#define CINE_ROW_BASE_PA    {AVC_ROW_BASE_PA:#x}u /* ILCE-6600 config_start_param_avc row 0 */\n'
        '#endif\n'
        '#define CINE_ROW_STRIDE     0x64u\n'
        f'#define CINE_CH_4K_BASE_PA  {CH_4K_BASE_PA:#x}u /* ILCE-6600 4K create_ch rows 0..5 */\n'
        f'#define CINE_CH_HD_BASE_PA  {CH_HD_BASE_PA:#x}u /* ILCE-6600 HD create_ch rows 10..14 */'
    )
    assert old in txt, "cine422.c TARGET_A6100 anchor missing"
    st_src.write_text(txt.replace(old, new, 1), encoding="utf-8")
    run(build_mod_common() + [
        "-DTARGET_A6100=1",
        "-c", str(st_src), "-o", str(out / "cine422.o"),
    ])
    audit_obj_relocs(out / "cine422.o")
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(mod_ld), str(out / "cine422.o"), "-o", str(out / "cine422.elf")])
    audit_elf(out / "cine422.elf", check_neon=True, check_helpers=True)
    mod_path = out / "Cine422_a6600.mod"
    pack_info = pack_mod([
        "--elf", str(out / "cine422.elf"),
        "--name", "Cine422",
        "--on", "cine_on", "--off", "cine_off",
        "--bss", "128",
        "--submenu-bss-off", "4",
        "--submenu-cfg", "cine_cfg",
        "--submenu-item", "Video Mode:0:4K 10b 420|4K 10b 422 I|4K 8b 422|Stock 420",
        "--submenu-item", "4K Bitrate:2:Stock 100M|150 Mbps|200 Mbps|240 Mbps",
        "--submenu-item", "GOP:0:Short no-B|Short|Stock",
        "--submenu-item", "Debayer:0:Soft 50%|Stock",
        "--out", str(mod_path),
    ], cwd=LOADER_ROOT)
    pack_info["sha256"] = sha256_file(mod_path)
    return pack_info


def build_opengate4k(og_dir: Path, mod_ld: Path) -> dict[str, Any]:
    out = BUILD / "opengate4k"
    out.mkdir(parents=True, exist_ok=True)
    run(build_mod_common() + [f"-I{og_dir}", "-c", str(og_dir / "opengate_v3.c"), "-o", str(out / "ogv3.o")])
    run(build_mod_common() + [f"-I{og_dir}", "-c", str(og_dir / "opengate_v3_trampoline.S"), "-o", str(out / "ogv3_tramp.o")])
    audit_obj_relocs(out / "ogv3.o")
    audit_obj_relocs(out / "ogv3_tramp.o")
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(mod_ld),
         str(out / "ogv3.o"), str(out / "ogv3_tramp.o"), "-o", str(out / "ogv3.elf")])
    audit_elf(out / "ogv3.elf", check_neon=True, check_helpers=True)
    mod_path = out / "OpenGate4K_a6600.mod"
    pack_info = pack_mod([
        "--elf", str(out / "ogv3.elf"),
        "--name", "Open Gate 4K",
        "--on", "ogv3_on", "--off", "ogv3_off",
        "--bss", "64",
        "--submenu-bss-off", "4",
        "--submenu-cfg", "ogv3_cfg",
        "--submenu-item", "4K Gate:0:5.1K OpenGate|OFF",
        "--submenu-item", "HD Gate:1:n/a|OFF",
        "--submenu-item", "M10 Timing:0:24p (23.98)|25p (PAL)|30p (29.97)|Stock",
        "--submenu-item", "3/2 DAR:0:Auto (3/2)|OFF (16/9)",
        "--hook", f"{TKHD_HOOK_VA:#x}:2de9f04fb7b004af4ff00008:tkhd_ser_tramp",
        "--data-symbol", "OG_PATCHES",
        "--no-reloc", "0x0800f04f",
        "--reloc-layout", str(PORT / "reference_layout_ilce6600.txt"),
        "--out", str(mod_path),
    ], cwd=LOADER_ROOT)
    pack_info["sha256"] = sha256_file(mod_path)
    if len(pack_info.get("reloc_words", [])) != 1:
        raise SystemExit(f"Expected 1 reloc word for OpenGate4K_a6600.mod, got {pack_info.get('reloc_words')}")
    return pack_info


def build_core_only(d: Path) -> dict[str, Any]:
    out = BUILD / "mlv2"
    out.mkdir(parents=True, exist_ok=True)
    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Xclang", "-target-feature", "-Xclang", "+no-movt",
        "-Os", "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
        "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-DMLV2_TARGET_ILCE6600=1",
    ]
    run(common + ["-fpie", "-fvisibility=hidden", "-c", str(d / "core.c"), "-o", str(out / "core.o")])
    audit_obj_relocs(out / "core.o")
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(d / "core.ld"),
         str(out / "core.o"), "-o", str(out / "core.elf")])
    audit_elf(out / "core.elf", check_neon=True, check_helpers=True)

    _core_addr, core, csyms = extract_elf_text((out / "core.elf").read_bytes(), expected_code_addr=0)
    init = csyms.get("core_init", 0)
    if init != 1 or len(core) > CORE_MAX:
        raise SystemExit(f"core_init must be 1 (got {init:#x}); core size={len(core)}")
    core_bin = struct.pack("<5I", CORE_MAGIC, CORE_VERSION, len(core), fnv1a_32(core), init) + core
    (out / "core.bin").write_bytes(core_bin)
    info = {
        "bytes": len(core),
        "file_bytes": len(core_bin),
        "fnv1a_32": hex(fnv1a_32(core)),
        "sha256": sha256_file(out / "core.bin"),
    }
    print(json.dumps(info, indent=2))
    return info


def main() -> int:
    if not ZIG.exists():
        raise SystemExit(f"Zig not found at {ZIG}")
    if "--core-only" in sys.argv[1:]:
        mlv2_dir = stage_mlv2()
        build_core_only(mlv2_dir)
        return 0
    if BUILD.exists():
        shutil.rmtree(BUILD)
    BUILD.mkdir(parents=True)
    mlv2_dir = stage_mlv2()
    og_dir = stage_opengate()
    mod_ld = mlv2_dir / "mod_v2.ld"

    print("Building Mod Loader v2 (mlv2) for ILCE-6600...")
    mlv2_info = build_mlv2(mlv2_dir)
    print(f"  OK shim={mlv2_info['shim']['bytes']}B/{SHIM_CAP}B core={mlv2_info['core']['bytes']}B req={mlv2_info['request']['bytes']}B guard={mlv2_info['guard']['bytes']}B")

    print("Building BitrateBoost_a6600.mod...")
    bb_info = build_bitrate_boost(mod_ld)
    print(f"  OK BitrateBoost_a6600.mod ({bb_info['size']}B, sha256={bb_info['sha256'][:16]}...)")

    print("Building Cine422_a6600.mod...")
    cine_info = build_cine422(mod_ld)
    print(f"  OK Cine422_a6600.mod ({cine_info['size']}B, sha256={cine_info['sha256'][:16]}...)")

    print("Building OpenGate4K_a6600.mod...")
    og_info = build_opengate4k(og_dir, mod_ld)
    print(f"  OK OpenGate4K_a6600.mod ({og_info['size']}B, relocs={len(og_info.get('reloc_words', []))}, sha256={og_info['sha256'][:16]}...)")

    summary = {"mlv2": mlv2_info, "bitrate_boost": bb_info, "cine422": cine_info, "opengate4k": og_info}
    (BUILD / "build_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("ALL 4 PACKAGES BUILT & AUDITED CLEANLY.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
