#!/usr/bin/env python3
"""Offline parameterized builder for Sony ILCE-6600 (38114_05.2021081001) OpenGate4K.

Stages prism-mods/mods/opengate_v3/ + a6600_port/generated_tables_ilce_6600.h under
a6600_port/stage/opengate_20210810/ (never mutating upstream prism-mods/!).

Locks ORIL_DATA_VA / ORIL_DATA_SZ to 38114_05.2021081001 (override via --scan-report).
Every patch write in opengate_v3.c is fail-closed on ORIL + byte-signature match, so this
kit cannot corrupt live RAM until the live Super-Scan confirms exact 20210810 sites!

Builds:
  a6600_port/build/opengate_20210810/OpenGate4K_a6600_20210810.mod
  a6600_port/build/opengate_20210810/MLV2_OPENGATE_A6600_20210810.TAR
  a6600_port/build/opengate_20210810/libJit_opengate_a6600_20210810.so
  a6600_port/build/opengate_20210810/opengate_20210810_manifest.json
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import shutil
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
STAGE = PORT / "stage" / "opengate_20210810"
OUT = PORT / "build" / "opengate_20210810"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
MODS_OG = ROOT / "prism-mods" / "mods" / "opengate_v3"
MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
STAGE_P1 = PORT / "stage" / "phase1_smoke"
LOADER_ROOT = ROOT / "prism-loader"
RESEARCH_ROOT = ROOT / "prism-research"
MOD_LD = PORT / "stage" / "mlv2" / "mod_v2.ld"

sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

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
        "b854d1f9ac8086150b0356e68a4168f30281d88acba6bfe166f2cc1ad02cc70b",
        0o600,
    ),
}

DEFAULT_ORIL_VA = 0x6450E500
DEFAULT_ORIL_SZ = 0x000D103C
TKHD_HOOK_VA = 0x0797B6CC  # libmpr ref 0x07144000 + 0x008376CC (from build_a6600.py)

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38, 43, 44, 47, 48}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(__aeabi_.*div.*|memcpy|memset|memmove|memcmp|strlen|strcmp)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_scan_report(path: Path | None) -> dict[str, str]:
    kv: dict[str, str] = {}
    if not path:
        return kv
    for ln in path.read_text(encoding="utf-8").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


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
                        if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                            neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    assert not bad_helpers, f"Bad runtime helpers in {elf_path.name}: {bad_helpers}"
    assert not neon_hits, f"NEON hits in {elf_path.name}: {neon_hits[:10]}"
    return {"elf": elf_path.name, "bad_helpers": bad_helpers, "neon_hits": len(neon_hits)}


def pin_launcher_lf(raw_text: str, digest: str) -> bytes:
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    head, sep, body = text.partition("\nset -eu\n")
    assert sep
    return f"{head}\nset -- {digest}{sep}{body}".encode("ascii")


def c_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return f"static const unsigned char {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"


def stage_sources(oril_va: int, oril_sz: int) -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    # Patch ORIL header constants in staged generated_tables_ilce_6600.h
    tbl = (PORT / "generated_tables_ilce_6600.h").read_text(encoding="utf-8")
    tbl = re.sub(r"#define\s+ORIL_DATA_VA_EXP\s+0x[0-9a-fA-F]+u?",
                 f"#define ORIL_DATA_VA_EXP {oril_va:#x}u", tbl)
    tbl = re.sub(r"#define\s+ORIL_DATA_SZ_EXP\s+0x[0-9a-fA-F]+u?",
                 f"#define ORIL_DATA_SZ_EXP {oril_sz:#x}u", tbl)
    (STAGE / "generated_tables_ilce_6600.h").write_text(tbl, encoding="utf-8", newline="\n")

    c_txt = (MODS_OG / "opengate_v3.c").read_text(encoding="utf-8")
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
    (STAGE / "opengate_v3.c").write_text(c_txt, encoding="utf-8", newline="\n")

    s_txt = (MODS_OG / "opengate_v3_trampoline.S").read_text(encoding="utf-8")
    s_txt = s_txt.replace(
        '#ifdef TARGET_ILCE6400_8257\n#include "generated_tables_ilce_6400_8257.h"\n#else\n#include "generated_tables_ilce_6400.h"\n#endif',
        '#include "generated_tables_ilce_6600.h"',
        1,
    )
    (STAGE / "opengate_v3_trampoline.S").write_text(s_txt, encoding="utf-8", newline="\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build OpenGate4K_a6600_20210810.mod")
    ap.add_argument("--scan-report", type=Path, help="Optional super_scan_report.txt path")
    ap.add_argument("--check", action="store_true", help="Verify built artifacts match manifest SHA-256")
    args = ap.parse_args()

    if args.check:
        mf = json.loads((OUT / "opengate_20210810_manifest.json").read_text(encoding="utf-8"))
        for key in ("mod", "archive", "libjit"):
            p = Path(mf[key]["path"])
            assert sha256_bytes(p.read_bytes()) == mf[key]["sha256"], f"SHA mismatch on {key}"
        print("OPENGATE4K CHECK PASS.")
        return 0

    kv = parse_scan_report(args.scan_report)
    oril_va = int(kv.get("ORIL_DATA_VA", hex(DEFAULT_ORIL_VA)), 0)
    oril_sz = int(kv.get("ORIL_DATA_SZ", hex(DEFAULT_ORIL_SZ)), 0)

    stage_sources(oril_va, oril_sz)

    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mno-unaligned-access", "-mfloat-abi=softfp",
        "-Xclang", "-target-feature", "-Xclang", "+no-movt",
        "-Os", "-g0", "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
        f"-I{STAGE}",
    ]
    run([*common, "-c", str(STAGE / "opengate_v3.c"), "-o", str(OUT / "ogv3.o")])
    run([*common, "-c", str(STAGE / "opengate_v3_trampoline.S"), "-o", str(OUT / "ogv3_tramp.o")])
    audit_obj_relocs(OUT / "ogv3.o")
    audit_obj_relocs(OUT / "ogv3_tramp.o")

    elf_out = OUT / "ogv3.elf"
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD),
         str(OUT / "ogv3.o"), str(OUT / "ogv3_tramp.o"), "-o", str(elf_out)])
    elf_audit = audit_elf(elf_out)

    mod_out = OUT / "OpenGate4K_a6600_20210810.mod"
    pack_res = run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(elf_out),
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
            "--excl-group", "3",
            "--out", str(mod_out),
        ],
        cwd=LOADER_ROOT,
    )
    pack_info = json.loads(pack_res.stdout)
    assert len(pack_info.get("reloc_words", [])) == 1, f"Unexpected relocs: {pack_info.get('reloc_words')}"
    mod_bytes = mod_out.read_bytes()
    mod_sha = sha256_bytes(mod_bytes)
    smod_info = parse_smod(mod_bytes)
    assert smod_info.name == "Open Gate 4K" and smod_info.lifecycle

    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("OpenGate4K_a6600_20210810.mod", (mod_out, mod_sha, 0o600)),
    ]
    verified: dict[str, Any] = {}
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        assert sha256_bytes(data) == expected_sha, f"SHA mismatch for {name}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": expected_sha}

    tar_path = OUT / "MLV2_OPENGATE_A6600_20210810.TAR"
    with tarfile.open(tar_path, "w:", format=tarfile.USTAR_FORMAT) as tf:
        for name, (path, _sha, mode) in all_members:
            data = path.read_bytes()
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = tar_path.read_bytes()
    tar_sha = sha256_bytes(tar_bytes)

    launcher_bytes = pin_launcher_lf((MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8"), tar_sha)
    (STAGE / "ram_kit_blobs.h").write_text(
        f"/* Generated by build_opengate_20210810_kit.py */\n/* archive sha256: {tar_sha} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes),
        encoding="ascii", newline="\n",
    )
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")
    libjit_so = OUT / "libJit_opengate_a6600_20210810.so"
    run([
        str(ZIG), "cc", "--target=arm-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-tree-vectorize",
        "-fPIC", "-shared", "-nostdlib", "-Wall", "-Wextra", "-Werror",
        "-Wl,-soname,libJit.so,-Bsymbolic,-z,defs,-z,noexecstack,-z,norelro,--build-id=none,-z,max-page-size=4096,--hash-style=both",
        "-s", "-I", str(STAGE), str(STAGE / "ram_kit_a6600_usb.c"), "-o", str(libjit_so),
    ])
    libjit_bytes = libjit_so.read_bytes()
    assert tar_sha.encode("ascii") in libjit_bytes

    manifest = {
        "target": "ILCE-6600 (38114_05.2021081001)",
        "oril": {"b8": hex(oril_va), "bc": hex(oril_sz)},
        "tkhd_hook_va": hex(TKHD_HOOK_VA),
        "safety_note": "Fail-closed ORIL + byte-signature protection until live Super-Scan confirms 20210810 av-cam.bin sites",
        "scan_report_used": str(args.scan_report) if args.scan_report else None,
        "status": "READY_FOR_SCAN_UPDATE",
        "mod": {
            "path": str(mod_out), "bytes": len(mod_bytes), "sha256": mod_sha,
            "code_bytes": pack_info["code_bytes"], "bss_bytes": 64,
            "reloc_words": len(pack_info.get("reloc_words", [])),
            "audit": elf_audit,
        },
        "archive": {"path": str(tar_path), "bytes": len(tar_bytes), "sha256": tar_sha, "members": verified},
        "libjit": {"path": str(libjit_so), "bytes": len(libjit_bytes), "sha256": sha256_bytes(libjit_bytes)},
    }
    (OUT / "opengate_20210810_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
