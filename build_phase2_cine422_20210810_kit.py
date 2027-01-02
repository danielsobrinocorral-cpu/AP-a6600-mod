#!/usr/bin/env python3
"""Offline builder for the Sony ILCE-6600 (FW 1.10 / build 38114_05.2021081001) Cine422 RAM kit.

Uses the exact physically scanned av-cam.bin & DCV values from a6600_live_avcam_scan.txt:
  - ORIL_DATA_VA_EXP  = 0x6450E500
  - ORIL_DATA_SZ_EXP  = 0x000D103C
  - CINE_ROW_BASE_PA  = 0x03E51108  (unique match in 16,925,472 B av-cam.bin)
  - CINE_CH_4K_BASE_PA= 0x03E55AA8  (ROW_BASE + 0x49A0)
  - CINE_CH_HD_BASE_PA= 0x03E55C38  (ROW_BASE + 0x49A0 + 0x190)
  - DCV FNV-1a hashes identical to 38114_02.2020071501: 0xc895f1e0, 0xf7a5de6e, 0x3075f916

Reuses the exact physically proven Phase-1 loader binaries (guard, mlv2.req, core.bin)
and the Bluetooth-compatible /tmp_bt rw-tmpfs reuse libJit launcher.
100% offline — zero USB contact, zero upstream edits.
"""
from __future__ import annotations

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
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE_P1 = PORT / "stage" / "phase1_smoke"
STAGE = PORT / "stage" / "phase2_cine422_20210810"
OUT = PORT / "build" / "phase2_cine422_20210810"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
LOADER_ROOT = ROOT / "prism-loader"
MODS_ROOT = ROOT / "prism-mods" / "mods"
RESEARCH_ROOT = ROOT / "prism-research"
MOD_LD = PORT / "stage" / "mlv2" / "mod_v2.ld"

sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

# Physically scanned ILCE-6600 FW 1.10 build 38114_05.2021081001 constants
ORIL_DATA_VA = 0x6450E500
ORIL_DATA_SZ = 0x000D103C
AVC_ROW_BASE_PA = 0x03E51108
CH_4K_BASE_PA = 0x03E55AA8
CH_HD_BASE_PA = 0x03E55C38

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

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|__aeabi_.*div.*)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
                    if rel["r_info_type"] in STRICT_BAD_RELOC_TYPES:
                        bad.append((sec.name, hex(rel["r_offset"]), rel["r_info_type"]))
        assert not bad, f"Forbidden PIC relocations in {obj_path.name}: {bad}"


def audit_mod_elf(elf_path: Path) -> dict[str, Any]:
    bad_helpers = []
    neon_hits = []
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        if symtab:
            for s in symtab.iter_symbols():
                if s.name and BAD_HELPER_RE.match(s.name):
                    bad_helpers.append(s.name if s["st_shndx"] == "SHN_UNDEF" else f"defined:{s.name}")
        md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        for sec in elf.iter_sections():
            if not (sec["sh_flags"] & 0x4):
                continue
            data = sec.data()
            base = sec["sh_addr"]
            items = []
            if symtab:
                for s in symtab.iter_symbols():
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0:
                        va = s["st_value"] & ~1
                        if base <= va < base + len(data):
                            items.append((va, s["st_size"], s["st_value"] & 1))
            if items:
                for va, sz, is_t in sorted(items):
                    md = md_t if is_t else md_a
                    for ins in md.disasm(data[va - base : va - base + sz], va):
                        if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                            neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
            else:
                for ins in md_t.disasm(data, base):
                    if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                        neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    assert not bad_helpers, f"Bad runtime helpers in {elf_path.name}: {bad_helpers}"
    assert not neon_hits, f"NEON hits in {elf_path.name}: {neon_hits[:10]}"
    return {"elf": elf_path.name, "bad_helpers": bad_helpers, "neon_hits": len(neon_hits)}


def pin_launcher_lf(raw_text: str, digest: str) -> bytes:
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert text.startswith("#!/bin/sh\n")
    assert not re.search(r"^set -- ", text, re.M)
    head, sep, body = text.partition("\nset -eu\n")
    assert sep
    return f"{head}\nset -- {digest}{sep}{body}".encode("ascii")


def c_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return f"static const unsigned char {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    # 1. Stage cine422_a6600_20210810.c from clean upstream prism-mods
    src_txt = (MODS_ROOT / "cine422" / "cine422.c").read_text(encoding="utf-8")
    old_block = (
        "#elif defined(TARGET_A6100)\n"
        "#define ORIL_DATA_VA_EXP    0x644F1000u /* ILCE-6100 1.00 av-cam.bin 58b2118d... */\n"
        "#define ORIL_DATA_SZ_EXP    0x000D0798u\n"
        "#define CINE_NO_NR          1\n"
        "#define CINE_NO_HD1080      1\n"
        "#ifndef CINE_ROW_BASE_PA\n"
        "#define CINE_ROW_BASE_PA    0x03E36C50u /* config_start_param_avc row 0 */\n"
        "#endif\n"
        "#define CINE_ROW_STRIDE     0x64u\n"
        "#define CINE_CH_4K_BASE_PA  0x03E3B5F0u /* 4K create_ch rows 0..5, stride 0x28 */\n"
        "#define CINE_CH_HD_BASE_PA  0x03E3B780u /* HD create_ch rows 10..14, stride 0x28 */"
    )
    new_block = (
        "#elif defined(TARGET_A6100)\n"
        f"#define ORIL_DATA_VA_EXP    {ORIL_DATA_VA:#x}u /* ILCE-6600 1.10 38114_05.2021081001 */\n"
        f"#define ORIL_DATA_SZ_EXP    {ORIL_DATA_SZ:#x}u\n"
        "#define CINE_NO_NR          1\n"
        "#define CINE_NO_HD1080      1\n"
        "#ifndef CINE_ROW_BASE_PA\n"
        f"#define CINE_ROW_BASE_PA    {AVC_ROW_BASE_PA:#x}u /* ILCE-6600 2021081001 config_start_param_avc row 0 */\n"
        "#endif\n"
        "#define CINE_ROW_STRIDE     0x64u\n"
        f"#define CINE_CH_4K_BASE_PA  {CH_4K_BASE_PA:#x}u /* ILCE-6600 2021081001 4K create_ch rows 0..5 */\n"
        f"#define CINE_CH_HD_BASE_PA  {CH_HD_BASE_PA:#x}u /* ILCE-6600 2021081001 HD create_ch rows 10..14 */"
    )
    assert old_block in src_txt, "Upstream cine422.c TARGET_A6100 anchor missing"
    patched_txt = src_txt.replace(old_block, new_block, 1)

    # Strict native/hardware-proven modes ONLY:
    #   mode 0 = Stock 420      (DEFAULT: Sony stock 8-bit 4:2:0)
    #   mode 1 = 4K 10b 420     (High 10 L5.1, PredMode=1, EbcMode=(4,6), <= 240M)
    #   mode 2 = 4K 10b 422 I   (High 4:2:2 L5.1 10b All-Intra, PredMode=0, EbcMode=(6,6), 100M)
    #   mode 3 = 4K 10b 422 Z90 (High 4:2:2 L5.1 10b inter-frame, PredMode=3, EbcMode=(4,6), <= 240M)
    old_apply = (
        "#elif defined(CINE_NO_HD1080)\n"
        "    int want_hd_10b = (on && mode < 3u);\n"
        "    int k4_all_i = (on && mode == 1u);\n"
        "    int k4_no_b = (on && (mode == 0u || mode == 2u));\n"
        "    uint8_t use_tier = !on ? 0u\n"
        "                     : (mode == 1u || mode == 2u) ? 0u\n"
        "                     : (tier < 4u ? tier : 0u);\n"
        "    uint8_t use_gop = on ? (gop < 3u ? gop : 0u) : 2u;\n"
        "    const uint8_t *prof_4k = (!on || mode >= 3u) ? PROF_4K_STK\n"
        "                           : (mode == 0u)        ? PROF_4K_10B_420\n"
        "                           : (mode == 1u)        ? PROF_4K_10B_422_I\n"
        "                                                 : PROF_4K_8B_422;\n"
        "    const uint8_t *ch_4k   = (!on || mode >= 3u) ? CH_STK\n"
        "                           : (mode == 0u)        ? CH_4K_10B_420\n"
        "                           : (mode == 1u)        ? CH_4K_10B_422_I\n"
        "                                                 : CH_4K_8B_422;"
    )
    new_apply = (
        "#elif defined(CINE_NO_HD1080)\n"
        "    static const uint8_t PROF_4K_TBL[4][6] = {\n"
        "        {0x64u, 0x33u, 0x01u, 0x00u, 0x05u, 0x07u}, /* 0: Stock 420 (default) */\n"
        "        {0x6Eu, 0x33u, 0x01u, 0x01u, 0x04u, 0x06u}, /* 1: 4K 10b 420 */\n"
        "        {0x7Au, 0x33u, 0x02u, 0x01u, 0x06u, 0x06u}, /* 2: 4K 10b 422 I */\n"
        "        {0x7Au, 0x33u, 0x02u, 0x01u, 0x04u, 0x06u}, /* 3: 4K 10b 422 Z90 (inter-frame) */\n"
        "    };\n"
        "    static const uint8_t CH_4K_TBL[4][6] = {\n"
        "        {0x00u, 0x01u, 0x01u, 0x03u, 0x05u, 0x07u}, /* 0: Stock 420 (default) */\n"
        "        {0x01u, 0x01u, 0x01u, 0x01u, 0x04u, 0x06u}, /* 1: 4K 10b 420 */\n"
        "        {0x01u, 0x02u, 0x01u, 0x00u, 0x06u, 0x06u}, /* 2: 4K 10b 422 I */\n"
        "        {0x01u, 0x02u, 0x01u, 0x03u, 0x04u, 0x06u}, /* 3: 4K 10b 422 Z90 (inter-frame) */\n"
        "    };\n"
        "    int want_hd_10b = (on && mode >= 1u && mode <= 3u);\n"
        "    int k4_all_i = (on && mode == 2u);\n"
        "    int k4_no_b = (on && mode == 1u);\n"
        "    uint8_t use_tier = !on ? 0u\n"
        "                     : (mode == 2u) ? 0u\n"
        "                     : (tier < 4u ? tier : 0u);\n"
        "    uint8_t use_gop = on ? (gop < 3u ? gop : 2u) : 2u;\n"
        "    uint8_t midx = (!on || mode >= 4u) ? 0u : mode;\n"
        "    const uint8_t *prof_4k = PROF_4K_TBL[midx];\n"
        "    const uint8_t *ch_4k   = CH_4K_TBL[midx];"
    )
    assert old_apply in patched_txt, "CINE_NO_HD1080 apply_video anchor missing"
    patched_txt = patched_txt.replace(old_apply, new_apply, 1)

    st_cine = STAGE / "cine422_a6600_20210810.c"
    st_cine.write_text(patched_txt, encoding="utf-8")

    # 2. Compile & audit Cine422_a6600_20210810.mod
    cine_obj = OUT / "cine422.o"
    cine_elf = OUT / "cine422.elf"
    cine_mod = OUT / "Cine422_a6600_20210810.mod"
    run([
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mno-unaligned-access",
        "-mfloat-abi=softfp",
        "-Xclang", "-target-feature", "-Xclang", "+no-movt", "-Os",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
        "-DTARGET_A6100=1",
        "-c", str(st_cine), "-o", str(cine_obj),
    ])
    audit_obj_relocs(cine_obj)
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD), str(cine_obj), "-o", str(cine_elf)])
    mod_elf_audit = audit_mod_elf(cine_elf)

    pack_res = subprocess.run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(cine_elf),
            "--name", "Cine422",
            "--on", "cine_on", "--off", "cine_off",
            "--bss", "128",
            "--submenu-bss-off", "4",
            "--submenu-cfg", "cine_cfg",
            "--submenu-item", "Video Mode:0:Stock 420|4K 10b 420|4K 10b 422 I|4K 10b 422 Z90",
            "--submenu-item", "4K Bitrate:0:Stock 100M|150 Mbps|200 Mbps|240 Mbps",
            "--submenu-item", "GOP:2:Short no-B|Short|Stock",
            "--submenu-item", "Debayer:1:Soft 50%|Stock",
            "--excl-group", "3",
            "--out", str(cine_mod),
        ],
        cwd=LOADER_ROOT, capture_output=True, text=True,
    )
    if pack_res.returncode != 0:
        raise SystemExit(f"pack_mod_v2 failed: {pack_res.stdout}\n{pack_res.stderr}")
    pack_info = json.loads(pack_res.stdout)
    cine_bytes = cine_mod.read_bytes()
    cine_sha = sha256_bytes(cine_bytes)
    cine_info = parse_smod(cine_bytes)
    assert cine_info.name == "Cine422" and cine_info.hook_count == 0 and cine_info.lifecycle

    # 3. Verify pinned Phase-1 loader inputs & package TAR
    verified: dict[str, dict[str, Any]] = {}
    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("Cine422_a6600_20210810.mod", (cine_mod, cine_sha, 0o600))
    ]
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        actual_sha = sha256_bytes(data)
        assert actual_sha == expected_sha, f"SHA-256 mismatch for {name}: {actual_sha} != {expected_sha}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": actual_sha}

    tar_path = OUT / "MLV2_CINE422_A6600_20210810.TAR"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, (src_path, _sha, mode) in all_members:
            data = src_path.read_bytes()
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = buf.getvalue()
    assert len(tar_bytes) < 512 * 1024
    tar_path.write_bytes(tar_bytes)
    tar_sha = sha256_bytes(tar_bytes)
    with tarfile.open(tar_path, "r:") as tf:
        members = tf.getnames()
    assert members == ["guard", "mlv2.req", "core.bin", "Cine422_a6600_20210810.mod"]

    # 4. Stage LF-only launcher + proven BT-compatible ram_kit_a6600_usb.c & compile libJit
    launcher_raw = (MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8")
    launcher_bytes = pin_launcher_lf(launcher_raw, tar_sha)
    staged_launcher = STAGE / "ram_launch_cine422_a6600_20210810_usb.sh"
    staged_launcher.write_bytes(launcher_bytes)
    assert b"\r" not in launcher_bytes

    blobs_h = (
        "/* Generated by build_phase2_cine422_20210810_kit.py for ILCE-6600 38114_05.2021081001. */\n"
        f"/* archive sha256: {tar_sha} */\n"
        f"/* launcher sha256: {sha256_bytes(launcher_bytes)} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes)
    )
    (STAGE / "ram_kit_blobs.h").write_text(blobs_h, encoding="ascii", newline="\n")
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")

    libjit_out = OUT / "libJit_cine422_a6600_20210810.so"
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
        "-o", str(libjit_out),
    ])

    raw_so = libjit_out.read_bytes()
    assert len(raw_so) <= 32 * 1024
    assert tar_sha.encode("ascii") in raw_so

    with libjit_out.open("rb") as f:
        elf = ELFFile(f)
        hdr = elf.header
        assert hdr["e_type"] == "ET_DYN" and hdr["e_machine"] == "EM_ARM"
        assert (hdr["e_flags"] & 0x200) != 0 and (hdr["e_flags"] & 0x400) == 0
        dt_needed = []
        init_tags = {}
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                for t in sec.iter_tags():
                    if t.entry.d_tag == "DT_NEEDED":
                        dt_needed.append(t.needed)
                    elif t.entry.d_tag in ("DT_INIT", "DT_INIT_ARRAY", "DT_INIT_ARRAYSZ"):
                        init_tags[t.entry.d_tag] = hex(t.entry.d_val)
        assert not dt_needed
        assert "DT_INIT_ARRAY" in init_tags or "DT_INIT" in init_tags
        dynsym = elf.get_section_by_name(".dynsym")
        undef = [s.name for s in dynsym.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef
        text = elf.get_section_by_name(".text")
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md_a.skipdata = True
        neon_hits = sum(
            1 for ins in md_a.disasm(text.data(), text["sh_addr"])
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str)
        )
        assert neon_hits == 0

    chunk_bytes = 16000
    chunk_count = (len(tar_bytes) + chunk_bytes - 1) // chunk_bytes
    manifest = {
        "target": "ILCE-6600",
        "fw_build": "38114_05.2021081001",
        "phase": "phase2_cine422_20210810",
        "avcam_constants": {
            "ORIL_DATA_VA": hex(ORIL_DATA_VA),
            "ORIL_DATA_SZ": hex(ORIL_DATA_SZ),
            "CINE_ROW_BASE_PA": hex(AVC_ROW_BASE_PA),
            "CINE_CH_4K_BASE_PA": hex(CH_4K_BASE_PA),
            "CINE_CH_HD_BASE_PA": hex(CH_HD_BASE_PA),
        },
        "mod_elf_audit": mod_elf_audit,
        "pack_info": pack_info,
        "inputs": verified,
        "tar": {
            "path": str(tar_path),
            "bytes": len(tar_bytes),
            "sha256": tar_sha,
            "members": members,
            "chunk_bytes": chunk_bytes,
            "chunk_count": chunk_count,
        },
        "libjit": {
            "path": str(libjit_out),
            "bytes": len(raw_so),
            "sha256": sha256_bytes(raw_so),
            "launcher_bytes": len(launcher_bytes),
            "launcher_sha256": sha256_bytes(launcher_bytes),
            "pinned_tar_sha256_present": True,
            "dt_needed": dt_needed,
            "init_tags": init_tags,
            "undef_dynsyms": undef,
            "neon_hits": neon_hits,
        },
    }
    manifest_path = OUT / "phase2_20210810_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
