#!/usr/bin/env python3
"""Offline builder for the Sony ILCE-6600 (FW 1.10) Phase-2 Cine422-only RAM-only kit.

Reuses the EXACT physically proven Phase-1 loader binaries:
  - guard          (a6600_port/build/phase1_smoke/guard, sha256 a915cf10...)
  - mlv2.req       (a6600_port/build/mlv2/mlv2.req, sha256 49f4c232...)
  - core.bin       (a6600_port/build/mlv2/core.bin, sha256 52069f64...)
  - ram_kit_a6600_usb.c (Bluetooth-compatible /tmp_bt rw-tmpfs reuse, physically proven in Phase-1 Run 3!)
Packages ONLY Cine422_a6600.mod (single-mod isolation: no BitrateBoost, no OpenGate4K).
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

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE_P1 = PORT / "stage" / "phase1_smoke"
STAGE = PORT / "stage" / "phase2_cine422"
OUT = PORT / "build" / "phase2_cine422"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
RESEARCH_ROOT = ROOT / "prism-research"

sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

PINNED_INPUTS = {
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
    "Cine422_a6600.mod": (
        PORT / "build" / "cine422" / "Cine422_a6600.mod",
        "806c874d1f507db0fcd43ce2de1b0875754b22846a9965dbeaf1f11f83a60e8a",
        0o600,
    ),
}

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(cmd: list[str]) -> None:
    res = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if res.returncode != 0:
        print("CMD FAILED:", " ".join(str(c) for c in cmd), file=sys.stderr)
        if res.stdout:
            print("STDOUT:\n" + res.stdout, file=sys.stderr)
        if res.stderr:
            print("STDERR:\n" + res.stderr, file=sys.stderr)
        raise SystemExit(res.returncode)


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

    # 1. Verify pinned SHA-256 of every input
    verified: dict[str, dict[str, Any]] = {}
    for name, (path, expected_sha, _mode) in PINNED_INPUTS.items():
        assert path.exists(), f"Missing input: {path}"
        data = path.read_bytes()
        actual_sha = sha256_bytes(data)
        assert actual_sha == expected_sha, f"SHA-256 mismatch for {name}: got {actual_sha}, expected {expected_sha}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": actual_sha}

    # Sanity-check Cine422_a6600.mod via parse_smod
    cine_info = parse_smod(PINNED_INPUTS["Cine422_a6600.mod"][0].read_bytes())
    assert cine_info.name == "Cine422" and cine_info.hook_count == 0 and cine_info.lifecycle, f"Unexpected Cine422 smod: {cine_info}"

    # 2. Package MLV2_CINE422_A6600.TAR (POSIX ustar, flat names, uid/gid 0)
    tar_path = OUT / "MLV2_CINE422_A6600.TAR"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, (src_path, _sha, mode) in PINNED_INPUTS.items():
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
    assert len(tar_bytes) < 512 * 1024, f"Unexpectedly large tar: {len(tar_bytes)} B"
    tar_path.write_bytes(tar_bytes)
    tar_sha = sha256_bytes(tar_bytes)

    with tarfile.open(tar_path, "r:") as tf:
        members = tf.getnames()
    assert members == ["guard", "mlv2.req", "core.bin", "Cine422_a6600.mod"], f"Bad tar members: {members}"

    # 3. Stage LF-only launcher + exact proven Bluetooth-compatible ram_kit_a6600_usb.c
    launcher_raw = (MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8")
    launcher_bytes = pin_launcher_lf(launcher_raw, tar_sha)
    staged_launcher = STAGE / "ram_launch_cine422_a6600_usb.sh"
    staged_launcher.write_bytes(launcher_bytes)
    assert b"\r" not in launcher_bytes

    blobs_h = (
        "/* Generated by build_phase2_cine422_kit.py for ILCE-6600 Cine422 Phase-2 kit. */\n"
        f"/* archive sha256: {tar_sha} */\n"
        f"/* launcher sha256: {sha256_bytes(launcher_bytes)} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes)
    )
    (STAGE / "ram_kit_blobs.h").write_text(blobs_h, encoding="ascii", newline="\n")

    ram_kit_src = STAGE_P1 / "ram_kit_a6600_usb.c"
    assert ram_kit_src.exists(), "Missing proven Phase-1 ram_kit_a6600_usb.c"
    shutil.copy2(ram_kit_src, STAGE / "ram_kit_a6600_usb.c")

    # 4. Compile libJit_cine422_a6600.so
    libjit_out = OUT / "libJit_cine422_a6600.so"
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

    raw = libjit_out.read_bytes()
    assert len(raw) <= 32 * 1024, f"libJit too large: {len(raw)} B"
    assert tar_sha.encode("ascii") in raw, "Pinned TAR SHA-256 missing in libJit_cine422_a6600.so"

    # 5. Audit ELF headers + NEON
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
        assert not dt_needed, f"Unexpected DT_NEEDED: {dt_needed}"
        assert "DT_INIT_ARRAY" in init_tags or "DT_INIT" in init_tags
        dynsym = elf.get_section_by_name(".dynsym")
        undef = [s.name for s in dynsym.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef, f"Undefined dynsyms: {undef}"
        text = elf.get_section_by_name(".text")
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md_a.skipdata = True
        neon_hits = sum(
            1 for ins in md_a.disasm(text.data(), text["sh_addr"])
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str)
        )
        assert neon_hits == 0, f"NEON hits in libJit: {neon_hits}"

    chunk_bytes = 16000
    chunk_count = (len(tar_bytes) + chunk_bytes - 1) // chunk_bytes
    manifest = {
        "target": "ILCE-6600",
        "phase": "phase2_cine422_only",
        "inputs": verified,
        "cine422_smod": {
            "name": cine_info.name,
            "version": cine_info.version,
            "flags": cine_info.flags,
            "hook_count": cine_info.hook_count,
            "code_size": cine_info.code_size,
            "bss_size": cine_info.bss_size,
        },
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
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "launcher_bytes": len(launcher_bytes),
            "launcher_sha256": sha256_bytes(launcher_bytes),
            "pinned_tar_sha256_present": True,
            "dt_needed": dt_needed,
            "init_tags": init_tags,
            "undef_dynsyms": undef,
            "neon_hits": neon_hits,
        },
    }
    manifest_path = OUT / "phase2_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    print(f"PHASE2_CINE422_BUILD_OK -> {manifest_path}")


if __name__ == "__main__":
    main()
