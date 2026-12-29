#!/usr/bin/env python3
"""Deep offline audit of ILCE-6600 (FW 1.10) libsencore.so, libJiritsu.so,
and compatibility with Sony-PMCA-RE Senser auth + prism-loader RAM-kit.

100% offline. Never touches USB or camera.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
UNPACKED = ROOT / "firmware" / "unpacked_a6600" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
OUT_JSON = ROOT / "a6600_port" / "audit" / "audit_senser_jiritsu.json"

sys.path.insert(0, str(ROOT / "Sony-PMCA-RE"))
from pmca.usb import constants as pmca_const  # noqa: E402


def find_file(name: str) -> Path | None:
    hits = list(UNPACKED.rglob(name))
    return hits[0] if hits else None


def find_cstring_va(elf_path: Path, target: bytes) -> list[int]:
    data = elf_path.read_bytes()
    out = []
    pos = 0
    while True:
        idx = data.find(target, pos)
        if idx < 0:
            break
        out.append(idx)
        pos = idx + 1
    return out


def audit_libsencore() -> dict:
    p = find_file("libsencore.so")
    assert p is not None, "libsencore.so not found"
    data = p.read_bytes()
    res: dict = {"path": str(p), "size": len(data)}

    # 1. Check whether Sony-PMCA-RE senserKeysSha1 and senserKeysSha256 bytes exist in libsencore.so
    # or ANY binary in firmware!
    sha1_hits = {}
    sha256_hits = {}
    for i, k in enumerate(pmca_const.senserKeysSha1):
        pos = data.find(k)
        sha1_hits[f"sha1_key_{i}"] = {"len": len(k), "in_libsencore": pos >= 0, "off": hex(pos) if pos >= 0 else None}
    for i, k in enumerate(pmca_const.senserKeysSha256):
        pos = data.find(k)
        sha256_hits[f"sha256_key_{i}"] = {"len": len(k), "in_libsencore": pos >= 0, "off": hex(pos) if pos >= 0 else None}
    res["pmca_sha1_keys_in_libsencore"] = sha1_hits
    res["pmca_sha256_keys_in_libsencore"] = sha256_hits

    # Also check reversed/half-key or search whole unpacked firmware for sha256_key_0 (8+ byte prefix)
    if not any(v["in_libsencore"] for v in sha256_hits.values()):
        k0 = pmca_const.senserKeysSha256[0]
        k1 = pmca_const.senserKeysSha1[0]
        fw_hits = []
        for f in UNPACKED.rglob("*"):
            if f.is_file() and f.stat().st_size < 40 * 1024 * 1024:
                try:
                    b = f.read_bytes()
                except OSError:
                    continue
                if k0[:16] in b or k1[:16] in b:
                    fw_hits.append(str(f.relative_to(UNPACKED)))
        res["pmca_key_prefix_hits_anywhere"] = fw_hits

    # 2. Key symbols and strings in libsencore.so
    with p.open("rb") as f:
        elf = ELFFile(f)
        dynsym = elf.get_section_by_name(".dynsym")
        interesting = {}
        if dynsym:
            for s in dynsym.iter_symbols():
                if s.name and any(w in s.name.lower() for w in ("auth", "jiritsu", "adj", "level", "senser", "mode", "code")):
                    interesting[s.name] = hex(s["st_value"])
        res["dynsym_interesting"] = dict(sorted(interesting.items()))

    str_checks = {}
    for s in (b"@JIRITSU_MODE", b"JIRITSU_MODE", b"start_authentication", b"adjCodeLevel",
              b"libJiritsu.so", b"/tmp/jmode", b"/tmp/jiritsu", b"AUTH", b"sha256", b"SHA256"):
        offs = find_cstring_va(p, s)
        str_checks[s.decode("ascii")] = [hex(o) for o in offs[:6]]
    res["strings"] = str_checks

    # Search for JIRITSU / auth-level related strings
    j_strs = sorted({
        x.decode("latin1", "replace")
        for x in re.findall(rb"[A-Za-z0-9_@/\-\.]{4,50}(?:JIRITSU|jiritsu|CodeLevel|codelevel|auth_?lvl|AuthLevel|SEN_AUTH)[A-Za-z0-9_@/\-\.]{0,30}", data)
    })
    res["jiritsu_auth_strings"] = j_strs[:40]
    return res


def audit_libjiritsu() -> dict:
    p = find_file("libJiritsu.so")
    assert p is not None, "libJiritsu.so not found"
    data = p.read_bytes()
    res: dict = {"path": str(p), "size": len(data)}
    md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_t.skipdata = True

    with p.open("rb") as f:
        elf = ELFFile(f)
        dynsym = elf.get_section_by_name(".dynsym")
        syms = {}
        if dynsym:
            for s in dynsym.iter_symbols():
                if s.name and any(k in s.name.lower() for k in ("adj_cmd", "jit", "mount", "file", "dlopen", "stat", "unlink", "rmdir")):
                    syms[s.name] = hex(s["st_value"])
        res["dynsym_interesting"] = dict(sorted(syms.items()))

    # Strings: look for path traversal checks, /tmp/jiritsu, libJit.so, /tmp/jmode, MD5/sig/check
    interesting_strs = {}
    for s in (b"/tmp/jiritsu", b"/tmp/jmode", b"libJit.so", b"..", b"dlopen", b"md5", b"MD5", b"sha", b"sign", b"size", b"max"):
        offs = find_cstring_va(p, s)
        if offs:
            interesting_strs[s.decode("ascii")] = [hex(o) for o in offs[:6]]
    res["strings"] = interesting_strs

    all_paths = sorted({
        x.decode("latin1", "replace")
        for x in re.findall(rb"/[a-zA-Z0-9_./-]{3,60}", data)
    })
    res["path_strings"] = all_paths

    # Disassemble key functions in Thumb mode
    key_funcs = {
        "jit_thread_0x74a8": (0x74A8, 0x130),
        "tbb_dispatch_0x70b0": (0x70B0, 0x60),
        "adj_cmd_set_file2_0x5b18": (0x5B18, 0x2F0),
    }
    # Also try locating mount / set_file_path / get_file2 / file_delete2 from dynsym
    for sname, sval_hex in res["dynsym_interesting"].items():
        if any(k in sname for k in ("mount", "set_file_path", "get_file2", "file_delete2", "set_file2", "jit_thread")):
            va = int(sval_hex, 16) & ~1
            if 0 < va < len(data):
                key_funcs[f"sym_{sname}_{va:#x}"] = (va, 0x180)

    disasms = {}
    for label, (off, span) in key_funcs.items():
        chunk = data[off : off + span]
        disasms[label] = [f"{i.address:#x}: {i.bytes.hex():<10} {i.mnemonic} {i.op_str}" for i in md_t.disasm(chunk, off)]
    res["disasms"] = disasms

    # Decode tbb table at 0x70c2 if present
    tbb_off = 0x70C2
    tbb_bytes = data[tbb_off : tbb_off + 0x28]
    res["tbb_0x70c2_hex"] = tbb_bytes.hex()
    return res


def main() -> None:
    report = {
        "libsencore": audit_libsencore(),
        "libJiritsu": audit_libjiritsu(),
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"WROTE {OUT_JSON}")
    print("\n=== LIBSENCORE ===")
    sc = report["libsencore"]
    print("path:", sc["path"], "size:", sc["size"])
    print("pmca_sha1_keys_in_libsencore:", sc["pmca_sha1_keys_in_libsencore"])
    print("pmca_sha256_keys_in_libsencore:", sc["pmca_sha256_keys_in_libsencore"])
    print("pmca_key_prefix_hits_anywhere:", sc.get("pmca_key_prefix_hits_anywhere"))
    print("strings:", sc["strings"])
    print("jiritsu_auth_strings:", sc["jiritsu_auth_strings"])
    print("dynsym_interesting (auth/jiritsu/level):", {k: v for k, v in sc["dynsym_interesting"].items() if any(w in k.lower() for w in ("auth", "jiritsu", "level", "adj"))})
    print("\n=== LIBJIRITSU ===")
    jr = report["libJiritsu"]
    print("path:", jr["path"], "size:", jr["size"])
    print("strings:", jr["strings"])
    print("path_strings:", jr["path_strings"][:30])
    print("dynsym_interesting:", jr["dynsym_interesting"])


if __name__ == "__main__":
    main()
