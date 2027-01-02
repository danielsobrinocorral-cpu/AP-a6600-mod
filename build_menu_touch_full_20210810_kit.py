#!/usr/bin/env python3
"""Offline builder for Sony ILCE-6600 (38114_05.2021081001) MenuTouchFull (SMOD v2 + TGT1).

Stages prism-mods/mods/menu_touch_full/ under a6600_port/stage/menu_touch_full_20210810/
(never mutating upstream prism-mods/).

Single-target MT_UNIVERSAL=1 build locked to ILCE-6600 ORIL header (override via --scan-report):
  * libObj.so +0x005f22b0 (rel, 12B: 2de9f04788b04ff014080122, resume +13)
  * libObj.so +0x005f23bc (prs, 12B: 2de9f04788b04ff014090122, resume +13)
  * off_op_new = 0x000fda9c (verified from libObj.so .rel.plt -> _Znwj; NOT +0x568 guess!)
  * viewUnified2.so vt_menu_tab=0x93e770, vt_view_setting=0x8e7598, popup_apply=0x2122a5 (verified!)
  * CautionConfig.so .dynsym-verified node helpers (vt_setting_node=0xaf48d8)

Builds:
  a6600_port/build/menu_touch_full_20210810/MenuTouchFull_a6600_20210810.mod
  a6600_port/build/menu_touch_full_20210810/MLV2_MTF_A6600_20210810.TAR
  a6600_port/build/menu_touch_full_20210810/libJit_mtf_a6600_20210810.so
  a6600_port/build/menu_touch_full_20210810/menu_touch_full_20210810_manifest.json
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
STAGE = PORT / "stage" / "menu_touch_full_20210810"
OUT = PORT / "build" / "menu_touch_full_20210810"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
SRC_MTF = ROOT / "prism-mods" / "mods" / "menu_touch_full"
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
        "52069f645c6ea38be406b25e1a4a6459378a11aee42bdbda39011e137f72971c",
        0o600,
    ),
}

DEFAULT_ORIL_VA = 0x6450E500
DEFAULT_ORIL_SZ = 0x000D103C
DEFAULT_HOOK_REL = 0x005F22B0
DEFAULT_HOOK_PRS = 0x005F23BC
ORIG_REL_HEX = "2de9f04788b04ff014080122"
ORIG_PRS_HEX = "2de9f04788b04ff014090122"

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38, 43, 44, 47, 48}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(__aeabi_.*div.*|memcpy|memset|memmove|memcmp|strlen|strcmp)$")

A6600_TARGET_DESC_C = r'''    {
        /* ilce_6600 (FW 1.10, ref_20200715 verified; hook/ORIL parameterized by --scan-report) */
        .flags = MT_FLAG_EVMGR_DIRECT,
        .key_enter_lo = 0x0052u, .key_menu_lo = 0x0102u,
        .key_up_lo = 0x0000u, .key_down_lo = 0x0000u, .key_right_lo = 0x0000u, .key_left_lo = 0x0000u,
        .off_sys_get_inst = 0x5f1299u,
        .off_get_pos = 0x5f1581u,
        .off_wgt_lookup = 0x5cad47u,
        .off_wgt_is_hit = 0x5ed5e9u,
        .off_wgt_inh_mode = 0x606d7du,
        .off_view_mgr_slot = 0x142be7cu,
        .off_evmgr_slot = 0x142bd40u,
        .off_op_new = 0x0fda9cu,   /* .rel.plt verified _Znwj ARM PLT stub (even addr!) */
        .off_ev_ctor = 0x8414ddu,
        .off_evmgr_push = 0x842a89u,
        .off_vt_menu_tab = 0x93e770u,
        .off_vt_view_setting = 0x8e7598u,
        .off_menu_binding = 0x5ace01u,
        .off_menu_refresh = 0x5adae1u,
        .off_menu_main_state = 0x5abf05u,
        .off_menu_enter_sel = 0x5ada15u,
        .off_popup_open = 0x5b1531u,
        .off_popup_cancel = 0x5ad21du,
        .off_popup_up = 0x5acd1du,
        .off_popup_down = 0x5acd47u,
        .off_popup_set_row = 0x5b28e1u,
        .off_popup_confirm = 0x5b1d5bu,
        .off_popup_apply = 0x2122a5u,   /* verified view_setting[+0xe4] */
        .off_vt_setting_node = 0xaf48d8u,
        .off_node_sel_index = 0x7d42a7u,
        .off_node_idx_child = 0x7d424bu,
        .off_node_set_sel_idx = 0x7d476bu,
    },
'''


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


def stage_and_patch() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_txt = (SRC_MTF / "menu_touch_full.c").read_text(encoding="utf-8")
    assert "#define MT_TARGET_COUNT 6u" in c_txt
    c_txt = c_txt.replace("#define MT_TARGET_COUNT 6u", "#define MT_TARGET_COUNT 1u", 1)

    start = c_txt.index("static const struct mt_target_desc mt_targets[MT_TARGET_COUNT] = {")
    end_marker = "};\n\n#define MT_TGT"
    if end_marker not in c_txt:
        end_idx = c_txt.index("\n};\n", start) + 3
    else:
        end_idx = c_txt.index(end_marker, start) + 2
    replacement = "static const struct mt_target_desc mt_targets[MT_TARGET_COUNT] = {\n" + A6600_TARGET_DESC_C + "};"
    c_txt = c_txt[:start] + replacement + c_txt[end_idx:]
    (STAGE / "menu_touch_full.c").write_text(c_txt, encoding="utf-8", newline="\n")
    shutil.copy2(SRC_MTF / "menu_touch_full_trampoline.S", STAGE / "menu_touch_full_trampoline.S")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build MenuTouchFull_a6600_20210810.mod")
    ap.add_argument("--scan-report", type=Path, help="Optional super_scan_report.txt path to override ORIL/hooks")
    ap.add_argument("--check", action="store_true", help="Verify built artifacts match manifest SHA-256")
    args = ap.parse_args()

    if args.check:
        mf = json.loads((OUT / "menu_touch_full_20210810_manifest.json").read_text(encoding="utf-8"))
        for key in ("mod", "archive", "libjit"):
            p = Path(mf[key]["path"])
            assert sha256_bytes(p.read_bytes()) == mf[key]["sha256"], f"SHA mismatch on {key}"
        print("MENU_TOUCH_FULL CHECK PASS.")
        return 0

    kv = parse_scan_report(args.scan_report)
    oril_va = int(kv.get("ORIL_DATA_VA", hex(DEFAULT_ORIL_VA)), 0)
    oril_sz = int(kv.get("ORIL_DATA_SZ", hex(DEFAULT_ORIL_SZ)), 0)
    hook_rel = int(kv.get("MTF_HOOK_REL_OFF", hex(DEFAULT_HOOK_REL)), 0)
    hook_prs = int(kv.get("MTF_HOOK_PRS_OFF", hex(DEFAULT_HOOK_PRS)), 0)

    stage_and_patch()

    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Os", "-g0", "-fno-jump-tables",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
        "-DMT_SMOD_V2=1", "-DMT_UNIVERSAL=1", "-DMT_MAX_TABS=7u",
    ]
    run([*common, "-c", str(STAGE / "menu_touch_full.c"), "-o", str(OUT / "mtf.o")])
    run([*common, "-c", str(STAGE / "menu_touch_full_trampoline.S"), "-o", str(OUT / "mtf_tramp.o")])
    audit_obj_relocs(OUT / "mtf.o")
    audit_obj_relocs(OUT / "mtf_tramp.o")

    elf_out = OUT / "menu_touch_full.elf"
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD),
         str(OUT / "mtf.o"), str(OUT / "mtf_tramp.o"), "-o", str(elf_out)])
    elf_audit = audit_elf(elf_out)

    targets_spec = {
        "bss_idx_off": 644,
        "targets": [
            {
                "oril_b8": oril_va,
                "oril_bc": oril_sz,
                "hooks": [
                    {"lib": "libObj.so", "offset": hook_rel, "orig_hex": ORIG_REL_HEX, "handler_sym": "mt_full_release"},
                    {"lib": "libObj.so", "offset": hook_prs, "orig_hex": ORIG_PRS_HEX, "handler_sym": "mt_full_press"},
                ],
                "word_patches": [
                    {"symbol": "mt_base_libobj", "lib": "libObj.so", "value": 0},
                    {"symbol": "mt_base_viewu2", "lib": "viewUnified2.so", "value": 0},
                    {"symbol": "mt_base_caution", "lib": "CautionConfig.so", "value": 0},
                    {"symbol": "mt_resume_rel_word", "lib": "libObj.so", "value": hook_rel + 13},
                    {"symbol": "mt_resume_prs_word", "lib": "libObj.so", "value": hook_prs + 13},
                ],
            }
        ],
    }
    tgt_json = STAGE / "targets_a6600.json"
    tgt_json.write_text(json.dumps(targets_spec, indent=2) + "\n", encoding="utf-8")

    mod_out = OUT / "MenuTouchFull_a6600_20210810.mod"
    pack_res = run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(elf_out),
            "--name", "Menu Touch Full",
            "--on", "mt_life", "--off", "mt_life",
            "--bss", "648",
            "--targets-json", str(tgt_json),
            "--out", str(mod_out),
        ],
        cwd=LOADER_ROOT,
    )
    pack_info = json.loads(pack_res.stdout)
    mod_bytes = mod_out.read_bytes()
    mod_sha = sha256_bytes(mod_bytes)
    smod_info = parse_smod(mod_bytes)
    assert smod_info.name == "Menu Touch Full" and smod_info.lifecycle

    # Bundle standalone TAR + libJit
    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("MenuTouchFull_a6600_20210810.mod", (mod_out, mod_sha, 0o600)),
    ]
    verified: dict[str, Any] = {}
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        assert sha256_bytes(data) == expected_sha, f"SHA mismatch for {name}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": expected_sha}

    tar_path = OUT / "MLV2_MTF_A6600_20210810.TAR"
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
        f"/* Generated by build_menu_touch_full_20210810_kit.py */\n/* archive sha256: {tar_sha} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes),
        encoding="ascii", newline="\n",
    )
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")
    libjit_so = OUT / "libJit_mtf_a6600_20210810.so"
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
        "hooks": {"rel": hex(hook_rel), "prs": hex(hook_prs)},
        "scan_report_used": str(args.scan_report) if args.scan_report else None,
        "status": "READY_FOR_SCAN_UPDATE" if not args.scan_report else "SCAN_VERIFIED_BUILD",
        "mod": {
            "path": str(mod_out), "bytes": len(mod_bytes), "sha256": mod_sha,
            "code_bytes": pack_info["code_bytes"], "bss_bytes": 648,
            "audit": elf_audit,
        },
        "archive": {"path": str(tar_path), "bytes": len(tar_bytes), "sha256": tar_sha, "members": verified},
        "libjit": {"path": str(libjit_so), "bytes": len(libjit_bytes), "sha256": sha256_bytes(libjit_bytes)},
    }
    (OUT / "menu_touch_full_20210810_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
