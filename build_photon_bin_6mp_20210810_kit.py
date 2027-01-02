#!/usr/bin/env python3
"""Offline builder for Sony ILCE-6600 (38114_05.2021081001) PhotonBin 6MP (SMOD v2 + TGT1 + SMNU).

Stages prism-mods/mods/photon_bin_6mp/ under a6600_port/stage/photon_bin_6mp_20210810/
(never mutating upstream prism-mods/).

Safety additions over upstream:
  * TGT1 ORIL lock (oril_b8 / oril_bc) so the loader refuses mismatched sub-builds.
  * Runtime ORIL header check inside pb_apply_option3() before any /dev/mem patch write.
  * --scan-report <path> overrides ORIL, Mconv, 1H2H, and MakeRawInfoArea offsets automatically.

Builds:
  a6600_port/build/photon_bin_6mp_20210810/PhotonBin6MP_a6600_20210810.mod
  a6600_port/build/photon_bin_6mp_20210810/MLV2_PHOTONBIN_A6600_20210810.TAR
  a6600_port/build/photon_bin_6mp_20210810/libJit_photonbin_a6600_20210810.so
  a6600_port/build/photon_bin_6mp_20210810/photon_bin_6mp_20210810_manifest.json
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
STAGE = PORT / "stage" / "photon_bin_6mp_20210810"
OUT = PORT / "build" / "photon_bin_6mp_20210810"
ZIG = ROOT / "tools" / "zig" / "zig.exe"
SRC_PB = ROOT / "prism-mods" / "mods" / "photon_bin_6mp"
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
DEFAULT_MAIN_MCONV = 0x0379412A
DEFAULT_ZAF_MCONV = 0x037941E0
DEFAULT_1H2H_SIL = 0x038F3C3C
DEFAULT_1H2H_BULB = 0x038F3C4A
DEFAULT_MAKE_RAW = 0x00DF1D20
ORIG_MAKE_RAW_HEX = "2de9f04f85b002af04460e46"

STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38, 43, 44, 47, 48}
NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(__aeabi_.*div.*|memcpy|memset|memmove|memcmp|strlen|strcmp)$")

TRAMP_S = r'''.syntax unified
.thumb
.section .text

.balign 4
.global pb_orig_make_raw_info_area
.hidden pb_orig_make_raw_info_area
.thumb_func
pb_orig_make_raw_info_area:
    push.w {r4, r5, r6, r7, r8, r9, r10, r11, lr}
    sub sp, #0x14
    add r7, sp, #8
    mov r4, r0
    mov r6, r1
    ldr.w pc, [pc, #0]
.global pb_resume_make_raw_word
.hidden pb_resume_make_raw_word
pb_resume_make_raw_word:
    .word 0

.section .note.GNU-stack,"",%progbits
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


def stage_sources(
    oril_va: int, oril_sz: int, main_mc: int, zaf_mc: int, h2h_sil: int, h2h_bulb: int
) -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_txt = (SRC_PB / "photon_bin_6mp.c").read_text(encoding="utf-8")
    old_block = (
        "#if defined(TARGET_A6100) || defined(TARGET_ILCE6100)\n"
        "/* ILCE-6100 1.00 av-cam.bin (ORIL_BASE 0x635C6000 -> LIRO PA = VA - 0x60000000) */\n"
        "#define PA_MAIN_MCONV       0x0379EC9Au\n"
        "#define PA_ZAF_MCONV        0x0379ED50u\n"
        "#define PA_1H2H_SILENT      0x038EA8FCu\n"
        "#define PA_1H2H_BULB        0x038EA90Au"
    )
    new_block = (
        "#if defined(TARGET_A6600)\n"
        f"#define PB_ORIL_PA          0x035C6000u\n"
        f"#define PB_ORIL_DATA_VA_EXP {oril_va:#x}u\n"
        f"#define PB_ORIL_DATA_SZ_EXP {oril_sz:#x}u\n"
        f"#define PA_MAIN_MCONV       {main_mc:#x}u\n"
        f"#define PA_ZAF_MCONV        {zaf_mc:#x}u\n"
        f"#define PA_1H2H_SILENT      {h2h_sil:#x}u\n"
        f"#define PA_1H2H_BULB        {h2h_bulb:#x}u\n"
        "#elif defined(TARGET_A6100) || defined(TARGET_ILCE6100)\n"
        "/* ILCE-6100 1.00 av-cam.bin (ORIL_BASE 0x635C6000 -> LIRO PA = VA - 0x60000000) */\n"
        "#define PA_MAIN_MCONV       0x0379EC9Au\n"
        "#define PA_ZAF_MCONV        0x0379ED50u\n"
        "#define PA_1H2H_SILENT      0x038EA8FCu\n"
        "#define PA_1H2H_BULB        0x038EA90Au"
    )
    assert old_block in c_txt, "Missing TARGET_A6100 block in photon_bin_6mp.c"
    c_txt = c_txt.replace(old_block, new_block, 1)

    # Inject fail-closed runtime ORIL check inside pb_apply_option3()
    oril_anchor = (
        "    if (fd >= 0) {\n"
        "        c_mc_main = apply_mconv_site(fd, PA_MAIN_MCONV, mconv_mode);"
    )
    oril_check = (
        "    if (fd >= 0) {\n"
        "#ifdef TARGET_A6600\n"
        "        long opage = sc6(192 /* mmap2 */, 0, 4096, 1 /* PROT_READ */,\n"
        "                         1 /* MAP_SHARED */, fd, (long)(PB_ORIL_PA >> 12));\n"
        "        int oril_ok = 0;\n"
        "        if (!(opage < 0 && opage > -4096)) {\n"
        "            volatile uint32_t *op = (volatile uint32_t *)(uintptr_t)opage;\n"
        "            if (op[0xB8u / 4u] == PB_ORIL_DATA_VA_EXP && op[0xBCu / 4u] == PB_ORIL_DATA_SZ_EXP)\n"
        "                oril_ok = 1;\n"
        "            sc3(91 /* munmap */, opage, 4096, 0);\n"
        "        }\n"
        "        if (!oril_ok) {\n"
        "            c_mc_main = c_mc_zaf = c_sil = c_bulb = 'O';\n"
        "        } else {\n"
        "#endif\n"
        "        c_mc_main = apply_mconv_site(fd, PA_MAIN_MCONV, mconv_mode);"
    )
    oril_end_anchor = (
        "        c_bulb    = apply_u16_site(fd, PA_1H2H_BULB,   0xe019u, 0xbf00u, patch_1h2h);\n"
        "        sc3(6 /* close */, fd, 0, 0);"
    )
    oril_end_new = (
        "        c_bulb    = apply_u16_site(fd, PA_1H2H_BULB,   0xe019u, 0xbf00u, patch_1h2h);\n"
        "#ifdef TARGET_A6600\n"
        "        }\n"
        "#endif\n"
        "        sc3(6 /* close */, fd, 0, 0);"
    )
    assert oril_anchor in c_txt and oril_end_anchor in c_txt, "Missing pb_apply_option3 anchors"
    c_txt = c_txt.replace(oril_anchor, oril_check, 1).replace(oril_end_anchor, oril_end_new, 1)

    (STAGE / "photon_bin_6mp.c").write_text(c_txt, encoding="utf-8", newline="\n")
    (STAGE / "photon_bin_6mp_trampoline.S").write_text(TRAMP_S, encoding="ascii", newline="\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build PhotonBin6MP_a6600_20210810.mod")
    ap.add_argument("--scan-report", type=Path, help="Optional super_scan_report.txt path")
    ap.add_argument("--check", action="store_true", help="Verify built artifacts match manifest SHA-256")
    args = ap.parse_args()

    if args.check:
        mf = json.loads((OUT / "photon_bin_6mp_20210810_manifest.json").read_text(encoding="utf-8"))
        for key in ("mod", "archive", "libjit"):
            p = Path(mf[key]["path"])
            assert sha256_bytes(p.read_bytes()) == mf[key]["sha256"], f"SHA mismatch on {key}"
        print("PHOTON_BIN_6MP CHECK PASS.")
        return 0

    kv = parse_scan_report(args.scan_report)
    oril_va = int(kv.get("ORIL_DATA_VA", hex(DEFAULT_ORIL_VA)), 0)
    oril_sz = int(kv.get("ORIL_DATA_SZ", hex(DEFAULT_ORIL_SZ)), 0)
    main_mc = int(kv.get("PB_MAIN_MCONV_PA", hex(DEFAULT_MAIN_MCONV)), 0)
    zaf_mc = int(kv.get("PB_ZAF_MCONV_PA", hex(DEFAULT_ZAF_MCONV)), 0)
    h2h_sil = int(kv.get("PB_1H2H_SILENT_PA", hex(DEFAULT_1H2H_SIL)), 0)
    h2h_bulb = int(kv.get("PB_1H2H_BULB_PA", hex(DEFAULT_1H2H_BULB)), 0)
    make_raw = int(kv.get("PB_MAKE_RAW_OFF", hex(DEFAULT_MAKE_RAW)), 0)

    stage_sources(oril_va, oril_sz, main_mc, zaf_mc, h2h_sil, h2h_bulb)

    common = [
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Os", "-g0", "-fno-jump-tables",
        "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-stack-protector", "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-Wall", "-Wextra", "-Werror", "-fpie", "-fvisibility=hidden",
        "-DTARGET_A6600=1",
    ]
    run([*common, "-c", str(STAGE / "photon_bin_6mp.c"), "-o", str(OUT / "pb.o")])
    run([*common, "-c", str(STAGE / "photon_bin_6mp_trampoline.S"), "-o", str(OUT / "pb_tramp.o")])
    audit_obj_relocs(OUT / "pb.o")
    audit_obj_relocs(OUT / "pb_tramp.o")

    elf_out = OUT / "photon_bin_6mp.elf"
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(MOD_LD),
         str(OUT / "pb.o"), str(OUT / "pb_tramp.o"), "-o", str(elf_out)])
    elf_audit = audit_elf(elf_out)

    targets_spec = {
        "targets": [
            {
                "oril_b8": oril_va,
                "oril_bc": oril_sz,
                "hooks": [
                    {
                        "lib": "libObj.so",
                        "offset": make_raw,
                        "orig_hex": ORIG_MAKE_RAW_HEX,
                        "handler_sym": "pb_hook_make_raw_info_area",
                    }
                ],
                "word_patches": [
                    {"symbol": "pb_resume_make_raw_word", "lib": "libObj.so", "value": make_raw + 13}
                ],
            }
        ]
    }
    tgt_json = STAGE / "targets_a6600.json"
    tgt_json.write_text(json.dumps(targets_spec, indent=2) + "\n", encoding="utf-8")

    mod_out = OUT / "PhotonBin6MP_a6600_20210810.mod"
    pack_res = run(
        [
            sys.executable, "-m", "tools.research.pack_mod_v2",
            "--elf", str(elf_out),
            "--name", "PhotonBin 6MP",
            "--on", "pb_on", "--off", "pb_off",
            "--bss", "126976",
            "--submenu-bss-off", "4",
            "--submenu-cfg", "pb_cfg",
            "--targets-json", str(tgt_json),
            "--submenu-item", "Binning Mode:0:4x4->2x2 Bayer|2x2 Mono Quad|Sensor Only",
            "--submenu-item", "Photon Gain:0:+2 EV Sum (4x)|+1 EV Mid (2x)|+0 EV Avg (1x)",
            "--submenu-item", "Spatial Kernel:0:[1,2,1] Phase|2x2 Box Sum",
            "--submenu-item", "ARW Output:0:16-bit Uncomp|14-bit Uncomp|14-bit cRAW",
            "--submenu-item", "FD Conv Gain:0:Force HCG|Stock Auto|Force LCG",
            "--submenu-item", "14b 1H2H Read:0:Bulb + Silent|Stock Gate",
            "--excl-group", "1",
            "--out", str(mod_out),
        ],
        cwd=LOADER_ROOT,
    )
    pack_info = json.loads(pack_res.stdout)
    mod_bytes = mod_out.read_bytes()
    mod_sha = sha256_bytes(mod_bytes)
    smod_info = parse_smod(mod_bytes)
    assert smod_info.name == "PhotonBin 6MP" and smod_info.lifecycle
    assert pack_info.get("submenu_items") == 6

    all_members = list(PINNED_LOADER_INPUTS.items()) + [
        ("PhotonBin6MP_a6600_20210810.mod", (mod_out, mod_sha, 0o600)),
    ]
    verified: dict[str, Any] = {}
    for name, (path, expected_sha, _mode) in all_members:
        data = path.read_bytes()
        assert sha256_bytes(data) == expected_sha, f"SHA mismatch for {name}"
        verified[name] = {"path": str(path), "bytes": len(data), "sha256": expected_sha}

    tar_path = OUT / "MLV2_PHOTONBIN_A6600_20210810.TAR"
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
        f"/* Generated by build_photon_bin_6mp_20210810_kit.py */\n/* archive sha256: {tar_sha} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes),
        encoding="ascii", newline="\n",
    )
    shutil.copy2(STAGE_P1 / "ram_kit_a6600_usb.c", STAGE / "ram_kit_a6600_usb.c")
    libjit_so = OUT / "libJit_photonbin_a6600_20210810.so"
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
        "sites": {
            "main_mconv_pa": hex(main_mc),
            "zaf_mconv_pa": hex(zaf_mc),
            "h2h_silent_pa": hex(h2h_sil),
            "h2h_bulb_pa": hex(h2h_bulb),
            "make_raw_off": hex(make_raw),
        },
        "scan_report_used": str(args.scan_report) if args.scan_report else None,
        "status": "READY_FOR_SCAN_UPDATE" if not args.scan_report else "SCAN_VERIFIED_BUILD",
        "mod": {
            "path": str(mod_out), "bytes": len(mod_bytes), "sha256": mod_sha,
            "code_bytes": pack_info["code_bytes"], "bss_bytes": 126976,
            "submenu_items": pack_info.get("submenu_items"),
            "audit": elf_audit,
        },
        "archive": {"path": str(tar_path), "bytes": len(tar_bytes), "sha256": tar_sha, "members": verified},
        "libjit": {"path": str(libjit_so), "bytes": len(libjit_bytes), "sha256": sha256_bytes(libjit_bytes)},
    }
    (OUT / "photon_bin_6mp_20210810_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
