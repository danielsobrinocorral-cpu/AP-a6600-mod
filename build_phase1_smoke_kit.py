#!/usr/bin/env python3
"""Offline builder for the Sony ILCE-6600 (FW 1.10) Phase-1 harmless RAM-only smoke-test kit.

Builds ONLY (zero video mods, zero camera writes, zero USB contact):
  1. a6600_port/build/phase1_smoke/guard              (stripped static ARM musl guard w/ E0902 utime<=256 fix)
  2. a6600_port/build/phase1_smoke/HelloA6600.mod     (hookless ON/OFF diagnostic mod -> /tmp_bt/mods/hello_a6600.log)
  3. a6600_port/build/phase1_smoke/MLV2_HELLO_A6600.TAR (POSIX ustar: guard, mlv2.req, core.bin, HelloA6600.mod)
  4. a6600_port/build/phase1_smoke/libJit_a6600.so    (reader-free USB-chunk DT_INIT launcher, pins TAR SHA-256)
  5. a6600_port/build/phase1_smoke/phase1_manifest.json

Keeps all upstream repos completely untouched. Uses global Python on PATH + portable Zig 0.17.1.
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
from collections import Counter
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "phase1_smoke"
OUT = PORT / "build" / "phase1_smoke"
BUILD_MLV2 = PORT / "build" / "mlv2"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

MLV2_SRC = ROOT / "prism-loader" / "tools" / "native_camera" / "mlv2"
LOADER_ROOT = ROOT / "prism-loader"
RESEARCH_ROOT = ROOT / "prism-research"

sys.path.insert(0, str(LOADER_ROOT))
sys.path.insert(0, str(RESEARCH_ROOT))
from src.a6400.mod_manager.smod import parse_smod  # noqa: E402

# Verified ILCE-6600 FW 1.10 (8.2.6.0, 38114_02.2020071501) constants (matches build_a6600.py)
REF_VIEW_BASE = 0x155E6000
HOOK_SET_ROOT_OFF = 0x5AD024
HOOK_REFRESH_OFF = 0x5AD450
HOOK_OPEN_ITEM_OFF = 0x5ADA14
RECT_TBL1_OFF = 0x807364
RECT_TBL2_OFF = 0x8073E4

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|__aeabi_.*div.*)$")
STRICT_BAD_RELOC_TYPES = {2, 21, 22, 26, 27, 38}  # ABS32, GLOB_DAT, JUMP_SLOT, GOT32, PLT32, TARGET1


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
        if bad:
            raise SystemExit(f"Forbidden PIC relocations in {obj_path.name}: {bad}")


def audit_neon_and_helpers(elf_path: Path, *, arm_mode: bool = False, check_helpers: bool = True) -> dict[str, Any]:
    bad_helpers: list[str] = []
    neon_hits: list[str] = []
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        if check_helpers and symtab:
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
            if arm_mode:
                md_a.skipdata = True
                for ins in md_a.disasm(data, base):
                    if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                        neon_hits.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
            else:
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
    if check_helpers and bad_helpers:
        raise SystemExit(f"Unexpected helper(s) in {elf_path.name}: {bad_helpers}")
    if neon_hits:
        raise SystemExit(f"NEON instruction(s) in {elf_path.name}: {neon_hits[:10]}")
    return {"elf": elf_path.name, "bad_helpers": bad_helpers, "neon_hits": len(neon_hits)}


def audit_guard_elf(guard_path: Path) -> dict[str, Any]:
    size = guard_path.stat().st_size
    if size > 1024 * 1024:
        raise SystemExit(f"Stripped guard too large: {size} B > 1 MiB")
    with guard_path.open("rb") as f:
        elf = ELFFile(f)
        hdr = elf.header
        assert hdr["e_machine"] == "EM_ARM", f"Bad machine {hdr['e_machine']}"
        assert (hdr["e_flags"] & 0x200) != 0 and (hdr["e_flags"] & 0x400) == 0, f"Expected soft-float ABI, got {hdr['e_flags']:#x}"
        has_interp = any(s["p_type"] == "PT_INTERP" for s in elf.iter_segments())
        assert not has_interp, "guard must be fully static (no PT_INTERP)"

        text = elf.get_section_by_name(".text")
        md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md_a.skipdata = True
        insns = list(md_a.disasm(text.data(), text["sh_addr"]))
        window = []
        high_syscalls = []
        svc_count = 0
        neon_hits = 0
        for ins in insns:
            window.append(ins)
            if len(window) > 10:
                window.pop(0)
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str):
                neon_hits += 1
            if ins.mnemonic == "svc" and ins.op_str in ("#0", "#0x0"):
                svc_count += 1
                found_num = None
                for prev in reversed(window[:-1]):
                    if prev.mnemonic in ("mov", "movw") and prev.op_str.startswith("r7, #"):
                        try:
                            found_num = int(prev.op_str.split("#", 1)[1], 0)
                        except ValueError:
                            pass
                        break
                    if prev.mnemonic in ("bl", "blx", "b"):
                        break
                if found_num is not None and found_num >= 375:
                    high_syscalls.append({"addr": hex(ins.address), "num": found_num})
        assert neon_hits == 0, f"NEON hits in guard: {neon_hits}"
        assert not high_syscalls, f"Post-3.0.27 syscalls in guard: {high_syscalls}"
        return {
            "bytes": size,
            "sha256": sha256_bytes(guard_path.read_bytes()),
            "machine": hdr["e_machine"],
            "e_flags": hex(hdr["e_flags"]),
            "static": True,
            "svc_count": svc_count,
            "high_syscalls_ge_375": high_syscalls,
            "neon_hits": neon_hits,
        }


def build_guard() -> dict[str, Any]:
    g_src = (MLV2_SRC / "mlv2_guard.c").read_text(encoding="utf-8")

    # Enable psm_dig_level_m skip for ILCE-6600 (verified in libdig_level.so: psm_dig_level_main_thread -> 15-char comm)
    skip_anchor = "#if defined(MLV2_TARGET_ILCE7RM4A) && !defined(MLV2_FREEZE_SKIP_COMM)"
    assert skip_anchor in g_src, "mlv2_guard.c skip anchor missing"
    g_src = g_src.replace(
        skip_anchor,
        "#if (defined(MLV2_TARGET_ILCE7RM4A) || defined(MLV2_TARGET_ILCE6600)) && !defined(MLV2_FREEZE_SKIP_COMM)",
        1,
    )

    # Apply exact E0902 fix: allow up to MLV2_FREEZE_SKIP_MAX_UTIME (256 ticks ~2.5s) + diagnostics
    utime_anchor = "    return utime == 0 ? 1 : -1;"
    assert utime_anchor in g_src, "mlv2_guard.c utime anchor missing"
    g_src = g_src.replace(
        "#define MLV2_FREEZE_SKIP_COMM \"psm_dig_level_m\"   /* see kernel_resident() */",
        "#define MLV2_FREEZE_SKIP_COMM \"psm_dig_level_m\"   /* see kernel_resident() */\n"
        "#ifndef MLV2_FREEZE_SKIP_MAX_UTIME\n"
        "#define MLV2_FREEZE_SKIP_MAX_UTIME 256u /* E0902: real bodies accrue a few ticks (~60 ms) */\n"
        "#endif",
        1,
    )
    g_src = g_src.replace(
        utime_anchor,
        "    printf(\"FREEZE_MATCH tid=%s utime=%lu\\n\", tid, utime);\n"
        "    return utime <= MLV2_FREEZE_SKIP_MAX_UTIME ? 1 : -1;",
        1,
    )
    enum_anchor = "        if (kr < 0 || (kr > 0 && skipped)) { closedir(dir); return -96; }"
    assert enum_anchor in g_src, "mlv2_guard.c enum anchor missing"
    g_src = g_src.replace(
        enum_anchor,
        "        if (kr < 0 || (kr > 0 && skipped)) { printf(\"FREEZE_REFUSE tid=%s kr=%d skipped=%u\\n\", e->d_name, kr, skipped); closedir(dir); return -96; }",
        1,
    )

    # Inject ILCE-6600 FW 1.10 (8.2.6.0) viewUnified2.so layout
    target_anchor = "#elif defined(MLV2_TARGET_ILCE7RM4A)"
    assert target_anchor in g_src, "mlv2_guard.c target anchor missing"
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
    g_src = g_src.replace(target_anchor, g_insert + target_anchor, 1)

    staged_c = STAGE / "mlv2_guard.c"
    staged_c.write_text(g_src, encoding="utf-8", newline="\n")

    guard_out = OUT / "guard"
    # Build unstripped too? Keep just stripped guard in build/phase1_smoke, verify syscalls via .text disasm!
    run([
        str(ZIG), "cc",
        "--target=arm-linux-musleabi", "-static", "-O2", "-s",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Wall", "-Wextra", "-Werror",
        "-DMLV2_TARGET_ILCE6600=1",
        str(staged_c), "-o", str(guard_out),
    ])
    return audit_guard_elf(guard_out)


def build_hello_mod() -> dict[str, Any]:
    src = (MLV2_SRC / "hello_mod.c").read_text(encoding="utf-8")
    src = src.replace("/tmp_bt/mods/hello_a7m3.log", "/tmp_bt/mods/hello_a6600.log")
    src = src.replace('"HELLO_A7M3"', '"HELLO_A6600"')
    staged_c = STAGE / "hello_mod.c"
    staged_c.write_text(src, encoding="utf-8", newline="\n")
    shutil.copy2(MLV2_SRC / "mod_v2.ld", STAGE / "mod_v2.ld")

    obj = OUT / "hello_mod.o"
    elf = OUT / "hello_mod.elf"
    mod = OUT / "HelloA6600.mod"

    run([
        str(ZIG), "cc",
        "--target=thumb-linux-gnueabi",
        "-mcpu=cortex_a5+vfp3d16", "-mfloat-abi=softfp",
        "-Xclang", "-target-feature", "-Xclang", "+no-movt",
        "-Os", "-ffreestanding", "-fno-builtin", "-nostdlib",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
        "-fomit-frame-pointer", "-fno-tree-vectorize",
        "-fpie", "-fvisibility=hidden",
        "-Wall", "-Wextra", "-Werror",
        "-c", str(staged_c), "-o", str(obj),
    ])
    audit_obj_relocs(obj)
    run([str(ZIG), "ld.lld", "--build-id=none", "-T", str(STAGE / "mod_v2.ld"), str(obj), "-o", str(elf)])
    audit_neon_and_helpers(elf, arm_mode=False, check_helpers=True)

    run([
        sys.executable, "-m", "tools.research.pack_mod_v2",
        "--elf", str(elf),
        "--name", "Hello A6600",
        "--on", "hello_life",
        "--off", "hello_life",
        "--out", str(mod),
    ], cwd=LOADER_ROOT)

    raw = mod.read_bytes()
    info = parse_smod(raw)
    assert info.hook_count == 0, f"HelloA6600.mod must have 0 hooks, got {info.hook_count}"
    assert not info.has_reloc, "HelloA6600.mod must have no relocs"
    assert info.lifecycle, "HelloA6600.mod must have lifecycle entry"
    return {
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "smod_name": info.name,
        "hook_count": info.hook_count,
        "has_reloc": info.has_reloc,
        "lifecycle": info.lifecycle,
        "code_size": info.code_size,
        "bss_size": info.bss_size,
    }


def build_tar() -> dict[str, Any]:
    tar_path = OUT / "MLV2_HELLO_A6600.TAR"
    members = [
        ("guard", OUT / "guard", 0o700),
        ("mlv2.req", BUILD_MLV2 / "mlv2.req", 0o600),
        ("core.bin", BUILD_MLV2 / "core.bin", 0o600),
        ("HelloA6600.mod", OUT / "HelloA6600.mod", 0o600),
    ]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, src_path, mode in members:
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
    if len(tar_bytes) >= 1536 * 1024:
        raise SystemExit(f"MLV2_HELLO_A6600.TAR too large: {len(tar_bytes)} B (>= 1.5 MiB)")
    tar_path.write_bytes(tar_bytes)

    # Verify allowlist matching ram_launch_ilce7m3_usb.sh
    with tarfile.open(tar_path, "r:") as tf:
        names = tf.getnames()
    for nm in names:
        ok = nm in ("guard", "mlv2.req", "core.bin") or (nm.endswith(".mod") and "/" not in nm and not nm.startswith("."))
        assert ok, f"Disallowed tar member: {nm}"

    chunk_size = 16000
    chunk_count = (len(tar_bytes) + chunk_size - 1) // chunk_size
    return {
        "path": str(tar_path),
        "bytes": len(tar_bytes),
        "sha256": sha256_bytes(tar_bytes),
        "members": names,
        "chunk_bytes": chunk_size,
        "chunk_count": chunk_count,
    }


def pin_launcher_lf(raw_text: str, digest: str) -> bytes:
    text = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert text.startswith("#!/bin/sh\n"), "launcher must start with #!/bin/sh"
    assert not re.search(r"^set -- ", text, re.M), "launcher already has pinned digest"
    head, sep, body = text.partition("\nset -eu\n")
    assert sep, "launcher missing set -eu"
    pinned = f"{head}\nset -- {digest}{sep}{body}"
    return pinned.encode("ascii")


def c_array(name: str, data: bytes) -> str:
    rows = []
    for i in range(0, len(data), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in data[i : i + 16]) + ",")
    return f"static const unsigned char {name}[{len(data)}] = {{\n" + "\n".join(rows) + "\n};\n"


def build_libjit(tar_sha256: str) -> dict[str, Any]:
    # 1. Stage LF-only launcher with pinned TAR SHA-256
    launcher_raw = (MLV2_SRC / "ram_launch_ilce7m3_usb.sh").read_text(encoding="utf-8")
    launcher_bytes = pin_launcher_lf(launcher_raw, tar_sha256)
    staged_launcher = STAGE / "ram_launch_a6600_usb.sh"
    staged_launcher.write_bytes(launcher_bytes)
    assert b"\r" not in launcher_bytes, "CRLF leaked into staged launcher"

    # 2. Generate ram_kit_blobs.h (launcher only; reader-free USB-chunk route)
    blobs_h = (
        "/* Generated by build_phase1_smoke_kit.py for ILCE-6600 USB-chunk Phase-1 smoke kit. */\n"
        f"/* archive sha256: {tar_sha256} */\n"
        f"/* launcher sha256: {sha256_bytes(launcher_bytes)} */\n"
        + c_array("RAM_KIT_LAUNCHER", launcher_bytes)
    )
    (STAGE / "ram_kit_blobs.h").write_text(blobs_h, encoding="ascii", newline="\n")

    # 3. Stage reader-free ram_kit_a6600_usb.c that safely reuses an existing rw tmpfs at /tmp_bt
    # (on ILCE-6600, Sony's Bluetooth service mounts /tmp_bt as tmpfs size=1M even with BT OFF).
    # It still strictly refuses non-tmpfs/ro mounts (-exit 2) and double-runs if /tmp_bt/kit exists (-exit 4).
    c_src = (MLV2_SRC / "ram_kit_ilce7m3.c").read_text(encoding="utf-8")
    c_src = c_src.replace('#define KIT_READER   KIT_DIR "/mlv2_card_read.elf"\n', "")
    old_mounts = """/* " /tmp_bt " as a whole mount-point field of /proc/mounts. */
static int mounts_name_tmp_bt(const char *buf, long n) {
    static const char key[] = " /tmp_bt ";
    const long k = (long)sizeof(key) - 1;
    for (long i = 0; i + k <= n; i++) {
        long j = 0;
        while (j < k && buf[i + j] == key[j]) j++;
        if (j == k) return 1;
    }
    return 0;
}

/* 0: /tmp_bt is not a mount point; 1: it is; -1: /proc/mounts unreadable or larger than the buffer. */
static int tmp_bt_mounted(void) {
    char buf[MOUNTS_MAX];
    long fd = sc3(SYS_open, (long)"/proc/mounts", O_RDONLY, 0);
    if (fd < 0) return -1;
    long n = 0;
    for (;;) {
        if (n >= MOUNTS_MAX) { sc1(SYS_close, fd); return -1; }
        long r = sc3(SYS_read, fd, (long)(buf + n), MOUNTS_MAX - n);
        if (r < 0) { sc1(SYS_close, fd); return -1; }
        if (r == 0) break;
        n += r;
    }
    sc1(SYS_close, fd);
    return mounts_name_tmp_bt(buf, n);
}"""
    new_mounts = """static int tok_eq(const char *s, long len, const char *lit) {
    long i = 0;
    while (lit[i] != 0) {
        if (i >= len || s[i] != lit[i]) return 0;
        i++;
    }
    return i == len;
}

static int opts_has_rw(const char *opts, long len) {
    long i = 0;
    while (i < len) {
        long start = i;
        while (i < len && opts[i] != ',') i++;
        if (tok_eq(opts + start, i - start, "rw")) return 1;
        i++;
    }
    return 0;
}

/* 0: /tmp_bt not mounted; 1: /tmp_bt is already rw tmpfs (safe to reuse); -1: unreadable or non-tmpfs/ro. */
static int tmp_bt_mount_state(void) {
    char buf[MOUNTS_MAX];
    long fd = sc3(SYS_open, (long)"/proc/mounts", O_RDONLY, 0);
    if (fd < 0) return -1;
    long n = 0;
    for (;;) {
        if (n >= MOUNTS_MAX) { sc1(SYS_close, fd); return -1; }
        long r = sc3(SYS_read, fd, (long)(buf + n), MOUNTS_MAX - n);
        if (r < 0) { sc1(SYS_close, fd); return -1; }
        if (r == 0) break;
        n += r;
    }
    sc1(SYS_close, fd);

    int state = 0;
    long pos = 0;
    while (pos < n) {
        long line_end = pos;
        while (line_end < n && buf[line_end] != '\\n') line_end++;
        /* Field 0: dev */
        long p = pos;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\\t') p++;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\\t')) p++;
        /* Field 1: mountpoint */
        long mnt_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\\t') p++;
        long mnt_len = p - mnt_start;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\\t')) p++;
        /* Field 2: fstype */
        long fs_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\\t') p++;
        long fs_len = p - fs_start;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\\t')) p++;
        /* Field 3: options */
        long opt_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\\t') p++;
        long opt_len = p - opt_start;

        if (tok_eq(buf + mnt_start, mnt_len, "/tmp_bt")) {
            if (tok_eq(buf + fs_start, fs_len, "tmpfs") && opts_has_rw(buf + opt_start, opt_len)) {
                state = 1;
            } else {
                state = -1;
            }
        }
        pos = line_end + 1;
    }
    return state;
}"""
    assert old_mounts in c_src, "old tmp_bt_mounted block not found in ram_kit_ilce7m3.c"
    c_src = c_src.replace(old_mounts, new_mounts, 1)
    old_call = """    if (tmp_bt_mounted() != 0) sc1(SYS_exit, 2);
    if (sc5(SYS_mount, (long)"tmpfs", (long)"/tmp_bt", (long)"tmpfs", MS_NOSUID | MS_NODEV,
            (long)"size=4096k,mode=0700") != 0)
        sc1(SYS_exit, 3);"""
    new_call = """    int st = tmp_bt_mount_state();
    if (st < 0) sc1(SYS_exit, 2);
    if (st == 0) {
        if (sc5(SYS_mount, (long)"tmpfs", (long)"/tmp_bt", (long)"tmpfs", MS_NOSUID | MS_NODEV,
                (long)"size=4096k,mode=0700") != 0)
            sc1(SYS_exit, 3);
    }"""
    assert old_call in c_src, "old tmp_bt_mounted() call not found in ram_kit_ilce7m3.c"
    c_src = c_src.replace(old_call, new_call, 1)
    c_src = c_src.replace("    if (write_new_file(KIT_READER, RAM_KIT_READER, sizeof(RAM_KIT_READER)) ||\n        write_new_file(KIT_LAUNCHER, RAM_KIT_LAUNCHER, sizeof(RAM_KIT_LAUNCHER)))\n",
                          "    if (write_new_file(KIT_LAUNCHER, RAM_KIT_LAUNCHER, sizeof(RAM_KIT_LAUNCHER)))\n")
    assert "RAM_KIT_READER" not in c_src and "KIT_READER" not in c_src, "Reader reference remained in ram_kit_a6600_usb.c"
    staged_c = STAGE / "ram_kit_a6600_usb.c"
    staged_c.write_text(c_src, encoding="utf-8", newline="\n")

    libjit_out = OUT / "libJit_a6600.so"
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
        str(staged_c),
        "-o", str(libjit_out),
    ])

    raw = libjit_out.read_bytes()
    if len(raw) > 32 * 1024:
        raise SystemExit(f"libJit_a6600.so too large: {len(raw)} B > 32 KiB")

    with libjit_out.open("rb") as f:
        elf = ELFFile(f)
        hdr = elf.header
        assert hdr["e_type"] == "ET_DYN", f"Expected ET_DYN, got {hdr['e_type']}"
        assert hdr["e_machine"] == "EM_ARM", f"Expected EM_ARM, got {hdr['e_machine']}"
        assert (hdr["e_flags"] & 0x200) != 0 and (hdr["e_flags"] & 0x400) == 0, f"Bad e_flags {hdr['e_flags']:#x}"
        dyn_needed = []
        init_tags = {}
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                for tag in sec.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        dyn_needed.append(tag.needed)
                    elif tag.entry.d_tag in ("DT_INIT", "DT_INIT_ARRAY", "DT_INIT_ARRAYSZ"):
                        init_tags[tag.entry.d_tag] = hex(tag.entry.d_val)
        assert not dyn_needed, f"libJit_a6600.so must have zero DT_NEEDED, got {dyn_needed}"
        assert "DT_INIT" in init_tags or "DT_INIT_ARRAY" in init_tags, f"Missing constructor tag in {init_tags}"

        dynsym = elf.get_section_by_name(".dynsym")
        undef = [s.name for s in dynsym.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef, f"Undefined dynamic symbols in libJit_a6600.so: {undef}"

    neon_info = audit_neon_and_helpers(libjit_out, arm_mode=True, check_helpers=False)
    assert tar_sha256.encode("ascii") in raw, "Pinned TAR SHA-256 not found inside libJit_a6600.so"

    return {
        "path": str(libjit_out),
        "bytes": len(raw),
        "sha256": sha256_bytes(raw),
        "launcher_bytes": len(launcher_bytes),
        "launcher_sha256": sha256_bytes(launcher_bytes),
        "pinned_tar_sha256_present": True,
        "dt_needed": dyn_needed,
        "init_tags": init_tags,
        "undef_dynsyms": undef,
        "neon_hits": neon_info["neon_hits"],
    }


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    guard_info = build_guard()
    hello_info = build_hello_mod()
    tar_info = build_tar()
    libjit_info = build_libjit(tar_info["sha256"])

    manifest = {
        "target": "ILCE-6600",
        "phase": "phase1_smoke_no_video_mods",
        "guard": guard_info,
        "hello_mod": hello_info,
        "tar": tar_info,
        "libjit": libjit_info,
    }
    manifest_path = OUT / "phase1_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    print(f"PHASE1_BUILD_OK -> {manifest_path}")


if __name__ == "__main__":
    main()
