#!/usr/bin/env python3
"""Offline builder for the strictly /tmp_bt/gyro/-only 12 KiB file splitter (libJit_split_gyro.so).

Rescues intact capture.gcsv and capture_hall.csv from /tmp_bt/gyro/ in chunks <= 12,288 B
(prefixed with 8-byte ASCII marker "GYROPRT\\n") so Sony's GET_FILE2 pulls every chunk cleanly.

Security contract:
  * Opens ONLY /proc/mounts, /tmp_bt/gyro/capture.gcsv, /tmp_bt/gyro/capture_hall.csv (O_RDONLY).
  * Writes ONLY /tmp_bt/gyro/g[0-f].p, /tmp_bt/gyro/h[0-f].p, and /tmp_bt/gyro/split_idx.txt.
  * ZERO /dev/mem, /setting, /etc, /mnt, execve, ptrace, DT_NEEDED, or NEON instructions.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
PORT = ROOT / "a6600_port"
STAGE = PORT / "stage" / "gyro_split"
OUT = PORT / "build" / "gyro_split"
ZIG = ROOT / "tools" / "zig" / "zig.exe"

NEON_MNEMONIC_RE = re.compile(r"^(vld[1-4]|vst[1-4]|vdup|vmov\.i|vorr|veor|vadd\.i)")
NEON_REG_RE = re.compile(r"(?:^|[\s,{])(q\d+|d(?:1[6-9]|2\d|3[01]))\b")
BAD_HELPER_RE = re.compile(r"^(memcpy|memset|memmove|__aeabi_.*div.*)$")

SPLITTER_C = r'''/* Strictly /tmp_bt/gyro/-only 12 KiB file splitter (DT_INIT_ARRAY constructor).
 *
 * Reads ONLY:  /proc/mounts, /tmp_bt/gyro/capture.gcsv, /tmp_bt/gyro/capture_hall.csv
 * Writes ONLY: /tmp_bt/gyro/g[0-f].p, /tmp_bt/gyro/h[0-f].p, /tmp_bt/gyro/split_idx.txt
 * ZERO /dev/mem, /setting, /etc, /mnt, execve, or ptrace.
 */
#include <stdint.h>

#define GYRO_DIR    "/tmp_bt/gyro"
#define SRC_GCSV    GYRO_DIR "/capture.gcsv"
#define SRC_HALL    GYRO_DIR "/capture_hall.csv"
#define IDX_FILE    GYRO_DIR "/split_idx.txt"
#define CHUNK_SZ    12288u
#define MAX_PARTS   16u
#define MOUNTS_MAX  16384

#define O_RDONLY    00000000
#define O_WRONLY    00000001
#define O_CREAT     00000100
#define O_TRUNC     00001000
#define O_NOFOLLOW  00400000
#define MS_NOSUID   2
#define MS_NODEV    4

#define SYS_exit    1
#define SYS_fork    2
#define SYS_read    3
#define SYS_write   4
#define SYS_open    5
#define SYS_close   6
#define SYS_mount   21
#define SYS_mkdir   39
#define SYS_dup2    63
#define SYS_setsid  66
#define SYS_munmap  91
#define SYS_wait4   114
#define SYS_mmap2   192
#define SYS_getuid  199

static inline long sc0(long n) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = 0;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc1(long n, long a) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc2(long n, long a, long b) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1) : "memory", "cc");
    return r0;
}
static inline long sc3(long n, long a, long b, long c) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory", "cc");
    return r0;
}
static inline long sc4(long n, long a, long b, long c, long d) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3) : "memory", "cc");
    return r0;
}
static inline long sc5(long n, long a, long b, long c, long d, long e) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4) : "memory", "cc");
    return r0;
}
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    register long r2 __asm__("r2") = c, r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5) : "memory", "cc");
    return r0;
}

static int tok_eq(const char *s, long len, const char *lit) {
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
        while (line_end < n && buf[line_end] != '\n') line_end++;
        long p = pos;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long mnt_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        long mnt_len = p - mnt_start;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long fs_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        long fs_len = p - fs_start;
        while (p < line_end && (buf[p] == ' ' || buf[p] == '\t')) p++;
        long opt_start = p;
        while (p < line_end && buf[p] != ' ' && buf[p] != '\t') p++;
        long opt_len = p - opt_start;
        if (tok_eq(buf + mnt_start, mnt_len, "/tmp_bt")) {
            state = (tok_eq(buf + fs_start, fs_len, "tmpfs") && opts_has_rw(buf + opt_start, opt_len)) ? 1 : -1;
        }
        pos = line_end + 1;
    }
    return state;
}

static int write_all(long fd, const uint8_t *buf, uint32_t len) {
    uint32_t off = 0u;
    while (off < len) {
        long w = sc3(SYS_write, fd, (long)(buf + off), (long)(len - off));
        if (w <= 0) return -1;
        off += (uint32_t)w;
    }
    return 0;
}

static char hex_digit(uint32_t idx) {
    return (char)(idx < 10u ? ('0' + idx) : ('a' + idx - 10u));
}

static void build_part_path(char *out, char prefix, uint32_t idx) {
    const char *base = GYRO_DIR "/";
    int i = 0;
    while (base[i] != 0) { out[i] = base[i]; i++; }
    out[i++] = prefix;
    out[i++] = hex_digit(idx);
    out[i++] = '.';
    out[i++] = 'p';
    out[i] = 0;
}

static uint32_t split_one(const char *src_path, char prefix, uint8_t *buf, uint32_t *out_bytes) {
    static const char MARKER[8] = {'G','Y','R','O','P','R','T','\n'};
    *out_bytes = 0u;
    long sfd = sc3(SYS_open, (long)src_path, O_RDONLY, 0);
    if (sfd < 0) return 0u;

    uint32_t parts = 0u;
    uint32_t total = 0u;
    for (uint32_t idx = 0u; idx < MAX_PARTS; idx++) {
        uint32_t got = 0u;
        int eof = 0;
        while (got < CHUNK_SZ) {
            long r = sc3(SYS_read, sfd, (long)(buf + got), (long)(CHUNK_SZ - got));
            if (r < 0) { eof = 1; break; }
            if (r == 0) { eof = 1; break; }
            got += (uint32_t)r;
        }
        if (got == 0u) break;

        char dst[32];
        build_part_path(dst, prefix, idx);
        long dfd = sc3(SYS_open, (long)dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (dfd < 0) break;
        int err = write_all(dfd, (const uint8_t *)MARKER, 8u);
        if (err == 0) err = write_all(dfd, buf, got);
        sc1(SYS_close, dfd);
        if (err != 0) break;

        parts++;
        total += got;
        if (eof && got < CHUNK_SZ) break;
    }
    sc1(SYS_close, sfd);
    *out_bytes = total;
    return parts;
}

typedef struct {
    char buf[256];
    int len;
} idx_t;

static void ix_ch(idx_t *x, char c) { if (x->len < 255) x->buf[x->len++] = c; }
static void ix_str(idx_t *x, const char *s) { while (*s) ix_ch(x, *s++); }
static void ix_u32(idx_t *x, uint32_t v) {
    char tmp[12];
    int n = 0;
    if (v == 0u) { ix_ch(x, '0'); return; }
    while (v > 0u) {
        uint32_t q = v / 10u;
        tmp[n++] = (char)('0' + (v - q * 10u));
        v = q;
    }
    while (n > 0) ix_ch(x, tmp[--n]);
}

static void do_split(void) {
    (void)sc2(SYS_mkdir, (long)GYRO_DIR, 0700);
    long mem = sc6(SYS_mmap2, 0, CHUNK_SZ, 3 /* PROT_READ|PROT_WRITE */,
                   0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if ((unsigned long)mem >= 0xfffff000UL) return;

    uint32_t g_bytes = 0u, h_bytes = 0u;
    uint32_t g_parts = split_one(SRC_GCSV, 'g', (uint8_t *)mem, &g_bytes);
    uint32_t h_parts = split_one(SRC_HALL, 'h', (uint8_t *)mem, &h_bytes);

    idx_t x;
    x.len = 0;
    ix_str(&x, "SPLIT_V1\n");
    ix_str(&x, "G_PARTS="); ix_u32(&x, g_parts); ix_ch(&x, '\n');
    ix_str(&x, "G_BYTES="); ix_u32(&x, g_bytes); ix_ch(&x, '\n');
    ix_str(&x, "H_PARTS="); ix_u32(&x, h_parts); ix_ch(&x, '\n');
    ix_str(&x, "H_BYTES="); ix_u32(&x, h_bytes); ix_ch(&x, '\n');
    ix_str(&x, "SPLIT_DONE\n");

    long ifd = sc3(SYS_open, (long)IDX_FILE, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (ifd >= 0) {
        (void)write_all(ifd, (const uint8_t *)x.buf, (uint32_t)x.len);
        sc1(SYS_close, ifd);
    }

    sc2(SYS_munmap, mem, CHUNK_SZ);
}

__attribute__((constructor)) static void gyro_split_entry(void) {
    if (sc0(SYS_getuid) != 0) return;
    long child = sc0(SYS_fork);
    if (child < 0) return;
    if (child > 0) {
        while (sc4(SYS_wait4, child, 0, 0, 0) == -4 /* -EINTR */) {}
        return;
    }
    if (sc0(SYS_fork) != 0) sc1(SYS_exit, 0);
    if (sc0(SYS_setsid) < 0) sc1(SYS_exit, 1);
    for (long fd = 0; fd < 256; fd++) sc1(SYS_close, fd);
    if (sc3(SYS_open, (long)"/dev/null", O_RDONLY, 0) != 0 ||
        sc3(SYS_open, (long)"/dev/null", O_WRONLY, 0) != 1 ||
        sc2(SYS_dup2, 1, 2) != 2)
        sc1(SYS_exit, 1);

    int st = tmp_bt_mount_state();
    if (st < 0) sc1(SYS_exit, 2);
    if (st == 0) {
        if (sc5(SYS_mount, (long)"tmpfs", (long)"/tmp_bt", (long)"tmpfs", MS_NOSUID | MS_NODEV,
                (long)"size=4096k,mode=0700") != 0)
            sc1(SYS_exit, 3);
    }

    do_split();
    sc1(SYS_exit, 0);
}
'''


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


def main() -> None:
    if STAGE.exists():
        shutil.rmtree(STAGE)
    if OUT.exists():
        shutil.rmtree(OUT)
    STAGE.mkdir(parents=True)
    OUT.mkdir(parents=True)

    c_path = STAGE / "libjit_split_gyro.c"
    c_path.write_text(SPLITTER_C, encoding="ascii", newline="\n")

    so_path = OUT / "libJit_split_gyro.so"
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
        str(c_path),
        "-o", str(so_path),
    ])

    raw = so_path.read_bytes()
    assert len(raw) <= 32 * 1024, f"Splitter .so too large: {len(raw)} B"
    for bad in (b"/dev/mem", b"/setting", b"/etc", b"/mnt", b"execve", b"ptrace"):
        assert bad not in raw, f"FORBIDDEN string {bad!r} found in {so_path.name}"

    with so_path.open("rb") as f:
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
        dynsym = elf.get_section_by_name(".dynsym")
        undef = [s.name for s in dynsym.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef
        bad_helpers = [s.name for s in dynsym.iter_symbols() if s.name and BAD_HELPER_RE.match(s.name)]
        assert not bad_helpers
        text = elf.get_section_by_name(".text")
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.skipdata = True
        neon_hits = sum(
            1 for ins in md.disasm(text.data(), text["sh_addr"])
            if NEON_MNEMONIC_RE.match(ins.mnemonic) or NEON_REG_RE.search(ins.op_str)
        )
        assert neon_hits == 0

    manifest = {
        "target": "ILCE-6600",
        "purpose": "tmp_bt_gyro_12k_file_splitter",
        "source": str(c_path),
        "libjit": {
            "path": str(so_path),
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "dt_needed": dt_needed,
            "init_tags": init_tags,
            "undef_dynsyms": undef,
            "neon_hits": neon_hits,
            "forbidden_strings_present": False,
        },
        "allowed_reads": ["/proc/mounts", "/tmp_bt/gyro/capture.gcsv", "/tmp_bt/gyro/capture_hall.csv"],
        "allowed_writes": ["/tmp_bt/gyro/g*.p", "/tmp_bt/gyro/h*.p", "/tmp_bt/gyro/split_idx.txt"],
    }
    (OUT / "gyro_split_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
