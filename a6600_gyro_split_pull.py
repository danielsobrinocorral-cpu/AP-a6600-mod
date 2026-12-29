#!/usr/bin/env python3
"""Host runner for libJit_split_gyro.so: rescues /tmp_bt/gyro/{capture.gcsv, capture_hall.csv}
in <= 12 KiB chunks over Sony GET_FILE2 and verifies exact byte-count reassembly.

Modes:
  --check (default): 100% offline SHA-256 + forbidden-string preflight (zero USB contact).
  --run --out-dir  : Enter Service Mode, upload & immediately delete libJit_split_gyro.so,
                     poll split_idx.txt, pull all g*.p and h*.p chunks, reassemble, and exit cleanly.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PRISM_RESEARCH_DIR = PROJECT_ROOT / "prism-research"
PMCA_DIR = PROJECT_ROOT / "Sony-PMCA-RE"
DEFAULT_SO = PROJECT_ROOT / "a6600_port" / "build" / "gyro_split" / "libJit_split_gyro.so"
DEFAULT_MANIFEST = PROJECT_ROOT / "a6600_port" / "build" / "gyro_split" / "gyro_split_manifest.json"
MARKER = b"GYROPRT\n"

for _p in (str(PRISM_RESEARCH_DIR), str(PMCA_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import tools.research.jiritsu_ram_install as jri  # noqa: E402

TARGET = jri.JiritsuRamTarget(
    target_id="ILCE-6600",
    model_name="ILCE-6600",
    msc_pid=0x0D0E,
    service_pid=0x0336,
    default_chunk_bytes=16000,
    max_single_packet_bytes=64 * 1024,
    quiet_wait_s=1.0,
    get_file2_parent_traversal_verified=True,
    cmd_mask=0x4000,
    receipt_path="../../tmp_bt/gyro/split_idx.txt",
    stage_prefix="../../tmp_bt/gyro",
    card_route=False,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def offline_check(so_path: Path, manifest_path: Path) -> dict[str, Any]:
    raw = so_path.read_bytes()
    sha = sha256_bytes(raw)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    exp_sha = manifest["libjit"]["sha256"]
    if len(raw) > 32 * 1024:
        raise ValueError(f".so too large: {len(raw)} B")
    if sha != exp_sha:
        raise ValueError(f"SHA-256 mismatch: {sha} != {exp_sha}")
    for bad in (b"/dev/mem", b"/setting", b"/etc", b"/mnt", b"execve", b"ptrace"):
        if bad in raw:
            raise ValueError(f"Forbidden string {bad!r} found in {so_path.name}")
    return {
        "mode": "check",
        "usb_contact": False,
        "ok": True,
        "target_id": TARGET.target_id,
        "libjit": str(so_path),
        "bytes": len(raw),
        "sha256": sha,
        "forbidden_strings_present": False,
    }


def _hex_digit(i: int) -> str:
    return "0123456789abcdef"[i]


def run_split_pull(so_path: Path, manifest_path: Path, out_dir: Path) -> dict[str, Any]:
    check = offline_check(so_path, manifest_path)
    from tools.camera_debugger import host_lock

    out_dir.mkdir(parents=True, exist_ok=True)
    raw_so = so_path.read_bytes()
    timings: dict[str, float] = {}
    t0 = time.monotonic()
    idx_text: str | None = None
    result_files: dict[str, Any] = {}

    with host_lock():
        jri._run_stage1_enter_service(TARGET, timings)
        stack = jri._load_usb_stack()
        pids = jri._scan_sony_pids(stack)
        if TARGET.service_pid not in pids:
            raise RuntimeError(f"Service device {TARGET.service_pid:#06x} not found")
        svc_dev = pids[TARGET.service_pid]
        svc_auth = None
        auth_started = False
        senser = None
        mounted = False
        uploaded = False
        try:
            jri._claim_if0(stack, svc_dev)
            svc_auth = stack["SonySenserAuthDevice"](stack["GenericUsbDriver"](stack["UsbBackend"](svc_dev)))
            svc_auth.start()
            auth_started = True
            svc_auth.authenticate()
            time.sleep(0.5)
            senser = stack["SonySenserDevice"](svc_auth.driver)
            jri._jiritsu_cmd(senser, jri.JIRITSU_MOUNT, b"\x00\x00", cmd_mask=TARGET.cmd_mask)
            mounted = True
            print("[split] JIRITSU_MOUNT ok", file=sys.stderr)

            jri._set_file2(senser, "libJit.so", raw_so, cmd_mask=TARGET.cmd_mask)
            uploaded = True
            print(f"[split] libJit.so SET_FILE2 ok ({len(raw_so)} B)", file=sys.stderr)

            jri._jiritsu_cmd(senser, jri.JIRITSU_SET_FILE_PATH, b"\x00/tmp/jiritsu/libJit.so\x00",
                             cmd_mask=TARGET.cmd_mask)
            jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff",
                             cmd_mask=TARGET.cmd_mask)
            uploaded = False
            print("[split] libJit.so FILE_DELETE2 ok", file=sys.stderr)

            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                time.sleep(0.4)
                try:
                    data = jri._get_file2(senser, "../../tmp_bt/gyro/split_idx.txt", cmd_mask=TARGET.cmd_mask)
                    if data:
                        pos = data.find(b"SPLIT_V1")
                        txt = (data[pos:] if pos >= 0 else data).decode("ascii", "replace")
                        if "SPLIT_DONE" in txt:
                            idx_text = txt
                            break
                except Exception:
                    pass
            if idx_text is None:
                raise RuntimeError("Timed out waiting for SPLIT_DONE in split_idx.txt")

            kv = dict(line.split("=", 1) for line in idx_text.splitlines() if "=" in line)
            for prefix, n_key, b_key, out_name in (
                ("g", "G_PARTS", "G_BYTES", "capture.gcsv"),
                ("h", "H_PARTS", "H_BYTES", "capture_hall.csv"),
            ):
                parts = int(kv.get(n_key, "0"))
                exp_bytes = int(kv.get(b_key, "0"))
                buf = bytearray()
                for i in range(parts):
                    remote = f"../../tmp_bt/gyro/{prefix}{_hex_digit(i)}.p"
                    raw_p = jri._get_file2(senser, remote, cmd_mask=TARGET.cmd_mask)
                    mpos = raw_p.find(MARKER)
                    if mpos < 0:
                        raise RuntimeError(f"Missing GYROPRT marker in {remote} (got {len(raw_p)} B)")
                    buf.extend(raw_p[mpos + len(MARKER):])
                if len(buf) != exp_bytes:
                    raise RuntimeError(f"{out_name} size mismatch: got {len(buf)} B, expected {exp_bytes} B")
                dst = out_dir / out_name
                dst.write_bytes(bytes(buf))
                result_files[out_name] = {"ok": True, "parts": parts, "bytes": len(buf), "path": str(dst)}
                print(f"[split] rescued {out_name} ({parts} parts, {len(buf)} B)", file=sys.stderr)
        finally:
            if uploaded and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_SET_FILE_PATH, b"\x00/tmp/jiritsu/libJit.so\x00",
                                     cmd_mask=TARGET.cmd_mask)
                    jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff",
                                     cmd_mask=TARGET.cmd_mask)
                except Exception:
                    pass
            if mounted and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_MOUNT, b"\x00\x01",
                                     cmd_mask=TARGET.cmd_mask)
                except Exception:
                    pass
            try:
                if svc_auth is not None and auth_started:
                    svc_auth.stop()
            finally:
                stack["usb_util"].dispose_resources(svc_dev)

    timings["wall_total_s"] = round(time.monotonic() - t0, 3)
    return {"preflight": check, "ok": True, "split_idx": idx_text, "files": result_files, "timings_s": timings}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Rescue /tmp_bt/gyro CSVs via 12 KiB chunks.")
    ap.add_argument("--so", type=Path, default=DEFAULT_SO)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "a6600_port" / "gyro_test_4_cal")
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--check", action="store_true")
    grp.add_argument("--run", action="store_true")
    args = ap.parse_args(argv)

    if args.run:
        res = run_split_pull(args.so, args.manifest, args.out_dir)
    else:
        res = offline_check(args.so, args.manifest)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
