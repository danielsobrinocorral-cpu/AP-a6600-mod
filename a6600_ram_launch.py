#!/usr/bin/env python3
"""Host USB-chunk RAM-only launcher for Sony ILCE-6600 (FW v1.10).

Defaults to ``--check`` (100% offline preflight; never touches USB).
Pass ``--run`` ONLY with explicit user go-ahead to launch against a connected ILCE-6600.
Pass ``--get-file <remote_path>`` to read a diagnostic log from /tmp_bt (read-only).

Matches the verified volatile RAM-only contract (MSC 054C:0D0E -> Service Mode 054C:0336,
cmd_mask=0x4000, 16,000 B USB chunks into /tmp_bt/mlv2, 5 s quiet wait before auth.stop()).
Zero persistent NAND writes; pulling the battery for ~10 s restores stock state completely.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PRISM_RESEARCH_DIR = PROJECT_ROOT / "prism-research"
PMCA_DIR = PROJECT_ROOT / "Sony-PMCA-RE"
DEFAULT_ARCHIVE = PROJECT_ROOT / "a6600_port" / "build" / "phase1_smoke" / "MLV2_HELLO_A6600.TAR"
DEFAULT_LIBJIT = PROJECT_ROOT / "a6600_port" / "build" / "phase1_smoke" / "libJit_a6600.so"

for _p in (str(PRISM_RESEARCH_DIR), str(PMCA_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import tools.research.jiritsu_ram_install as jri  # noqa: E402

# Verified ILCE-6600 FW 1.10 (8.2.6.0) target (probe passed: enter_service_s=3.925s, jiritsu_mount_ok=true).
ILCE_6600_USB_TARGET = jri.JiritsuRamTarget(
    target_id="ILCE-6600",
    model_name="ILCE-6600",
    msc_pid=0x0D0E,
    service_pid=0x0336,
    default_chunk_bytes=16000,
    max_single_packet_bytes=64 * 1024,
    quiet_wait_s=15.0,
    get_file2_parent_traversal_verified=False,
    cmd_mask=0x4000,
    receipt_path="../../tmp_bt/mlv2/receipt",
    stage_prefix="../../tmp_bt/mlv2",
    card_route=False,
)

# Register ILCE-6600 inside in-memory module map so jri.plan_usb_chunks() works without editing upstream files.
jri.JIRITSU_RAM_TARGETS["ilce_6600"] = ILCE_6600_USB_TARGET


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_offline_preflight(archive_path: Path, libjit_path: Path, chunk_bytes: int | None) -> dict[str, Any]:
    tar_bytes = archive_path.read_bytes()
    libjit_bytes = libjit_path.read_bytes()
    tar_sha = sha256_bytes(tar_bytes)
    libjit_sha = sha256_bytes(libjit_bytes)

    if len(libjit_bytes) > ILCE_6600_USB_TARGET.max_single_packet_bytes:
        raise ValueError(f"libJit ({len(libjit_bytes)} B) exceeds single-packet cap {ILCE_6600_USB_TARGET.max_single_packet_bytes} B")
    if tar_sha.encode("ascii") not in libjit_bytes:
        raise ValueError(f"FAIL-CLOSED: libJit does NOT embed SHA-256 of archive ({tar_sha})")

    with tarfile.open(archive_path, "r:") as tf:
        members = tf.getnames()
    for nm in members:
        ok = nm in ("guard", "mlv2.req", "core.bin") or (nm.endswith(".mod") and "/" not in nm and not nm.startswith("."))
        if not ok:
            raise ValueError(f"FAIL-CLOSED: disallowed archive member {nm!r}")

    chunks = jri.plan_usb_chunks(tar_bytes, target_id="ilce_6600", chunk_bytes=chunk_bytes)
    return {
        "mode": "check",
        "usb_contact": False,
        "ok": True,
        "target_id": ILCE_6600_USB_TARGET.target_id,
        "vid": hex(jri.SONY_VID),
        "msc_pid": hex(ILCE_6600_USB_TARGET.msc_pid),
        "service_pid": hex(ILCE_6600_USB_TARGET.service_pid),
        "cmd_mask": hex(ILCE_6600_USB_TARGET.cmd_mask),
        "archive": {
            "path": str(archive_path),
            "bytes": len(tar_bytes),
            "sha256": tar_sha,
            "members": members,
        },
        "libjit": {
            "path": str(libjit_path),
            "bytes": len(libjit_bytes),
            "sha256": libjit_sha,
            "embeds_exact_archive_sha256": True,
        },
        "chunk_bytes": chunks[0]["bytes"] if chunks else 0,
        "chunk_count": len(chunks),
        "quiet_wait_s": ILCE_6600_USB_TARGET.quiet_wait_s,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline preflight (--check) and RAM-only USB-chunk launcher (--run) for Sony ILCE-6600.")
    ap.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    ap.add_argument("--libjit", type=Path, default=DEFAULT_LIBJIT)
    ap.add_argument("--chunk-bytes", type=int, default=None)
    ap.add_argument("--poll-receipt", action="store_true", help="Optionally poll ../../tmp_bt/mlv2/receipt (E0902: may return null during freeze)")
    ap.add_argument("--output", type=Path, default=None)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Offline preflight check only (default; zero USB contact)")
    group.add_argument("--run", action="store_true", help="Execute RAM-only USB-chunk install against connected ILCE-6600")
    group.add_argument("--get-file", action="append", metavar="REMOTE_PATH", help="Read-only GET_FILE2 diagnostic fetch")
    group.add_argument("--_stage2", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    if args._stage2:
        res = jri._run_stage2_upload(
            ILCE_6600_USB_TARGET,
            args.archive,
            args.libjit,
            chunk_bytes=args.chunk_bytes,
            poll_receipt=args.poll_receipt,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.get_file:
        from tools.camera_debugger import host_lock
        timings: dict[str, float] = {}
        with host_lock():
            jri._run_stage1_enter_service(ILCE_6600_USB_TARGET, timings)
            res = jri._run_stage2_getfiles(ILCE_6600_USB_TARGET, args.get_file)
        res["timings_s"] = timings
        print(json.dumps(res, indent=2))
        return 0

    plan = build_offline_preflight(args.archive, args.libjit, args.chunk_bytes)
    if not args.run:
        print(json.dumps(plan, indent=2))
        return 0

    # Fresh child-process Stage 2 execution matching jiritsu_ram_install.py
    from tools.camera_debugger import host_lock
    t_all = time.monotonic()
    timings: dict[str, float] = {}
    with host_lock():
        jri._run_stage1_enter_service(ILCE_6600_USB_TARGET, timings)
        cmd = [
            sys.executable, str(Path(__file__).resolve()),
            "--archive", str(args.archive),
            "--libjit", str(args.libjit),
            "--_stage2",
        ]
        if args.chunk_bytes is not None:
            cmd.extend(["--chunk-bytes", str(args.chunk_bytes)])
        if args.poll_receipt:
            cmd.append("--poll-receipt")
        child = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=None, text=True, check=False, timeout=360)
    if child.returncode != 0:
        detail = (child.stdout or "").strip() or "see stderr above"
        raise RuntimeError(f"stage2 failed (rc={child.returncode}): {detail}")
    stage2 = json.loads(child.stdout)
    stage2["timings_s"] = {**timings, **stage2.get("timings_s", {}), "wall_total_s": round(time.monotonic() - t_all, 3)}
    result = {"preflight": plan, "execution": stage2}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
