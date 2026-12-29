#!/usr/bin/env python3
"""Host runner for the strictly read-only Sony ILCE-6600 av-cam.bin RAM scanner.

Defaults to ``--check`` (100% offline; zero USB contact).
Pass ``--run`` ONLY with explicit user go-ahead to upload libJit_scan_a6600.so,
immediately delete the staging file, poll ../../tmp_bt/scan/report.txt until
SCAN_DONE appears, unmount JIRITSU_MOUNT, and exit Service Mode.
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
DEFAULT_LIBJIT = PROJECT_ROOT / "a6600_port" / "build" / "avcam_scan" / "libJit_scan_a6600.so"
DEFAULT_MANIFEST = PROJECT_ROOT / "a6600_port" / "build" / "avcam_scan" / "scan_manifest.json"
DEFAULT_REPORT_OUT = PROJECT_ROOT / "a6600_port" / "a6600_live_avcam_scan.txt"
REMOTE_REPORT = "../../tmp_bt/scan/report.txt"

for _p in (str(PRISM_RESEARCH_DIR), str(PMCA_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import tools.research.jiritsu_ram_install as jri  # noqa: E402

ILCE_6600_SCAN_TARGET = jri.JiritsuRamTarget(
    target_id="ILCE-6600",
    model_name="ILCE-6600",
    msc_pid=0x0D0E,
    service_pid=0x0336,
    default_chunk_bytes=16000,
    max_single_packet_bytes=64 * 1024,
    quiet_wait_s=5.0,
    get_file2_parent_traversal_verified=True,
    cmd_mask=0x4000,
    receipt_path=REMOTE_REPORT,
    stage_prefix="../../tmp_bt/scan",
    card_route=False,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def offline_check(libjit_path: Path, manifest_path: Path, remote_report: str = REMOTE_REPORT) -> dict[str, Any]:
    raw = libjit_path.read_bytes()
    sha = sha256_bytes(raw)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    exp_sha = manifest["libjit"]["sha256"]
    if len(raw) > 32 * 1024:
        raise ValueError(f"Scanner .so too large: {len(raw)} B")
    if sha != exp_sha:
        raise ValueError(f"SHA-256 mismatch: got {sha}, expected {exp_sha}")
    for bad in (b"/dev/mem", b"/setting", b"/etc", b"/mnt", b"execve", b"ptrace"):
        if bad in raw:
            raise ValueError(f"Forbidden string {bad!r} found in {libjit_path.name}")
    return {
        "mode": "check",
        "usb_contact": False,
        "ok": True,
        "target_id": ILCE_6600_SCAN_TARGET.target_id,
        "libjit": str(libjit_path),
        "bytes": len(raw),
        "sha256": sha,
        "remote_report": remote_report,
        "forbidden_strings_present": False,
    }


def run_scan(
    libjit_path: Path,
    manifest_path: Path,
    report_out: Path,
    remote_report: str = REMOTE_REPORT,
    header_marker: str = "A6600_AVCAM_SCAN_V1",
    done_marker: str = "SCAN_DONE",
) -> dict[str, Any]:
    check = offline_check(libjit_path, manifest_path, remote_report=remote_report)
    from tools.camera_debugger import host_lock

    raw = libjit_path.read_bytes()
    timings: dict[str, float] = {}
    t_all = time.monotonic()
    report_text: str | None = None
    last_err: str | None = None

    with host_lock():
        jri._run_stage1_enter_service(ILCE_6600_SCAN_TARGET, timings)
        t2 = time.monotonic()
        stack = jri._load_usb_stack()
        pids = jri._scan_sony_pids(stack)
        if ILCE_6600_SCAN_TARGET.service_pid not in pids:
            raise RuntimeError(f"Service device {ILCE_6600_SCAN_TARGET.service_pid:#06x} not found")
        svc_dev = pids[ILCE_6600_SCAN_TARGET.service_pid]
        svc_auth = None
        auth_started = False
        senser = None
        mounted = False
        libjit_uploaded = False
        try:
            jri._claim_if0(stack, svc_dev)
            svc_auth = stack["SonySenserAuthDevice"](stack["GenericUsbDriver"](stack["UsbBackend"](svc_dev)))
            svc_auth.start()
            auth_started = True
            svc_auth.authenticate()
            time.sleep(0.5)
            senser = stack["SonySenserDevice"](svc_auth.driver)
            jri._jiritsu_cmd(senser, jri.JIRITSU_MOUNT, b"\x00\x00", cmd_mask=ILCE_6600_SCAN_TARGET.cmd_mask)
            mounted = True
            print("[scan] JIRITSU_MOUNT ok", file=sys.stderr)

            jri._set_file2(senser, "libJit.so", raw, cmd_mask=ILCE_6600_SCAN_TARGET.cmd_mask)
            libjit_uploaded = True
            print(f"[scan] libJit.so SET_FILE2 ok ({len(raw)} B)", file=sys.stderr)

            # Delete staging file right away (dlopen constructor already forked)
            jri._jiritsu_cmd(senser, jri.JIRITSU_SET_FILE_PATH, b"\x00/tmp/jiritsu/libJit.so\x00",
                             cmd_mask=ILCE_6600_SCAN_TARGET.cmd_mask)
            jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff",
                             cmd_mask=ILCE_6600_SCAN_TARGET.cmd_mask)
            libjit_uploaded = False
            print("[scan] libJit.so FILE_DELETE2 ok", file=sys.stderr)

            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                time.sleep(0.5)
                try:
                    data = jri._get_file2(senser, remote_report, cmd_mask=ILCE_6600_SCAN_TARGET.cmd_mask)
                    if data:
                        idx = data.find(header_marker.encode("ascii"))
                        text = (data[idx:] if idx >= 0 else data).decode("utf-8", "replace")
                        if done_marker in text:
                            report_text = text
                            last_err = None
                            break
                        last_err = f"partial report ({len(text)} B)"
                except Exception as exc:
                    last_err = str(exc)
        finally:
            if libjit_uploaded and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_SET_FILE_PATH, b"\x00/tmp/jiritsu/libJit.so\x00",
                                     cmd_mask=ILCE_6600_SCAN_TARGET.cmd_mask)
                    jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff",
                                     cmd_mask=ILCE_6600_SCAN_TARGET.cmd_mask)
                except Exception:
                    pass
            if mounted and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_MOUNT, b"\x00\x01",
                                     cmd_mask=ILCE_6600_SCAN_TARGET.cmd_mask)
                except Exception:
                    pass
            try:
                if svc_auth is not None and auth_started:
                    svc_auth.stop()
            finally:
                stack["usb_util"].dispose_resources(svc_dev)
        timings["stage2_total_s"] = round(time.monotonic() - t2, 3)

    timings["wall_total_s"] = round(time.monotonic() - t_all, 3)
    if report_text is not None:
        report_out.parent.mkdir(parents=True, exist_ok=True)
        report_out.write_text(report_text, encoding="utf-8")
    return {
        "preflight": check,
        "ok": report_text is not None,
        "timings_s": timings,
        "last_poll_error": last_err,
        "report_saved_to": str(report_out) if report_text is not None else None,
        "report_text": report_text,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline check (--check) and live run (--run) for read-only ILCE-6600 av-cam scanner.")
    ap.add_argument("--libjit", type=Path, default=DEFAULT_LIBJIT)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--report-out", type=Path, default=DEFAULT_REPORT_OUT)
    ap.add_argument("--remote-report", default=REMOTE_REPORT)
    ap.add_argument("--header-marker", default="A6600_AVCAM_SCAN_V1")
    ap.add_argument("--done-marker", default="SCAN_DONE")
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--check", action="store_true", help="Offline check only (default; zero USB contact)")
    grp.add_argument("--run", action="store_true", help="Run read-only scanner on connected ILCE-6600")
    args = ap.parse_args(argv)

    if args.run:
        res = run_scan(
            args.libjit,
            args.manifest,
            args.report_out,
            remote_report=args.remote_report,
            header_marker=args.header_marker,
            done_marker=args.done_marker,
        )
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 2

    res = offline_check(args.libjit, args.manifest, remote_report=args.remote_report)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
