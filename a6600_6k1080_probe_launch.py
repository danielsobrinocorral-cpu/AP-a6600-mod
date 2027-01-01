#!/usr/bin/env python3
"""Host runner for the strictly read-only ILCE-6600 6K-1080 & 100p/120p Probe.

Modes:
  --check (default): 100% offline SHA-256 + forbidden-string preflight (zero USB contact).
  --run            : Upload libJit_6k1080_probe_a6600_20210810.so, immediately FILE_DELETE2,
                     wait 3.5 s, pull /tmp_bt/c6k_probe/report.txt, unmount cleanly.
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
DEFAULT_SO = PROJECT_ROOT / "a6600_port" / "build" / "c6k_probe" / "libJit_6k1080_probe_a6600_20210810.so"
DEFAULT_MANIFEST = PROJECT_ROOT / "a6600_port" / "build" / "c6k_probe" / "c6k_probe_manifest.json"

for _p in (str(PRISM_RESEARCH_DIR), str(PMCA_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def offline_check(so_path: Path, manifest_path: Path) -> dict[str, Any]:
    raw = so_path.read_bytes()
    sha = sha256_bytes(raw)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if len(raw) > 32 * 1024:
        raise ValueError(f".so too large: {len(raw)} B")
    if sha != manifest["libjit"]["sha256"]:
        raise ValueError(f"SHA-256 mismatch: {sha} != {manifest['libjit']['sha256']}")
    for bad in (b"/setting", b"/etc", b"/mnt", b"/dev/mmca", b"execve", b"ptrace"):
        if bad in raw:
            raise ValueError(f"Forbidden string {bad!r} found in {so_path.name}")
    return {
        "mode": "check",
        "usb_contact": False,
        "ok": True,
        "libjit": str(so_path),
        "bytes": len(raw),
        "sha256": sha,
        "safety": manifest["safety"],
    }


def run_probe(so_path: Path, manifest_path: Path, out_dir: Path) -> dict[str, Any]:
    check = offline_check(so_path, manifest_path)
    import tools.research.jiritsu_ram_install as jri
    from tools.camera_debugger import host_lock

    target = jri.JiritsuRamTarget(
        target_id="ILCE-6600",
        model_name="ILCE-6600",
        msc_pid=0x0D0E,
        service_pid=0x0336,
        default_chunk_bytes=16000,
        max_single_packet_bytes=64 * 1024,
        quiet_wait_s=1.0,
        get_file2_parent_traversal_verified=True,
        cmd_mask=0x4000,
        receipt_path="../../tmp_bt/c6k_probe/report.txt",
        stage_prefix="../../tmp_bt/c6k_probe",
        card_route=False,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    raw = so_path.read_bytes()
    timings: dict[str, float] = {}
    t0 = time.monotonic()
    report_text = ""

    with host_lock():
        jri._run_stage1_enter_service(target, timings)
        stack = jri._load_usb_stack()
        pids = jri._scan_sony_pids(stack)
        if target.service_pid not in pids:
            raise RuntimeError(f"Service device {target.service_pid:#06x} not found")
        svc_dev = pids[target.service_pid]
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
            jri._jiritsu_cmd(senser, jri.JIRITSU_MOUNT, b"\x00\x00", cmd_mask=target.cmd_mask)
            mounted = True

            jri._set_file2(senser, "libJit.so", raw, cmd_mask=target.cmd_mask)
            uploaded = True
            jri._jiritsu_cmd(senser, jri.JIRITSU_SET_FILE_PATH, b"\x00/tmp/jiritsu/libJit.so\x00",
                             cmd_mask=target.cmd_mask)
            jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff", cmd_mask=target.cmd_mask)
            uploaded = False

            time.sleep(3.5)
            data = jri._get_file2(senser, "../../tmp_bt/c6k_probe/report.txt", cmd_mask=target.cmd_mask)
            idx = data.find(b"C6K_PROBE_V1")
            clean = data[idx:] if idx >= 0 else data
            (out_dir / "report.txt").write_bytes(clean)
            report_text = clean.decode("utf-8", "replace")
        finally:
            if uploaded and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff", cmd_mask=target.cmd_mask)
                except Exception:
                    pass
            if mounted and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_UNMOUNT, b"\x00\x00", cmd_mask=target.cmd_mask)
                except Exception:
                    pass
            if auth_started and svc_auth is not None:
                try:
                    svc_auth.stop()
                except Exception:
                    pass

    return {
        "mode": "run",
        "ok": "PROBE_DONE" in report_text,
        "elapsed_s": round(time.monotonic() - t0, 3),
        "timings": timings,
        "report_path": str(out_dir / "report.txt"),
        "report": report_text,
        "preflight": check,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Strictly read-only ILCE-6600 6K-1080 & 100p probe launcher")
    ap.add_argument("--so", type=Path, default=DEFAULT_SO)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "a6600_port" / "c6k_probe_run1")
    ap.add_argument("--run", action="store_true", help="Execute live read-only USB probe (requires explicit user GO)")
    args = ap.parse_args()

    if not args.run:
        print(json.dumps(offline_check(args.so, args.manifest), indent=2))
        return 0
    res = run_probe(args.so, args.manifest, args.out_dir)
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
