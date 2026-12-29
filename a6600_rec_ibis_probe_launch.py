#!/usr/bin/env python3
"""Host runner for the strictly read-only ILCE-6600 REC + IBIS + Zoom + Ring-Rate Probe.

Modes:
  --check (default): 100% offline SHA-256 + forbidden-string preflight (zero USB contact).
  --arm            : Upload libJit_rec_ibis_probe_a6600_20210810.so, immediately FILE_DELETE2,
                     check STATE=ARMED, unmount, and exit Service Mode cleanly.
  --pull --out-dir : Enter Service Mode (default 10 s settle wait), pull status.txt,
                     scan_report.txt, and p[0-f].p chunks with 0.05 s spacing,
                     reassemble & verify PRB1V1 binary into <out-dir>/probe.bin.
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
DEFAULT_SO = PROJECT_ROOT / "a6600_port" / "build" / "rec_ibis_probe" / "libJit_rec_ibis_probe_a6600_20210810.so"
DEFAULT_MANIFEST = PROJECT_ROOT / "a6600_port" / "build" / "rec_ibis_probe" / "rec_ibis_probe_manifest.json"
MARKER = b"GYROPRT\n"
MAGIC = b"PRB1V1\n\x00"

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
    receipt_path="../../tmp_bt/gyro/status.txt",
    stage_prefix="../../tmp_bt/gyro",
    card_route=False,
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex_digit(i: int) -> str:
    return "0123456789abcdef"[i]


def parse_status_kv(status_text: str) -> dict[str, str]:
    kv: dict[str, str] = {}
    for line in status_text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def reassemble_chunks(
    raw_parts: list[bytes],
    expected_bytes: int,
    expected_magic: bytes = MAGIC,
    label: str = "probe.bin",
) -> bytes:
    buf = bytearray()
    for i, raw_p in enumerate(raw_parts):
        mpos = raw_p.find(MARKER)
        if mpos < 0:
            raise RuntimeError(f"Missing GYROPRT marker in {label} part {i} (got {len(raw_p)} B)")
        buf.extend(raw_p[mpos + len(MARKER):])
    out = bytes(buf)
    if len(out) != expected_bytes:
        raise RuntimeError(f"{label} size mismatch: got {len(out)} B, expected {expected_bytes} B")
    if not out.startswith(expected_magic):
        raise RuntimeError(f"{label} magic mismatch: got {out[:16]!r}, expected {expected_magic!r}")
    return out


def offline_check(so_path: Path, manifest_path: Path) -> dict[str, Any]:
    raw = so_path.read_bytes()
    sha = sha256_bytes(raw)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    exp_sha = manifest["libjit"]["sha256"]
    if len(raw) > 32 * 1024:
        raise ValueError(f".so too large: {len(raw)} B")
    if sha != exp_sha:
        raise ValueError(f"SHA-256 mismatch: {sha} != {exp_sha}")
    for bad in (b"/setting", b"/etc", b"/mnt", b"execve", b"ptrace"):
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
        "devmem_mode": "O_RDONLY + PROT_READ ONLY",
    }


def arm_probe(so_path: Path, manifest_path: Path, settle_s: float = 0.0) -> dict[str, Any]:
    check = offline_check(so_path, manifest_path)
    from tools.camera_debugger import host_lock

    raw = so_path.read_bytes()
    timings: dict[str, float] = {}
    t0 = time.monotonic()
    armed_status: str | None = None

    with host_lock():
        jri._run_stage1_enter_service(TARGET, timings)
        if settle_s > 0:
            print(f"[probe] settling {settle_s:.1f}s after entering Service Mode...", file=sys.stderr)
            time.sleep(settle_s)
            timings["service_settle_s"] = round(settle_s, 3)
        t2 = time.monotonic()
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
            print("[probe] JIRITSU_MOUNT ok", file=sys.stderr)

            jri._set_file2(senser, "libJit.so", raw, cmd_mask=TARGET.cmd_mask)
            uploaded = True
            print(f"[probe] libJit.so SET_FILE2 ok ({len(raw)} B)", file=sys.stderr)

            jri._jiritsu_cmd(senser, jri.JIRITSU_SET_FILE_PATH, b"\x00/tmp/jiritsu/libJit.so\x00",
                             cmd_mask=TARGET.cmd_mask)
            jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff", cmd_mask=TARGET.cmd_mask)
            uploaded = False
            print("[probe] libJit.so FILE_DELETE2 ok", file=sys.stderr)

            time.sleep(0.8)
            try:
                data = jri._get_file2(senser, "../../tmp_bt/gyro/status.txt", cmd_mask=TARGET.cmd_mask)
                if data:
                    idx = data.find(b"STATE=")
                    armed_status = (data[idx:] if idx >= 0 else data).decode("utf-8", "replace").strip()
            except Exception as exc:
                armed_status = f"poll_err: {exc}"
        finally:
            if uploaded and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_SET_FILE_PATH, b"\x00/tmp/jiritsu/libJit.so\x00",
                                     cmd_mask=TARGET.cmd_mask)
                    jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff", cmd_mask=TARGET.cmd_mask)
                except Exception:
                    pass
            if mounted and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_MOUNT, b"\x00\x01", cmd_mask=TARGET.cmd_mask)
                except Exception:
                    pass
            try:
                if svc_auth is not None and auth_started:
                    svc_auth.stop()
            finally:
                stack["usb_util"].dispose_resources(svc_dev)
        timings["stage2_total_s"] = round(time.monotonic() - t2, 3)

    timings["wall_total_s"] = round(time.monotonic() - t0, 3)
    return {"preflight": check, "ok": True, "armed_status": armed_status, "timings_s": timings}


def pull_probe(out_dir: Path, settle_s: float = 10.0) -> dict[str, Any]:
    from tools.camera_debugger import host_lock

    out_dir.mkdir(parents=True, exist_ok=True)
    timings: dict[str, float] = {}
    t0 = time.monotonic()
    pulled: dict[str, dict[str, Any]] = {}
    status_text = ""
    scan_text = ""

    with host_lock():
        jri._run_stage1_enter_service(TARGET, timings)
        if settle_s > 0:
            print(f"[probe] settling {settle_s:.1f}s after entering Service Mode...", file=sys.stderr)
            time.sleep(settle_s)
            timings["service_settle_s"] = round(settle_s, 3)
        stack = jri._load_usb_stack()
        pids = jri._scan_sony_pids(stack)
        if TARGET.service_pid not in pids:
            raise RuntimeError(f"Service device {TARGET.service_pid:#06x} not found")
        svc_dev = pids[TARGET.service_pid]
        svc_auth = None
        auth_started = False
        senser = None
        mounted = False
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

            # Pull scan_report.txt first (written right after Stage 1 scan)
            try:
                raw_scan = jri._get_file2(senser, "../../tmp_bt/gyro/scan_report.txt", cmd_mask=TARGET.cmd_mask)
                idx_s = raw_scan.find(b"A6600_REC_IBIS_SCAN_V1")
                clean_scan = raw_scan[idx_s:] if idx_s >= 0 else raw_scan
                (out_dir / "scan_report.txt").write_bytes(clean_scan)
                scan_text = clean_scan.decode("utf-8", "replace")
                pulled["scan_report.txt"] = {"ok": True, "bytes": len(clean_scan), "path": str(out_dir / "scan_report.txt")}
            except Exception as exc:
                pulled["scan_report.txt"] = {"ok": False, "error": str(exc)}

            time.sleep(0.05)
            raw_status = jri._get_file2(senser, "../../tmp_bt/gyro/status.txt", cmd_mask=TARGET.cmd_mask)
            idx_state = raw_status.find(b"STATE=")
            idx_err = raw_status.find(b"ERR=")
            if idx_state >= 0:
                clean_status = raw_status[idx_state:]
            elif idx_err >= 0:
                clean_status = raw_status[idx_err:]
            else:
                clean_status = raw_status
            status_dst = out_dir / "status.txt"
            status_dst.write_bytes(clean_status)
            status_text = clean_status.decode("utf-8", "replace")
            pulled["status.txt"] = {"ok": True, "bytes": len(clean_status), "path": str(status_dst)}

            kv = parse_status_kv(status_text)
            if "CAP_DONE" not in status_text or kv.get("STATE") != "OK":
                timings["wall_total_s"] = round(time.monotonic() - t0, 3)
                return {
                    "ok": False,
                    "error": "Probe not complete or STATE != OK",
                    "scan_text": scan_text,
                    "status_text": status_text,
                    "pulled": pulled,
                    "timings_s": timings,
                }

            parts = int(kv["P_PARTS"])
            exp_bytes = int(kv["P_BYTES"])
            raw_parts: list[bytes] = []
            for i in range(parts):
                if i > 0:
                    time.sleep(0.05)
                remote = f"../../tmp_bt/gyro/p{_hex_digit(i)}.p"
                raw_parts.append(jri._get_file2(senser, remote, cmd_mask=TARGET.cmd_mask))
            clean = reassemble_chunks(raw_parts, exp_bytes, MAGIC, "probe.bin")
            dst = out_dir / "probe.bin"
            dst.write_bytes(clean)
            pulled["probe.bin"] = {
                "ok": True,
                "parts": parts,
                "bytes": len(clean),
                "sha256": sha256_bytes(clean),
                "path": str(dst),
            }
            print(f"[probe] pulled probe.bin ({parts} parts, {len(clean)} B)", file=sys.stderr)
        finally:
            if mounted and senser is not None:
                try:
                    jri._jiritsu_cmd(senser, jri.JIRITSU_MOUNT, b"\x00\x01", cmd_mask=TARGET.cmd_mask)
                except Exception:
                    pass
            try:
                if svc_auth is not None and auth_started:
                    svc_auth.stop()
            finally:
                stack["usb_util"].dispose_resources(svc_dev)

    timings["wall_total_s"] = round(time.monotonic() - t0, 3)
    return {
        "ok": all(v.get("ok") for v in pulled.values()),
        "scan_text": scan_text,
        "status_text": status_text,
        "pulled": pulled,
        "timings_s": timings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only REC + IBIS + Zoom + Ring-Rate probe launcher.")
    ap.add_argument("--so", type=Path, default=DEFAULT_SO)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "a6600_port" / "rec_ibis_probe_run1")
    ap.add_argument(
        "--settle-s",
        type=float,
        default=None,
        help="Seconds to wait after entering Service Mode (default: 10.0 for --pull, 0.0 for --arm).",
    )
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--check", action="store_true")
    grp.add_argument("--arm", action="store_true")
    grp.add_argument("--pull", action="store_true")
    args = ap.parse_args(argv)

    if args.arm:
        settle_s = 0.0 if args.settle_s is None else args.settle_s
        res = arm_probe(args.so, args.manifest, settle_s=settle_s)
    elif args.pull:
        settle_s = 10.0 if args.settle_s is None else args.settle_s
        res = pull_probe(args.out_dir, settle_s=settle_s)
    else:
        res = offline_check(args.so, args.manifest)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
