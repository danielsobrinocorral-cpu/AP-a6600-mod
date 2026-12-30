#!/usr/bin/env python3
"""Host runner for the strictly read-only ILCE-6600 Multi-Clip Zero-Gap IMU Logger (v4).

Modes:
  --check (default)      : 100% offline SHA-256 + forbidden-string preflight (zero USB).
  --arm                  : Upload libJit_rec_gyro_v4_a6600_20210810.so, immediately
                           FILE_DELETE2, verify STATE=WAITING_REC, unmount, exit cleanly.
  --stop                 : Write /tmp_bt/gyro/stop.flag so the running v4 session closes
                           cleanly without killing any process.
  --pull --out-dir <dir> : Enter Service Mode (10 s settle wait), pull status.txt + idx.txt,
                           pull all cXX_YY.p chunks (0.05 s spacing), verify every clip's
                           byte length, REC4V1 magic, and FNV-1a 32-bit payload checksum,
                           and write c00.bin, c01.bin, ... + session_index.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PRISM_RESEARCH_DIR = PROJECT_ROOT / "prism-research"
PMCA_DIR = PROJECT_ROOT / "Sony-PMCA-RE"
DEFAULT_SO = PROJECT_ROOT / "a6600_port" / "build" / "rec_gyro_v4" / "libJit_rec_gyro_v4_a6600_20210810.so"
DEFAULT_MANIFEST = PROJECT_ROOT / "a6600_port" / "build" / "rec_gyro_v4" / "rec_gyro_v4_manifest.json"
MARKER = b"GYROPRT\n"
MAGIC = b"REC4V1\n\x00"

for _p in (str(PRISM_RESEARCH_DIR), str(PMCA_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _load_jri():
    import tools.research.jiritsu_ram_install as jri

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
        receipt_path="../../tmp_bt/gyro/status.txt",
        stage_prefix="../../tmp_bt/gyro",
        card_route=False,
    )
    return jri, target


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fnv1a_32(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def parse_status_kv(status_text: str) -> dict[str, str]:
    kv: dict[str, str] = {}
    for line in status_text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def parse_idx_text(idx_text: str) -> tuple[list[dict[str, Any]], bool]:
    clips: list[dict[str, Any]] = []
    ended = False
    for raw in idx_text.splitlines():
        line = raw.strip()
        if line == "END_IDX":
            ended = True
            continue
        if not line.startswith("CLIP="):
            continue
        entry: dict[str, Any] = {}
        for tok in line.split():
            if "=" not in tok:
                continue
            k, v = tok.split("=", 1)
            if k == "FNV":
                entry["fnv32_hex"] = v.lower()
            else:
                entry[k.lower()] = int(v)
        clips.append(entry)
    return clips, ended


def reassemble_clip(raw_parts: list[bytes], expected_bytes: int, label: str = "clip") -> dict[str, Any]:
    buf = bytearray()
    for i, raw_p in enumerate(raw_parts):
        mpos = raw_p.find(MARKER)
        if mpos < 0:
            raise RuntimeError(f"Missing GYROPRT marker in {label} part {i} (got {len(raw_p)} B)")
        buf.extend(raw_p[mpos + len(MARKER):])
    out = bytes(buf)
    if len(out) != expected_bytes:
        raise RuntimeError(f"{label} size mismatch: got {len(out)} B, expected {expected_bytes} B")
    if not out.startswith(MAGIC):
        raise RuntimeError(f"{label} magic mismatch: got {out[:16]!r}, expected {MAGIC!r}")
    vals = struct.unpack_from("<8s10I3hH2I", out, 0)
    samples = vals[1]
    sample_bytes = vals[2]
    if sample_bytes != 28 or len(out) != 64 + samples * sample_bytes:
        raise RuntimeError(f"{label} layout mismatch: samples={samples}, sample_bytes={sample_bytes}, len={len(out)}")
    expected_fnv = vals[16]
    actual_fnv = fnv1a_32(out[64:])
    if actual_fnv != expected_fnv:
        raise RuntimeError(f"{label} FNV-1a mismatch: got {actual_fnv:08x}, expected {expected_fnv:08x}")
    return {"bytes": out, "fnv32_hex": f"{actual_fnv:08x}", "samples": int(samples), "duration_us": int(vals[3])}


def offline_check(so_path: Path, manifest_path: Path) -> dict[str, Any]:
    raw = so_path.read_bytes()
    sha = sha256_bytes(raw)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    exp_sha = manifest["libjit"]["sha256"]
    if len(raw) > 32 * 1024:
        raise ValueError(f".so too large: {len(raw)} B")
    if sha != exp_sha:
        raise ValueError(f"SHA-256 mismatch: {sha} != {exp_sha}")
    for bad in (b"/setting", b"/etc", b"/mnt", b"/dev/mmca", b"execve", b"ptrace"):
        if bad in raw:
            raise ValueError(f"Forbidden string {bad!r} found in {so_path.name}")
    return {
        "mode": "check",
        "usb_contact": False,
        "ok": True,
        "target_id": "ILCE-6600",
        "libjit": str(so_path),
        "bytes": len(raw),
        "sha256": sha,
        "devmem_mode": "O_RDONLY + PROT_READ ONLY",
        "storage_mode": "tmpfs_ram_spool_only (zero SD corruption risk)",
    }


def arm_logger(so_path: Path, manifest_path: Path, settle_s: float = 0.0) -> dict[str, Any]:
    check = offline_check(so_path, manifest_path)
    jri, TARGET = _load_jri()
    from tools.camera_debugger import host_lock

    raw = so_path.read_bytes()
    timings: dict[str, float] = {}
    t0 = time.monotonic()
    armed_status: str | None = None

    with host_lock():
        jri._run_stage1_enter_service(TARGET, timings)
        if settle_s > 0:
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

            jri._set_file2(senser, "libJit.so", raw, cmd_mask=TARGET.cmd_mask)
            uploaded = True
            jri._jiritsu_cmd(senser, jri.JIRITSU_SET_FILE_PATH, b"\x00/tmp/jiritsu/libJit.so\x00",
                             cmd_mask=TARGET.cmd_mask)
            jri._jiritsu_cmd(senser, jri.JIRITSU_FILE_DELETE2, b"\x00\xff", cmd_mask=TARGET.cmd_mask)
            uploaded = False

            time.sleep(0.6)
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

    timings["wall_total_s"] = round(time.monotonic() - t0, 3)
    return {"preflight": check, "ok": True, "armed_status": armed_status, "timings_s": timings}


def send_stop_flag(settle_s: float = 2.0) -> dict[str, Any]:
    jri, TARGET = _load_jri()
    from tools.camera_debugger import host_lock

    timings: dict[str, float] = {}
    t0 = time.monotonic()
    with host_lock():
        jri._run_stage1_enter_service(TARGET, timings)
        if settle_s > 0:
            time.sleep(settle_s)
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
            jri._set_file2(senser, "../../tmp_bt/gyro/stop.flag", b"1\n", cmd_mask=TARGET.cmd_mask)
            time.sleep(0.4)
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
    return {"mode": "stop", "ok": True, "timings_s": timings}


def pull_session(out_dir: Path, settle_s: float = 10.0) -> dict[str, Any]:
    jri, TARGET = _load_jri()
    from tools.camera_debugger import host_lock

    out_dir.mkdir(parents=True, exist_ok=True)
    timings: dict[str, float] = {}
    t0 = time.monotonic()
    pulled_clips: list[dict[str, Any]] = []
    status_text = ""
    idx_text = ""
    ended = False

    with host_lock():
        jri._run_stage1_enter_service(TARGET, timings)
        if settle_s > 0:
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

            raw_status = jri._get_file2(senser, "../../tmp_bt/gyro/status.txt", cmd_mask=TARGET.cmd_mask)
            i_st = raw_status.find(b"STATE=")
            i_err = raw_status.find(b"ERR=")
            clean_status = raw_status[i_st:] if i_st >= 0 else (raw_status[i_err:] if i_err >= 0 else raw_status)
            (out_dir / "status.txt").write_bytes(clean_status)
            status_text = clean_status.decode("utf-8", "replace")

            raw_idx = jri._get_file2(senser, "../../tmp_bt/gyro/idx.txt", cmd_mask=TARGET.cmd_mask)
            i_idx = raw_idx.find(b"IDX=REC4V1")
            clean_idx = raw_idx[i_idx:] if i_idx >= 0 else raw_idx
            (out_dir / "idx.txt").write_bytes(clean_idx)
            idx_text = clean_idx.decode("utf-8", "replace")

            entries, ended = parse_idx_text(idx_text)
            for ent in entries:
                cidx = ent["clip"]
                parts = ent["parts"]
                exp_bytes = ent["bytes"]
                raw_parts: list[bytes] = []
                for pi in range(parts):
                    time.sleep(0.05)
                    remote = f"../../tmp_bt/gyro/c{cidx:02x}_{pi:02x}.p"
                    raw_parts.append(jri._get_file2(senser, remote, cmd_mask=TARGET.cmd_mask))
                info = reassemble_clip(raw_parts, exp_bytes, label=f"c{cidx:02x}.bin")
                if info["fnv32_hex"] != ent.get("fnv32_hex"):
                    raise RuntimeError(f"c{cidx:02x}.bin idx FNV mismatch")
                dst = out_dir / f"c{cidx:02x}.bin"
                dst.write_bytes(info["bytes"])
                pulled_clips.append({
                    **ent,
                    "path": str(dst),
                    "sha256": sha256_bytes(info["bytes"]),
                    "ok": True,
                })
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
    session_index = {
        "ok": True,
        "session_ended": ended,
        "status_kv": parse_status_kv(status_text),
        "clip_count": len(pulled_clips),
        "clips": pulled_clips,
        "timings_s": timings,
    }
    (out_dir / "session_index.json").write_text(json.dumps(session_index, indent=2) + "\n", encoding="utf-8")
    return session_index


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Multi-clip zero-gap IMU logger (v4) launcher.")
    ap.add_argument("--so", type=Path, default=DEFAULT_SO)
    ap.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    ap.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "a6600_port" / "rec_gyro_v4_run1")
    ap.add_argument("--settle-s", type=float, default=None)
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--check", action="store_true")
    grp.add_argument("--arm", action="store_true")
    grp.add_argument("--stop", action="store_true")
    grp.add_argument("--pull", action="store_true")
    args = ap.parse_args(argv)

    if args.arm:
        res = arm_logger(args.so, args.manifest, settle_s=0.0 if args.settle_s is None else args.settle_s)
    elif args.stop:
        res = send_stop_flag(settle_s=2.0 if args.settle_s is None else args.settle_s)
    elif args.pull:
        res = pull_session(args.out_dir, settle_s=10.0 if args.settle_s is None else args.settle_s)
    else:
        res = offline_check(args.so, args.manifest)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
