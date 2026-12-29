#!/usr/bin/env python3
"""Offline converter & optional Gyroflow CLI stabilizer for ILCE-6600 REC3V1 captures (rec3.bin).

Converts rec3.bin (already starting at dt_us = 0 on REC START with zero-gap 50 Hz hardware ring!) into:
  - <prefix>_gyroflow_gyro.gcsv  (3-axis gyro, orientation=yxz)
  - <prefix>_gyroflow_6dof.gcsv  (6-axis gyro + 3-axis accel for Horizon Lock, orientation=yxz)
  - <prefix>_telemetry.csv       (IBIS X/Y, Hall L/R, live zoom mm, hardware ring slot/delta/interp)
  - <prefix>_v3_summary.json

Optional: --render-video <path.mp4> invokes Gyroflow v1.7.1 CLI automatically with 33.3 ms rolling shutter.
"""
from __future__ import annotations

import argparse
import json
import math
import subprocess
import struct
import zlib
from pathlib import Path
from typing import Any

import numpy as np

MAGIC = b"REC3V1\n\x00"
GSCALE_OUT = 0.000250000
SCALE_PITCH = -0.001320
SCALE_YAW = -0.001223
SCALE_ROLL = +0.000379
DEFAULT_ACCEL_1G = 16167.0
GYROFLOW_EXE = Path(r"C:\Program Files\WindowsApps\29160AdrianRoss.Gyroflow_1.71.2961.0_x64__q81n4e8pq4bra\Gyroflow.exe")
DEFAULT_LENS_PROFILE = Path(r"C:\Users\danie\Downloads\a6600-mod\a6600_port\phase_a_run1\sony_a6600_18mm_33ms.json")
_B91_ALPH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"'
_B91_DEC = {c: i for i, c in enumerate(_B91_ALPH)}


def _b91_decode(s: str) -> bytes:
    v, b, n = -1, 0, 0
    out = bytearray()
    for ch in s:
        if ch not in _B91_DEC:
            continue
        c = _B91_DEC[ch]
        if v < 0:
            v = c
        else:
            v += c * 91
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while True:
                out.append(b & 255)
                b >>= 8
                n -= 8
                if n <= 7:
                    break
            v = -1
    if v >= 0:
        out.append((b | (v << n)) & 255)
    return bytes(out)


def _b91_encode(data: bytes) -> str:
    b, n = 0, 0
    out: list[str] = []
    for byte in data:
        b |= byte << n
        n += 8
        if n > 13:
            v = b & 8191
            if v > 88:
                b >>= 13
                n -= 13
            else:
                v = b & 16383
                b >>= 14
                n -= 14
            out.append(_B91_ALPH[v % 91])
            out.append(_B91_ALPH[v // 91])
    if n:
        out.append(_B91_ALPH[b % 91])
        if n > 7 or b > 90:
            out.append(_B91_ALPH[b // 91])
    return "".join(out)


def _cbor_decode(buf: bytes) -> Any:
    pos = 0

    def rd_ai(ai: int) -> int:
        nonlocal pos
        if ai < 24:
            return ai
        if ai == 24:
            v = buf[pos]; pos += 1; return v
        if ai == 25:
            v = struct.unpack_from(">H", buf, pos)[0]; pos += 2; return v
        if ai == 26:
            v = struct.unpack_from(">I", buf, pos)[0]; pos += 4; return v
        if ai == 27:
            v = struct.unpack_from(">Q", buf, pos)[0]; pos += 8; return v
        raise ValueError(f"Unsupported CBOR ai={ai}")

    def dec() -> Any:
        nonlocal pos
        b0 = buf[pos]; pos += 1
        mt, ai = b0 >> 5, b0 & 31
        if mt == 0:
            return rd_ai(ai)
        if mt == 1:
            return -1 - rd_ai(ai)
        if mt == 2:
            n = rd_ai(ai); v = buf[pos : pos + n]; pos += n; return v
        if mt == 3:
            n = rd_ai(ai); v = buf[pos : pos + n].decode("utf-8"); pos += n; return v
        if mt == 4:
            if ai == 31:
                arr = []
                while buf[pos] != 0xFF:
                    arr.append(dec())
                pos += 1
                return arr
            return [dec() for _ in range(rd_ai(ai))]
        if mt == 5:
            if ai == 31:
                m = {}
                while buf[pos] != 0xFF:
                    k = dec(); m[k] = dec()
                pos += 1
                return m
            return {dec(): dec() for _ in range(rd_ai(ai))}
        if mt == 7:
            if ai == 20: return False
            if ai == 21: return True
            if ai == 22: return None
            if ai == 25: v = struct.unpack_from(">e", buf, pos)[0]; pos += 2; return float(v)
            if ai == 26: v = struct.unpack_from(">f", buf, pos)[0]; pos += 4; return float(v)
            if ai == 27: v = struct.unpack_from(">d", buf, pos)[0]; pos += 8; return float(v)
        raise ValueError(f"Unsupported CBOR mt={mt} ai={ai}")

    return dec()


def _cbor_encode(val: Any) -> bytes:
    out = bytearray()

    def wr_hdr(mt: int, n: int) -> None:
        if n < 24:
            out.append((mt << 5) | n)
        elif n < 256:
            out.append((mt << 5) | 24); out.append(n)
        elif n < 65536:
            out.append((mt << 5) | 25); out.extend(struct.pack(">H", n))
        elif n < 2**32:
            out.append((mt << 5) | 26); out.extend(struct.pack(">I", n))
        else:
            out.append((mt << 5) | 27); out.extend(struct.pack(">Q", n))

    def enc(v: Any) -> None:
        if v is None: out.append(0xF6)
        elif v is False: out.append(0xF4)
        elif v is True: out.append(0xF5)
        elif isinstance(v, int):
            wr_hdr(0, v) if v >= 0 else wr_hdr(1, -1 - v)
        elif isinstance(v, float):
            out.append(0xFB); out.extend(struct.pack(">d", v))
        elif isinstance(v, bytes):
            wr_hdr(2, len(v)); out.extend(v)
        elif isinstance(v, str):
            b = v.encode("utf-8"); wr_hdr(3, len(b)); out.extend(b)
        elif isinstance(v, (list, tuple)):
            wr_hdr(4, len(v))
            for x in v:
                enc(x)
        elif isinstance(v, dict):
            wr_hdr(5, len(v))
            for k, x in v.items():
                enc(k); enc(x)
        else:
            raise TypeError(f"Unsupported CBOR type {type(v)}")

    enc(val)
    return bytes(out)


def load_rec3_bin(path: Path) -> tuple[dict[str, Any], np.ndarray]:
    blob = path.read_bytes()
    vals = struct.unpack_from("<8s12I3hH", blob, 0)
    magic = vals[0]
    if magic != MAGIC:
        raise ValueError(f"Bad magic in {path}: {magic!r}")
    samples, sample_bytes = vals[1], vals[2]
    if sample_bytes != 28:
        raise ValueError(f"Unexpected sample_bytes={sample_bytes} (expected 28)")
    expected = 64 + samples * sample_bytes
    if len(blob) != expected:
        raise ValueError(f"Size mismatch: {len(blob)} != {expected}")
    dt = np.dtype([
        ("dt_us", "<u4"),
        ("gx", "<i2"), ("gy", "<i2"), ("gz", "<i2"),
        ("ax", "<i2"), ("ay", "<i2"), ("az", "<i2"),
        ("ibis_x", "<i2"), ("ibis_y", "<i2"),
        ("hall_l", "<i2"), ("hall_r", "<i2"),
        ("flen_01mm", "<u2"), ("meta", "<u2"),
    ])
    arr = np.frombuffer(blob, dtype=dt, count=samples, offset=64)
    stop_map = {1: "REC_STOP", 2: "BUF_FULL", 3: "TIMEOUT"}
    hdr = {
        "samples": int(samples),
        "sample_bytes": int(sample_bytes),
        "duration_us": int(vals[3]),
        "wait_rec_us": int(vals[4]),
        "ring_overflows": int(vals[5]),
        "poll_wakeups": int(vals[6]),
        "flen_min_mm": round(vals[7] / 10.0, 1),
        "flen_max_mm": round(vals[8] / 10.0, 1),
        "ibis_en": int(vals[9]),
        "ibis_oss_mode": int(vals[10]),
        "lens_manual": int(vals[11]),
        "stop_reason": stop_map.get(vals[12], str(vals[12])),
        "pre_rec_gyro": {"gx": int(vals[13]), "gy": int(vals[14]), "gz": int(vals[15]), "count": int(vals[16])},
    }
    return hdr, arr


def convert_rec3_bin(
    bin_path: Path,
    out_dir: Path,
    prefix: str | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    hdr, arr = load_rec3_bin(bin_path)
    n = len(arr)
    if n == 0:
        raise ValueError("Empty rec3.bin")

    if not prefix:
        mp4s = sorted(out_dir.glob("*.MP4"), key=lambda p: p.stat().st_mtime, reverse=True)
        mp4s = [m for m in mp4s if "stabilized" not in m.name.lower()]
        prefix = mp4s[0].stem if mp4s else "capture"

    t_us_raw = arr["dt_us"].astype(np.int64)
    # When hardware ring had zero overflows, fit the exact crystal-locked hardware period
    # (e.g. 19.99999 ms = 50.0000 Hz) to remove Linux userspace wakeup jitter completely!
    dejittered = False
    hw_period_ms = None
    wakeup_jitter_std_ms = None
    t_us = t_us_raw.copy()
    if hdr["ring_overflows"] == 0 and n >= 10:
        idx_f = np.arange(1, n, dtype=np.float64)
        t_f = t_us_raw[1:].astype(np.float64)
        slope, intercept = np.polyfit(idx_f, t_f, 1)
        resid_ms = (t_f - (intercept + slope * idx_f)) / 1000.0
        if slope > 1000.0 and float(np.max(np.abs(resid_ms))) < 35.0:
            # Anchor t=0 to sample 0, spacing samples 1..n-1 on the exact hardware clock
            # shifted to the lower-envelope (p5) wakeup delay so phase matches hardware write time.
            p5_us = float(np.percentile(t_f - (intercept + slope * idx_f), 5))
            base_us = intercept + p5_us
            t_clean = np.empty(n, dtype=np.int64)
            t_clean[0] = 0
            t_clean[1:] = np.rint(base_us + slope * idx_f).astype(np.int64)
            # Ensure strictly monotonic if base_us + slope <= 0
            if t_clean[1] <= 0:
                t_clean[1:] -= (t_clean[1] - int(round(slope)))
            t_us = t_clean
            dejittered = True
            hw_period_ms = round(float(slope) / 1000.0, 5)
            wakeup_jitter_std_ms = round(float(np.std(resid_ms)), 2)

    gx_r = arr["gx"].astype(np.float64)
    gy_r = arr["gy"].astype(np.float64)
    gz_r = arr["gz"].astype(np.float64)
    ax_r = arr["ax"].astype(np.float64)
    ay_r = arr["ay"].astype(np.float64)
    az_r = arr["az"].astype(np.float64)
    ibis_x = arr["ibis_x"].astype(np.int64)
    ibis_y = arr["ibis_y"].astype(np.int64)
    hall_l = arr["hall_l"].astype(np.int64)
    hall_r = arr["hall_r"].astype(np.int64)
    flen_mm = arr["flen_01mm"].astype(np.float64) / 10.0
    slot = (arr["meta"] & 0x0F).astype(np.int64)
    delta = ((arr["meta"] >> 4) & 0x0F).astype(np.int64)
    interp = ((arr["meta"] >> 8) & 1).astype(np.int64)

    # Quietest window for resting gyro bias and quiet 1g accelerometer magnitude
    win = min(40, max(4, n // 10))
    step = max(1, win // 8)
    best_var = None
    best_i = 0
    if n <= win:
        win = n
    else:
        for i in range(0, n - win + 1, step):
            v = float(np.var(gx_r[i : i + win]) + np.var(gy_r[i : i + win]) + np.var(gz_r[i : i + win]))
            if best_var is None or v < best_var:
                best_var = v
                best_i = i

    qw = slice(best_i, best_i + win)
    bx = float(np.median(gx_r[qw]))
    by = float(np.median(gy_r[qw]))
    bz = float(np.median(gz_r[qw]))
    a_mag_quiet = float(np.median(np.sqrt(ax_r[qw] ** 2 + ay_r[qw] ** 2 + az_r[qw] ** 2)))
    if 12000.0 <= a_mag_quiet <= 20000.0:
        ascale = 1.0 / a_mag_quiet
        ascale_src = "quiet_window_1g"
    else:
        ascale = 1.0 / DEFAULT_ACCEL_1G
        ascale_src = "default_16167"

    gx_out = np.rint(SCALE_PITCH * (gx_r - bx) / GSCALE_OUT).astype(np.int64)
    gy_out = np.rint(SCALE_YAW * (gy_r - by) / GSCALE_OUT).astype(np.int64)
    gz_out = np.rint(SCALE_ROLL * (gz_r - bz) / GSCALE_OUT).astype(np.int64)

    ax_out = np.rint(ay_r).astype(np.int64)
    ay_out = np.rint(ax_r).astype(np.int64)
    az_out = np.rint(az_r).astype(np.int64)

    p_6dof = out_dir / f"{prefix}_gyroflow_6dof.gcsv"
    p_gyro = out_dir / f"{prefix}_gyroflow_gyro.gcsv"
    p_tel = out_dir / f"{prefix}_telemetry.csv"
    p_sum = out_dir / f"{prefix}_v3_summary.json"

    hdr_6dof = [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,yxz",
        "tscale,0.000001",
        f"gscale,{GSCALE_OUT:.9f}",
        f"ascale,{ascale:.9f}",
        "t,gx,gy,gz,ax,ay,az",
    ]
    rows_6dof = [
        f"{int(t_us[i])},{int(gx_out[i])},{int(gy_out[i])},{int(gz_out[i])},{int(ax_out[i])},{int(ay_out[i])},{int(az_out[i])}"
        for i in range(n)
    ]
    p_6dof.write_text("\n".join(hdr_6dof + rows_6dof) + "\n", encoding="ascii")

    hdr_gyro = [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,yxz",
        "tscale,0.000001",
        f"gscale,{GSCALE_OUT:.9f}",
        "t,gx,gy,gz",
    ]
    rows_gyro = [
        f"{int(t_us[i])},{int(gx_out[i])},{int(gy_out[i])},{int(gz_out[i])}"
        for i in range(n)
    ]
    p_gyro.write_text("\n".join(hdr_gyro + rows_gyro) + "\n", encoding="ascii")

    tel_lines = ["t_us,ibis_x,ibis_y,hall_l,hall_r,flen_mm,slot,delta,interp"] + [
        f"{int(t_us[i])},{int(ibis_x[i])},{int(ibis_y[i])},{int(hall_l[i])},{int(hall_r[i])},{flen_mm[i]:.1f},{int(slot[i])},{int(delta[i])},{int(interp[i])}"
        for i in range(n)
    ]
    p_tel.write_text("\n".join(tel_lines) + "\n", encoding="ascii")

    dur_s = float(t_us[-1]) / 1e6 if n > 1 and t_us[-1] > 0 else 0.0
    rate_hz = ((n - 1) / dur_s) if dur_s > 0 else 0.0
    dt_ms = np.diff(t_us) / 1000.0 if n > 1 else np.array([0.0])

    summary = {
        "input_bin": str(bin_path),
        "header": hdr,
        "prefix": prefix,
        "samples": int(n),
        "duration_s": round(dur_s, 3),
        "effective_hz": round(rate_hz, 2),
        "dejittered_hw_clock": dejittered,
        "hw_period_ms": hw_period_ms,
        "wakeup_jitter_std_ms": wakeup_jitter_std_ms,
        "dt_ms": {
            "min": round(float(np.min(dt_ms)), 2),
            "median": round(float(np.median(dt_ms)), 2),
            "max": round(float(np.max(dt_ms)), 2),
            "gaps_gt_25ms": int(np.sum(dt_ms > 25.0)),
        },
        "interpolated_ring_slots": int(np.sum(interp)),
        "max_batch_delta": int(np.max(delta)),
        "gyro_bias_raw": {"gx": bx, "gy": by, "gz": bz},
        "gscale_out_deg_s_lsb": round(math.degrees(GSCALE_OUT), 6),
        "ascale_g_lsb": round(ascale, 9),
        "ascale_source": ascale_src,
        "flen_mm_range": [round(float(flen_mm.min()), 1), round(float(flen_mm.max()), 1)],
        "ibis_ranges": {
            "ibis_x": [int(ibis_x.min()), int(ibis_x.max())],
            "ibis_y": [int(ibis_y.min()), int(ibis_y.max())],
            "hall_l": [int(hall_l.min()), int(hall_l.max())],
            "hall_r": [int(hall_r.min()), int(hall_r.max())],
        },
        "outputs": {
            "gyroflow_6dof_gcsv": str(p_6dof),
            "gyroflow_gyro_gcsv": str(p_gyro),
            "telemetry_csv": str(p_tel),
            "summary_json": str(p_sum),
        },
    }
    p_sum.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def render_with_gyroflow(
    video_path: Path,
    gcsv_path: Path,
    out_dir: Path,
    *,
    lens_profile: Path = DEFAULT_LENS_PROFILE,
    height: int = 1080,
    horizon_lock: bool = False,
) -> dict[str, Any]:
    if not GYROFLOW_EXE.exists():
        raise FileNotFoundError(f"Gyroflow.exe not found at {GYROFLOW_EXE}")
    width = 3840 if height >= 2160 else 1920
    bitrate = 65 if height >= 2160 else 35
    out_name = f"{video_path.stem}_stabilized_v3_{height}p.mp4"
    out_path = out_dir / out_name
    preset = {
        "version": 2,
        "gyro_source": {
            "imu_orientation": "yxz",
            "integration_method": 2,
            "use_gravity_vectors": bool(horizon_lock),
        },
        "stabilization": {
            "fov": 1.0,
            "method": "Default",
            "smoothing_params": [
                {"name": "smoothness", "value": 0.30},
                {"name": "smoothness_pitch", "value": 0.30},
                {"name": "smoothness_yaw", "value": 0.30},
                {"name": "smoothness_roll", "value": 0.30},
                {"name": "per_axis", "value": 0.0},
                {"name": "trim_range_only", "value": 0.0},
                {"name": "max_smoothness", "value": 1.0},
                {"name": "alpha_0_1s", "value": 0.1},
            ],
            "frame_readout_time": 33.3,
            "lens_correction_amount": 1.0,
            "adaptive_zoom_window": 4.0,
            "adaptive_zoom_center_offset": [0.0, 0.0],
            "adaptive_zoom_method": 1,
            "max_zoom": 125.0,
            "max_zoom_iterations": 5,
            "use_gravity_vectors": bool(horizon_lock),
            "horizon_lock_amount": 100.0 if horizon_lock else 0.0,
        },
    }
    preset_path = out_dir / f"{video_path.stem}_v3_preset.json"
    preset_path.write_text(json.dumps(preset, indent=2) + "\n", encoding="utf-8")
    out_params = json.dumps({
        "output_folder": str(out_dir.resolve()),
        "output_filename": out_name,
        "output_width": width,
        "output_height": height,
        "bitrate": bitrate,
        "codec": "H.264/AVC",
        "use_gpu": True,
        "audio": True,
    })
    sync_params = json.dumps({
        "do_autosync": True,
        "initial_offset": 0.0,
        "search_size": 3.0,
        "max_sync_points": 4,
    })
    cmd = [
        str(GYROFLOW_EXE),
        str(video_path),
        str(lens_profile),
        "-g", str(gcsv_path),
        "--preset", str(preset_path),
        "-p", out_params,
        "-s", sync_params,
        "-f",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    return {
        "returncode": res.returncode,
        "output_mp4": str(out_path),
        "exists": out_path.exists(),
        "size_mb": round(out_path.stat().st_size / (1024 * 1024), 2) if out_path.exists() else 0.0,
        "stdout_tail": res.stdout.splitlines()[-15:],
        "stderr_tail": res.stderr.splitlines()[-10:],
    }


def build_dynamic_zoom_project(
    video_path: Path,
    bin_path: Path,
    gcsv_6dof_path: Path,
    out_dir: Path,
    *,
    lens_profile: Path = DEFAULT_LENS_PROFILE,
    horizon_lock: bool = True,
) -> Path:
    """Create a self-contained .gyroflow project with 6DoF IMU + per-frame live focal length (dynamic zoom)."""
    if not GYROFLOW_EXE.exists():
        raise FileNotFoundError(f"Gyroflow.exe not found at {GYROFLOW_EXE}")
    preset = {
        "version": 2,
        "gyro_source": {"imu_orientation": "yxz", "integration_method": 2},
        "stabilization": {
            "fov": 1.0,
            "method": "Default",
            "smoothing_params": [
                {"name": "smoothness", "value": 0.30},
                {"name": "smoothness_pitch", "value": 0.30},
                {"name": "smoothness_yaw", "value": 0.30},
                {"name": "smoothness_roll", "value": 0.30},
                {"name": "per_axis", "value": 0.0},
                {"name": "trim_range_only", "value": 0.0},
                {"name": "max_smoothness", "value": 1.0},
                {"name": "alpha_0_1s", "value": 0.1},
            ],
            "frame_readout_time": 33.3,
            "lens_correction_amount": 1.0,
            "adaptive_zoom_window": 4.0,
            "adaptive_zoom_center_offset": [0.0, 0.0],
            "adaptive_zoom_method": 1,
            "max_zoom": 125.0,
            "max_zoom_iterations": 5,
            "horizon_lock_amount": 100.0 if horizon_lock else 0.0,
            "horizon_lock_roll": 0.0,
            "horizon_lock_integration_method": 1,
        },
    }
    p_tmp = out_dir / f"_{video_path.stem}_dz_preset.json"
    p_tmp.write_text(json.dumps(preset, indent=2) + "\n", encoding="utf-8")
    sync_params = json.dumps({"do_autosync": True, "initial_offset": 0.0, "search_size": 3.0, "max_sync_points": 4})
    subprocess.run(
        [
            str(GYROFLOW_EXE), str(video_path), str(lens_profile),
            "-g", str(gcsv_6dof_path), "--preset", str(p_tmp),
            "-s", sync_params, "--export-project", "3", "-f",
        ],
        capture_output=True, text=True, check=True,
    )
    p_tmp.unlink(missing_ok=True)
    raw_proj = out_dir / f"{video_path.stem}.gyroflow"
    proj = json.loads(raw_proj.read_text(encoding="utf-8"))
    fm = _cbor_decode(zlib.decompress(_b91_decode(proj["gyro_source"]["file_metadata"])))

    hdr, arr = load_rec3_bin(bin_path)
    t_raw = arr["dt_us"].astype(np.float64)
    if hdr["ring_overflows"] == 0 and len(arr) >= 10:
        idx_f = np.arange(1, len(arr), dtype=np.float64)
        slope, intercept = np.polyfit(idx_f, t_raw[1:], 1)
        p5_us = float(np.percentile(t_raw[1:] - (intercept + slope * idx_f), 5))
        t_clean_us = np.zeros(len(arr), dtype=np.int64)
        t_clean_us[1:] = np.rint((intercept + p5_us) + slope * idx_f).astype(np.int64)
    else:
        t_clean_us = arr["dt_us"].astype(np.int64)

    offsets = proj.get("offsets") or {}
    mean_off_ms = float(np.mean(list(offsets.values()))) if offsets else -566.5
    off_us = int(round(mean_off_ms * 1000.0))
    n_frames = int(proj["video_info"]["num_frames"])
    fps = float(proj["video_info"]["fps"] or 25.0)
    frame_us = int(round(1_000_000.0 / fps))

    lp_pos, lp_par = {}, {}
    for fi in range(n_frames):
        vid_us = fi * frame_us
        imu_us = vid_us - off_us
        k = int(np.clip(np.searchsorted(t_clean_us, imu_us), 0, len(arr) - 1))
        fl_mm = round(float(arr["flen_01mm"][k]) / 10.0, 1)
        lp_pos[vid_us] = fl_mm
        lp_par[vid_us] = {
            "focal_length": fl_mm,
            "pixel_pitch": None, "sensor_size_px": None,
            "capture_area_origin": None, "capture_area_size": None,
            "pixel_focal_length": None, "principal_point": None,
            "distortion_coefficients": [], "focus_distance": None,
            "iris_fstop": 4.0, "iris_tstop": None,
            "zoom_ring_position": None, "readout_span_rows": None,
        }
    fm["lens_positions"] = lp_pos
    fm["lens_params"] = lp_par

    cal = proj["calibration_data"]
    fx18 = cal["fisheye_params"]["camera_matrix"][0][0]
    fy18 = cal["fisheye_params"]["camera_matrix"][1][1]
    cx18 = cal["fisheye_params"]["camera_matrix"][0][2]
    cy18 = cal["fisheye_params"]["camera_matrix"][1][2]
    dc18 = cal["fisheye_params"]["distortion_coeffs"]
    cal["interpolations"] = {
        str(fl): {
            "fisheye_params": {
                "RMS_error": cal["fisheye_params"]["RMS_error"],
                "camera_matrix": [[fx18 * (fl / 18.0), 0.0, cx18], [0.0, fy18 * (fl / 18.0), cy18], [0.0, 0.0, 1.0]],
                "distortion_coeffs": dc18 if fl == 18 else [0.0, 0.0, 0.0, 0.0],
                "radial_distortion_limit": None,
            },
            "focal_length": float(fl),
            "frame_readout_time": 33.3,
        }
        for fl in [18, 24, 35, 50, 70, 105]
    }
    proj["gyro_source"]["file_metadata"] = _b91_encode(zlib.compress(_cbor_encode(fm), 9))
    proj["gyro_source"]["filepath"] = ""
    out_proj = out_dir / f"{video_path.stem}_v3_dynamic_zoom.gyroflow"
    out_proj.write_text(json.dumps(proj, indent=2) + "\n", encoding="utf-8")
    return out_proj


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert REC3V1 rec3.bin -> Gyroflow v1.3 .gcsv + optional render.")
    ap.add_argument("--dir", type=Path, required=True)
    ap.add_argument("--in-bin", type=Path, default=None)
    ap.add_argument("--prefix", type=str, default=None)
    ap.add_argument("--render-video", type=Path, default=None, help="Optional MP4 path to auto-stabilize via Gyroflow CLI.")
    ap.add_argument("--project-video", type=Path, default=None, help="Optional MP4 path to build a synced dynamic-zoom .gyroflow project.")
    ap.add_argument("--height", type=int, default=1080)
    ap.add_argument("--horizon-lock", action="store_true")
    args = ap.parse_args()

    bin_path = args.in_bin if args.in_bin is not None else (args.dir / "rec3.bin")
    summary = convert_rec3_bin(bin_path, args.dir, prefix=args.prefix)
    proj_vid = args.project_video or args.render_video
    if proj_vid is not None:
        gcsv6 = Path(summary["outputs"]["gyroflow_6dof_gcsv"])
        proj_path = build_dynamic_zoom_project(
            proj_vid, bin_path, gcsv6, args.dir, horizon_lock=args.horizon_lock
        )
        summary["outputs"]["dynamic_zoom_gyroflow"] = str(proj_path)
    if args.render_video is not None:
        # Always prefer 6DoF (gyro + accel) so Horizon Lock works cleanly without flipping!
        gcsv = Path(summary["outputs"]["gyroflow_6dof_gcsv"])
        summary["gyroflow_render"] = render_with_gyroflow(
            args.render_video, gcsv, args.dir, height=args.height, horizon_lock=args.horizon_lock
        )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
