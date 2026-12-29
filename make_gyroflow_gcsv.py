#!/usr/bin/env python3
"""Offline converter: ILCE-6600 IMU6V1 binary (imu6.bin) -> Gyroflow v1.3 .gcsv + IBIS CSV.

Applies verified 18 mm right-handed camera-frame calibration (+X Right, +Y Down, +Z Forward):
  Gyro (unified isotropic GSCALE_OUT = 0.000250000 rad/s/LSB):
    gx_out (pitch_UP)  = -0.001320 * (gx_raw - bx) / GSCALE_OUT
    gy_out (yaw_RIGHT) = -0.001223 * (gy_raw - by) / GSCALE_OUT
    gz_out (roll_CW)   = +0.000379 * (gz_raw - bz) / GSCALE_OUT
  Accelerometer (proper acceleration in same right-handed camera frame):
    ax_out (+X Right)   = +ay_raw (pkt1 +0x5C)
    ay_out (+Y Down)    = +ax_raw (pkt1 +0x5A, reads -1g upright)
    az_out (+Z Forward) = +az_raw (pkt1 +0x5E)
"""
from __future__ import annotations

import argparse
import json
import math
import struct
from pathlib import Path
from typing import Any

import numpy as np

MAGIC = b"IMU6V1\n\x00"
GSCALE_OUT = 0.000250000
SCALE_PITCH = -0.001320
SCALE_YAW = -0.001223
SCALE_ROLL = +0.000379
DEFAULT_ACCEL_1G = 16167.0


def load_imu6_bin(path: Path) -> tuple[dict[str, Any], np.ndarray]:
    blob = path.read_bytes()
    magic, max_samples, sample_bytes, pkt1_pa, pkt3_pa, dur_us, pkt3_nz = struct.unpack_from("<8sIIIIII", blob, 0)
    if magic != MAGIC:
        raise ValueError(f"Bad magic in {path}: {magic!r}")
    if sample_bytes != 24:
        raise ValueError(f"Unexpected sample_bytes={sample_bytes} (expected 24)")
    expected = 32 + max_samples * sample_bytes
    if len(blob) != expected:
        raise ValueError(f"Size mismatch: {len(blob)} != {expected}")
    dt = np.dtype([
        ("dt_us", "<u4"),
        ("gx", "<i2"), ("gy", "<i2"), ("gz", "<i2"),
        ("ax", "<i2"), ("ay", "<i2"), ("az", "<i2"),
        ("ibis_x", "<i2"), ("ibis_y", "<i2"),
        ("hall_l", "<i2"), ("hall_r", "<i2"),
    ])
    arr = np.frombuffer(blob, dtype=dt, count=max_samples, offset=32)
    hdr = {
        "samples": int(max_samples),
        "sample_bytes": int(sample_bytes),
        "pkt1_pa": hex(pkt1_pa),
        "pkt3_pa": hex(pkt3_pa),
        "duration_us": int(dur_us),
        "pkt3_nz": int(pkt3_nz),
    }
    return hdr, arr


def convert_imu6_bin(
    bin_path: Path,
    out_dir: Path,
    prefix: str | None = None,
    trim_start_s: float = 0.0,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    hdr, arr = load_imu6_bin(bin_path)
    if len(arr) == 0:
        raise ValueError("Empty imu6.bin")

    if not prefix:
        mp4s = sorted(out_dir.glob("*.MP4"), key=lambda p: p.stat().st_mtime, reverse=True)
        prefix = mp4s[0].stem if mp4s else "capture"

    trim_us = int(round(max(0.0, trim_start_s) * 1e6))
    if trim_us > 0:
        keep = arr["dt_us"].astype(np.int64) >= trim_us
        arr = arr[keep]
        if len(arr) == 0:
            raise ValueError(f"trim_start_s={trim_start_s} removed all samples")

    n = len(arr)
    t_us = arr["dt_us"].astype(np.int64) - trim_us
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

    # Quietest window for resting gyro bias and quiet 1g accelerometer magnitude
    win = min(50, max(5, n // 10))
    step = max(1, win // 10)
    best_var = None
    best_i = 0
    if n <= win:
        best_i = 0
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

    # Unified right-handed camera frame (X=pitch_UP, Y=yaw_RIGHT, Z=roll_CW)
    gx_out = np.rint(SCALE_PITCH * (gx_r - bx) / GSCALE_OUT).astype(np.int64)
    gy_out = np.rint(SCALE_YAW * (gy_r - by) / GSCALE_OUT).astype(np.int64)
    gz_out = np.rint(SCALE_ROLL * (gz_r - bz) / GSCALE_OUT).astype(np.int64)

    # Accelerometer mapped to same right-handed camera frame (+X Right, +Y Down, +Z Forward)
    ax_out = np.rint(ay_r).astype(np.int64)
    ay_out = np.rint(ax_r).astype(np.int64)
    az_out = np.rint(az_r).astype(np.int64)

    p_6dof = out_dir / f"{prefix}_gyroflow_6dof.gcsv"
    p_gyro = out_dir / f"{prefix}_gyroflow_gyro.gcsv"
    p_ibis = out_dir / f"{prefix}_ibis_channels.csv"
    p_sum = out_dir / f"{prefix}_imu_summary.json"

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

    ibis_lines = ["t_us,ibis_x,ibis_y,hall_l,hall_r"] + [
        f"{int(t_us[i])},{int(ibis_x[i])},{int(ibis_y[i])},{int(hall_l[i])},{int(hall_r[i])}"
        for i in range(n)
    ]
    p_ibis.write_text("\n".join(ibis_lines) + "\n", encoding="ascii")

    dur_s = float(t_us[-1]) / 1e6 if n > 1 and t_us[-1] > 0 else 0.0
    rate_hz = (n / dur_s) if dur_s > 0 else 0.0
    clipped = {
        "gx_abs_ge_1950": int(np.sum(np.abs(gx_r) >= 1950)),
        "gy_abs_ge_1950": int(np.sum(np.abs(gy_r) >= 1950)),
        "gz_le_150_or_ge_3800": int(np.sum((gz_r <= 150) | (gz_r >= 3800))),
    }
    summary = {
        "input_bin": str(bin_path),
        "header": hdr,
        "prefix": prefix,
        "trim_start_s": round(trim_us / 1e6, 4),
        "samples": int(n),
        "duration_s": round(dur_s, 3),
        "rate_hz": round(rate_hz, 2),
        "quiet_window_s": [round(float(t_us[best_i]) / 1e6, 3), round(float(t_us[best_i + win - 1]) / 1e6, 3)],
        "gyro_bias_raw": {"gx": bx, "gy": by, "gz": bz},
        "gscale_out_rad_s_lsb": GSCALE_OUT,
        "gscale_out_deg_s_lsb": round(math.degrees(GSCALE_OUT), 6),
        "accel_mag_quiet_lsb": round(a_mag_quiet, 2),
        "ascale_g_lsb": round(ascale, 9),
        "ascale_source": ascale_src,
        "near_clipped_samples": clipped,
        "ibis_ranges": {
            "ibis_x": [int(ibis_x.min()), int(ibis_x.max())],
            "ibis_y": [int(ibis_y.min()), int(ibis_y.max())],
            "hall_l": [int(hall_l.min()), int(hall_l.max())],
            "hall_r": [int(hall_r.min()), int(hall_r.max())],
        },
        "outputs": {
            "gyroflow_6dof_gcsv": str(p_6dof),
            "gyroflow_gyro_gcsv": str(p_gyro),
            "ibis_channels_csv": str(p_ibis),
            "summary_json": str(p_sum),
        },
    }
    p_sum.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert IMU6V1 imu6.bin to Gyroflow v1.3 .gcsv + IBIS CSV.")
    ap.add_argument("--dir", type=Path, required=True, help="Directory containing imu6.bin and optional MP4.")
    ap.add_argument("--in-bin", type=Path, default=None)
    ap.add_argument("--prefix", type=str, default=None)
    ap.add_argument("--trim-start-s", type=float, default=0.0, help="Drop samples before this time (s) and rebase t=0.")
    args = ap.parse_args()

    bin_path = args.in_bin if args.in_bin is not None else (args.dir / "imu6.bin")
    summary = convert_imu6_bin(bin_path, args.dir, prefix=args.prefix, trim_start_s=args.trim_start_s)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
