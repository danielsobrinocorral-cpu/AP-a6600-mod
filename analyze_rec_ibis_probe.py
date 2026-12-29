#!/usr/bin/env python3
"""Offline analyzer for ILCE-6600 PRB1V1 probe captures (probe.bin + scan_report.txt).

Reports:
  1. Resolved 38114_05.2021081001 physical addresses for REC flags, IBIS config, zoom, lens shift.
  2. Exact transition timeline for every candidate REC-active flag (IMG_REC, MovieStart0/1, MOVREC_MODE).
  3. Measured hardware RING_16X10_PA update rate (Hz) and max slots per poll wakeup.
  4. Live focal length (electronic lens 0.1 mm + RING_16X10 mm) and Lens OSS shift X/Y activity.
  5. Optional Gyroflow v1.3 .gcsv export (auto-trimmed to detected REC window if present).
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

import numpy as np

MAGIC = b"PRB1V1\n\x00"
GSCALE_OUT = 0.000250000
SCALE_PITCH = -0.001320
SCALE_YAW = -0.001223
SCALE_ROLL = +0.000379
DEFAULT_ACCEL_1G = 16167.0


def load_probe_bin(path: Path) -> tuple[dict[str, Any], np.ndarray]:
    blob = path.read_bytes()
    vals = struct.unpack_from("<8s14I", blob, 0)
    magic = vals[0]
    if magic != MAGIC:
        raise ValueError(f"Bad magic in {path}: {magic!r}")
    samples, sample_bytes = vals[1], vals[2]
    if sample_bytes != 32:
        raise ValueError(f"Unexpected sample_bytes={sample_bytes} (expected 32)")
    expected = 64 + samples * sample_bytes
    if len(blob) != expected:
        raise ValueError(f"Size mismatch: {len(blob)} != {expected}")
    dt = np.dtype([
        ("dt_us", "<u4"),
        ("gx", "<i2"), ("gy", "<i2"), ("gz", "<i2"),
        ("ax", "<i2"), ("ay", "<i2"), ("az", "<i2"),
        ("ibis_x", "<i2"), ("ibis_y", "<i2"),
        ("lens_sx", "<i2"), ("lens_sy", "<i2"),
        ("lens_flen_01mm", "<u2"), ("ring_flen_mm", "<u2"),
        ("img_rec_flag", "<u1"), ("packed_flags", "<u1"),
        ("movrec_mode", "<u1"), ("ring_idx_delta", "<u1"),
    ])
    arr = np.frombuffer(blob, dtype=dt, count=samples, offset=64)
    hdr = {
        "samples": int(samples),
        "sample_bytes": int(sample_bytes),
        "duration_us": int(vals[3]),
        "total_ring_adv": int(vals[4]),
        "addresses_pa": {
            "img_rec_flag_pa": hex(vals[5]),
            "img_4k_flag_pa": hex(vals[6]),
            "img_mov_therm_pa": hex(vals[7]),
            "ibis_cfg_pa": hex(vals[8]),
            "lens_manual_pa": hex(vals[9]),
            "lens_flen_pa": hex(vals[10]),
            "lens_shift_pa": hex(vals[11]),
            "seq_ctx_pa": hex(vals[12]),
            "ring_16x10_pa": hex(vals[13]),
            "mcu_pkt1_pa": hex(vals[14]),
        },
    }
    return hdr, arr


def transitions(t_s: np.ndarray, sig: np.ndarray) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if len(sig) == 0:
        return out
    prev = int(sig[0])
    out.append({"t_s": round(float(t_s[0]), 4), "idx": 0, "val": prev})
    for i in range(1, len(sig)):
        cur = int(sig[i])
        if cur != prev:
            out.append({"t_s": round(float(t_s[i]), 4), "idx": int(i), "from": prev, "val": cur})
            prev = cur
    return out


def analyze_probe(in_dir: Path, bin_path: Path | None = None, export_gcsv: bool = True) -> dict[str, Any]:
    bp = bin_path if bin_path is not None else (in_dir / "probe.bin")
    hdr, arr = load_probe_bin(bp)
    n = len(arr)
    t_us = arr["dt_us"].astype(np.int64)
    t_s = t_us / 1e6
    dur_s = float(t_s[-1] - t_s[0]) if n > 1 else 0.0
    poll_hz = ((n - 1) / dur_s) if dur_s > 0 else 0.0

    ridx = (arr["ring_idx_delta"] & 0x0F).astype(np.int64)
    rdelta = ((arr["ring_idx_delta"] >> 4) & 0x0F).astype(np.int64)
    ring_hz = (hdr["total_ring_adv"] / dur_s) if dur_s > 0 else 0.0
    dt_ms = np.diff(t_us) / 1000.0 if n > 1 else np.array([0.0])

    pf = arr["packed_flags"]
    m0 = (pf & 1).astype(np.int64)
    m1 = ((pf >> 1) & 1).astype(np.int64)
    f4k = ((pf >> 2) & 1).astype(np.int64)
    lman = ((pf >> 3) & 1).astype(np.int64)
    iben = ((pf >> 4) & 1).astype(np.int64)
    ossm = ((pf >> 5) & 7).astype(np.int64)
    img_rec = arr["img_rec_flag"].astype(np.int64)
    movrec = arr["movrec_mode"].astype(np.int64)

    flen_mm = arr["lens_flen_01mm"].astype(np.float64) / 10.0
    rflen_mm = arr["ring_flen_mm"].astype(np.int64)

    rec_signals = {
        "img_rec_flag": transitions(t_s, img_rec),
        "movie_therm_0": transitions(t_s, m0),
        "movie_therm_1": transitions(t_s, m1),
        "seq_movrec_mode": transitions(t_s, movrec),
    }

    # Check if any REC signal showed a clean 0 -> non-zero -> 0 pulse
    rec_windows: dict[str, Any] = {}
    for name, sig in [("img_rec_flag", img_rec), ("movie_therm_0", m0), ("seq_movrec_mode", movrec)]:
        nz = np.flatnonzero(sig != 0)
        if len(nz) > 0:
            i0, i1 = int(nz[0]), int(nz[-1])
            rec_windows[name] = {
                "active_samples": int(len(nz)),
                "start_s": round(float(t_s[i0]), 4),
                "end_s": round(float(t_s[i1]), 4),
                "duration_s": round(float(t_s[i1] - t_s[i0]), 4),
            }

    # Determine if 16 hardware slots easily cover worst-case poll gap
    worst_gap_s = float(np.max(dt_ms)) / 1000.0
    slots_needed_at_worst_gap = round(ring_hz * worst_gap_s, 2) if ring_hz > 0 else 0.0

    summary: dict[str, Any] = {
        "probe_bin": str(bp),
        "samples": int(n),
        "duration_s": round(dur_s, 3),
        "poll_hz": round(poll_hz, 2),
        "poll_dt_ms": {
            "min": round(float(np.min(dt_ms)), 2),
            "median": round(float(np.median(dt_ms)), 2),
            "p95": round(float(np.percentile(dt_ms, 95)), 2),
            "max": round(float(np.max(dt_ms)), 2),
            "gaps_gt_25ms": int(np.sum(dt_ms > 25.0)),
        },
        "hardware_ring": {
            "total_advances": int(hdr["total_ring_adv"]),
            "estimated_hz": round(ring_hz, 2),
            "max_delta_per_poll": int(np.max(rdelta)) if n > 1 else 0,
            "unique_indices_seen": int(len(set(ridx.tolist()))),
            "ring_capacity_ms": round(16000.0 / ring_hz, 1) if ring_hz > 0 else None,
            "slots_needed_at_worst_gap": slots_needed_at_worst_gap,
            "ring_covers_worst_gap": bool(slots_needed_at_worst_gap < 15.0) if ring_hz > 0 else False,
        },
        "addresses_pa": hdr["addresses_pa"],
        "rec_transitions": rec_signals,
        "rec_windows": rec_windows,
        "camera_flags": {
            "is_4k_vals": sorted(set(f4k.tolist())),
            "lens_manual_vals": sorted(set(lman.tolist())),
            "ibis_enable_vals": sorted(set(iben.tolist())),
            "ibis_oss_mode_vals": sorted(set(ossm.tolist())),
        },
        "zoom_and_lens_oss": {
            "lens_flen_mm_range": [round(float(flen_mm.min()), 1), round(float(flen_mm.max()), 1)],
            "lens_flen_transitions": transitions(t_s, arr["lens_flen_01mm"]),
            "ring_flen_mm_range": [int(rflen_mm.min()), int(rflen_mm.max())],
            "ibis_x_range": [int(arr["ibis_x"].min()), int(arr["ibis_x"].max())],
            "ibis_y_range": [int(arr["ibis_y"].min()), int(arr["ibis_y"].max())],
            "lens_sx_range": [int(arr["lens_sx"].min()), int(arr["lens_sx"].max())],
            "lens_sy_range": [int(arr["lens_sy"].min()), int(arr["lens_sy"].max())],
        },
    }

    if export_gcsv and n >= 5:
        gx_r = arr["gx"].astype(np.float64)
        gy_r = arr["gy"].astype(np.float64)
        gz_r = arr["gz"].astype(np.float64)
        win = min(50, max(4, n // 4))
        best_i = 0
        best_v = None
        for i in range(0, max(1, n - win + 1)):
            v = float(np.var(gx_r[i:i+win]) + np.var(gy_r[i:i+win]) + np.var(gz_r[i:i+win]))
            if best_v is None or v < best_v:
                best_v = v
                best_i = i
        qw = slice(best_i, best_i + win)
        bx, by, bz = float(np.median(gx_r[qw])), float(np.median(gy_r[qw])), float(np.median(gz_r[qw]))
        gx_out = np.rint(SCALE_PITCH * (gx_r - bx) / GSCALE_OUT).astype(np.int64)
        gy_out = np.rint(SCALE_YAW * (gy_r - by) / GSCALE_OUT).astype(np.int64)
        gz_out = np.rint(SCALE_ROLL * (gz_r - bz) / GSCALE_OUT).astype(np.int64)

        # Prefer auto-trimming to img_rec_flag if it had a clean window
        trim_idx = 0
        end_idx = n
        if "img_rec_flag" in rec_windows and rec_windows["img_rec_flag"]["active_samples"] >= 5:
            nz = np.flatnonzero(img_rec != 0)
            trim_idx, end_idx = int(nz[0]), int(nz[-1]) + 1
        t0_us = int(t_us[trim_idx])
        gcsv_lines = [
            "GYROFLOW IMU LOG",
            "version,1.3",
            "id,ILCE-6600",
            "orientation,yxz",
            "tscale,0.000001",
            f"gscale,{GSCALE_OUT:.9f}",
            "t,gx,gy,gz",
        ] + [
            f"{int(t_us[i] - t0_us)},{int(gx_out[i])},{int(gy_out[i])},{int(gz_out[i])}"
            for i in range(trim_idx, end_idx)
        ]
        gcsv_path = in_dir / "probe_gyro.gcsv"
        gcsv_path.write_text("\n".join(gcsv_lines) + "\n", encoding="ascii")
        summary["exported_gcsv"] = {
            "path": str(gcsv_path),
            "trimmed_to_rec": bool(trim_idx > 0 or end_idx < n),
            "samples": int(end_idx - trim_idx),
        }

    (in_dir / "probe_analysis.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze PRB1V1 REC/IBIS/Zoom/Ring probe capture.")
    ap.add_argument("--dir", type=Path, required=True)
    ap.add_argument("--in-bin", type=Path, default=None)
    args = ap.parse_args()
    res = analyze_probe(args.dir, bin_path=args.in_bin)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
