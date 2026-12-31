#!/usr/bin/env python3
"""Offline multi-clip matcher & batch Gyroflow exporter for ILCE-6600 REC4V1 sessions.

Takes a pulled v4 session directory (c00.bin, c01.bin, ..., session_index.json)
and an optional directory of MP4 clips (e.g. PRIVATE/M4ROOT/CLIP/ copied from SD).

1. Matches each REC4V1 gyro clip to its corresponding Cxxxx.MP4 chronologically by
   duration (accounting for the verified ~0.566 s IMG_REC_FLAG pre-roll!).
2. Exports per-clip 6DoF .gcsv (using ibis_gyroflow.py automatically when ibis_en == 1
   and an IBIS calibration profile is provided).
3. Writes a clean batch_manifest.json (and optional /GYROLOG/ sidecar folder copy).
"""
from __future__ import annotations

import argparse
import json
import math
import shutil
from pathlib import Path
from typing import Any

import numpy as np

from ibis_gyroflow import (
    DEFAULT_PREROLL_S,
    GSCALE_OUT,
    SCALE_PITCH,
    SCALE_ROLL,
    SCALE_YAW,
    dejitter_timestamps_us,
    export_ibis_gcsv,
    load_rec_bin,
    quiet_window_stats,
)


def probe_mp4_duration_s(mp4_path: Path) -> float:
    import av  # type: ignore

    with av.open(str(mp4_path)) as c:
        if c.duration is not None:
            return float(c.duration) / 1_000_000.0
        s = c.streams.video[0]
        if s.duration is not None and s.time_base is not None:
            return float(s.duration * s.time_base)
    return 0.0


DEFAULT_REC_OVERHEAD_S = 1.45  # ~0.57s pre-roll + ~0.88s post-roll MP4 flush observed on C0014/C0015


def match_clips_by_duration(
    gyro_clips: list[dict[str, Any]],
    video_clips: list[dict[str, Any]],
    *,
    preroll_s: float = DEFAULT_REC_OVERHEAD_S,
    tolerance_s: float = 2.0,
) -> list[dict[str, Any]]:
    """Monotonic greedy match preserving recording order.

    Matches clip durations: video_dur ≈ gyro_dur - preroll_s (within tolerance_s).
    """
    matches: list[dict[str, Any]] = []
    v_cursor = 0
    for g in gyro_clips:
        g_dur = float(g["duration_s"])
        best_idx = None
        best_err = None
        for vi in range(v_cursor, len(video_clips)):
            v_dur = float(video_clips[vi]["duration_s"])
            err = abs((g_dur - preroll_s) - v_dur)
            err_pre = abs((g_dur - DEFAULT_PREROLL_S) - v_dur)
            err_raw = abs(g_dur - v_dur)
            eff_err = min(err, err_pre, err_raw)
            if eff_err <= tolerance_s and (best_err is None or eff_err < best_err):
                best_err = eff_err
                best_idx = vi
        if best_idx is not None:
            matches.append({
                "gyro": g,
                "video": video_clips[best_idx],
                "dur_err_s": round(float(best_err), 3),
            })
            v_cursor = best_idx + 1
        else:
            matches.append({"gyro": g, "video": None, "dur_err_s": None})
    return matches


def _export_plain_6dof_gcsv(bin_path: Path, out_dir: Path, prefix: str) -> dict[str, Any]:
    hdr, arr = load_rec_bin(bin_path)
    t_us, dejit, hw_period_ms = dejitter_timestamps_us(hdr, arr)
    bx, by, bz, ascale, ascale_src = quiet_window_stats(arr)
    n = len(arr)

    gx_out = np.rint(SCALE_PITCH * (arr["gx"].astype(np.float64) - bx) / GSCALE_OUT).astype(np.int64)
    gy_out = np.rint(SCALE_YAW * (arr["gy"].astype(np.float64) - by) / GSCALE_OUT).astype(np.int64)
    gz_out = np.rint(SCALE_ROLL * (arr["gz"].astype(np.float64) - bz) / GSCALE_OUT).astype(np.int64)
    ax_out = np.rint(arr["ay"].astype(np.float64)).astype(np.int64)
    ay_out = np.rint(arr["ax"].astype(np.float64)).astype(np.int64)
    az_out = np.rint(arr["az"].astype(np.float64)).astype(np.int64)

    out_gcsv = out_dir / f"{prefix}_gyroflow_6dof.gcsv"
    lines = [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,yxz",
        "tscale,0.000001",
        f"gscale,{GSCALE_OUT:.9f}",
        f"ascale,{ascale:.9f}",
        "t,gx,gy,gz,ax,ay,az",
    ] + [
        f"{int(t_us[i])},{int(gx_out[i])},{int(gy_out[i])},{int(gz_out[i])},{int(ax_out[i])},{int(ay_out[i])},{int(az_out[i])}"
        for i in range(n)
    ]
    out_gcsv.write_text("\n".join(lines) + "\n", encoding="ascii")
    return {
        "output_gcsv": str(out_gcsv),
        "samples": n,
        "dejittered_hw_clock": dejit,
        "hw_period_ms": hw_period_ms,
        "ibis_en": hdr["ibis_en"],
        "ibis_subtraction_applied": False,
        "ascale_source": ascale_src,
        "gscale_deg_s_lsb": round(math.degrees(GSCALE_OUT), 6),
    }


def process_session(
    session_dir: Path,
    *,
    video_dir: Path | None = None,
    out_dir: Path | None = None,
    ibis_cal_json: Path | None = None,
    manual_focal_mm: float | None = None,
    copy_gyrolog_dir: Path | None = None,
    preroll_s: float = DEFAULT_PREROLL_S,
) -> dict[str, Any]:
    out = out_dir if out_dir is not None else (session_dir / "exports")
    out.mkdir(parents=True, exist_ok=True)

    bin_files = sorted(list(session_dir.glob("c*.bin")) + list(session_dir.glob("G*.R5")) + list(session_dir.glob("g*.r5")))
    # Deduplicate on case-insensitive filesystems (Windows)
    seen_p: set[str] = set()
    uniq_bins: list[Path] = []
    for bf in bin_files:
        k = str(bf.resolve()).lower()
        if k not in seen_p:
            seen_p.add(k)
            uniq_bins.append(bf)
    bin_files = uniq_bins
    gyro_clips: list[dict[str, Any]] = []
    for bf in bin_files:
        hdr, arr = load_rec_bin(bf)
        dur_s = float(arr["dt_us"][-1]) / 1e6 if len(arr) > 0 else 0.0
        gyro_clips.append({
            "bin_path": str(bf),
            "clip_idx": hdr["clip_idx"],
            "samples": hdr["samples"],
            "duration_s": round(dur_s, 3),
            "ibis_en": hdr["ibis_en"],
            "ibis_oss_mode": hdr["ibis_oss_mode"],
            "lens_manual": hdr["lens_manual"],
            "flen_range_mm": [hdr["flen_min_mm"], hdr["flen_max_mm"]],
        })

    video_clips: list[dict[str, Any]] = []
    if video_dir is not None and video_dir.exists():
        mp4s = sorted(
            [p for p in video_dir.glob("*.MP4") if "stabilized" not in p.name.lower()],
            key=lambda p: p.name,
        )
        for mp in mp4s:
            video_clips.append({
                "video_path": str(mp),
                "stem": mp.stem,
                "duration_s": round(probe_mp4_duration_s(mp), 3),
            })

    paired = match_clips_by_duration(gyro_clips, video_clips, preroll_s=preroll_s) if video_clips else [
        {"gyro": g, "video": None, "dur_err_s": None} for g in gyro_clips
    ]

    results: list[dict[str, Any]] = []
    for item in paired:
        g = item["gyro"]
        v = item["video"]
        bf = Path(g["bin_path"])
        prefix = v["stem"] if v is not None else f"clip_{g['clip_idx']:02d}"
        if g["ibis_en"] == 1 and ibis_cal_json is not None:
            exp = export_ibis_gcsv(
                bf, out, prefix=prefix, cal_json=ibis_cal_json, manual_focal_mm=manual_focal_mm
            )
        else:
            exp = _export_plain_6dof_gcsv(bf, out, prefix)

        if copy_gyrolog_dir is not None:
            copy_gyrolog_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(exp["output_gcsv"], copy_gyrolog_dir / Path(exp["output_gcsv"]).name)
            shutil.copy2(bf, copy_gyrolog_dir / f"{prefix}.rec4")

        results.append({
            "prefix": prefix,
            "matched_video": v["video_path"] if v else None,
            "duration_error_s": item["dur_err_s"],
            "gyro_clip": g,
            "export": exp,
        })

    manifest = {
        "session_dir": str(session_dir),
        "video_dir": str(video_dir) if video_dir else None,
        "out_dir": str(out),
        "clip_count": len(results),
        "matched_count": sum(1 for r in results if r["matched_video"] is not None),
        "clips": results,
    }
    (out / "batch_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description="Batch-match REC4V1 clips to SD MP4s and export Gyroflow .gcsv files.")
    ap.add_argument("--session-dir", type=Path, required=True)
    ap.add_argument("--video-dir", type=Path, default=None)
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--ibis-cal-json", type=Path, default=None)
    ap.add_argument("--manual-focal-mm", type=float, default=None)
    ap.add_argument("--copy-gyrolog-dir", type=Path, default=None, help="Optional host-side /GYROLOG/ sidecar folder.")
    args = ap.parse_args()

    res = process_session(
        args.session_dir,
        video_dir=args.video_dir,
        out_dir=args.out_dir,
        ibis_cal_json=args.ibis_cal_json,
        manual_focal_mm=args.manual_focal_mm,
        copy_gyrolog_dir=args.copy_gyrolog_dir,
    )
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
