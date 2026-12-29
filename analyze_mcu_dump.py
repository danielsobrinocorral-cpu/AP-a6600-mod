#!/usr/bin/env python3
"""Offline analyzer for 5-packet (640 B) ILCE-6600 mcu_dump.bin paired with MP4 video.

Scans every 2-byte aligned offset 0x00..0x7E in all 5 packets (pkt0..pkt4) as BE16 & LE16
(both signed and unsigned), ranks all live changing channels, and computes Pearson correlations
against 3-DoF optical rotation (pitch_UP, yaw_RIGHT, roll_CW) and optical-minus-gyro residuals.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

import av
import numpy as np

PORT = Path(__file__).resolve().parent
if str(PORT) not in sys.path:
    sys.path.insert(0, str(PORT))

import proper_gyro_cal as pc  # noqa: E402

DEFAULT_DIR = PORT / "mcu_dump_run6"
MAGIC = b"MCUDMP1\n"


def load_mcu_dump(path: Path) -> tuple[dict, np.ndarray, np.ndarray]:
    blob = path.read_bytes()
    magic, n_samples, blk_bytes, blk_pa, pkt3_off, dur_us, pkt3_nz = struct.unpack_from("<8sIIIIII", blob, 0)
    if magic != MAGIC:
        raise ValueError(f"Bad magic in {path}: {magic!r}")
    stride = 4 + blk_bytes
    expected = 32 + n_samples * stride
    if len(blob) != expected:
        raise ValueError(f"Size mismatch: {len(blob)} != {expected}")
    t_s = np.zeros(n_samples, dtype=np.float64)
    blks = np.zeros((n_samples, blk_bytes), dtype=np.uint8)
    for i in range(n_samples):
        off = 32 + i * stride
        t_s[i] = struct.unpack_from("<I", blob, off)[0] / 1e6
        blks[i] = np.frombuffer(blob, dtype=np.uint8, count=blk_bytes, offset=off + 4)
    hdr = {
        "n_samples": int(n_samples),
        "blk_bytes": int(blk_bytes),
        "blk_pa": hex(blk_pa),
        "pkt3_off": hex(pkt3_off),
        "duration_us": int(dur_us),
        "pkt3_nz": int(pkt3_nz),
    }
    return hdr, t_s, blks


def main() -> None:
    ap = argparse.ArgumentParser(description="Analyze 5-packet (640 B) mcu_dump.bin against MP4 optical motion.")
    ap.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    ap.add_argument("--video", type=Path, default=None)
    ap.add_argument("--focal-mm", type=float, default=18.0)
    ap.add_argument("--sensor-width-mm", type=float, default=23.5)
    args = ap.parse_args()

    D = args.dir
    dump_path = D / "mcu_dump.bin"
    hdr, t_g, blks = load_mcu_dump(dump_path)
    print(f"MCU dump: {hdr['n_samples']} samples, dur={t_g[-1]:.2f}s ({hdr['n_samples']/max(t_g[-1],1e-6):.2f} Hz), blk_pa={hdr['blk_pa']}")

    if args.video is not None:
        video_path = args.video
    else:
        mp4s = sorted(D.glob("*.MP4"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not mp4s:
            raise FileNotFoundError(f"No *.MP4 found in {D}")
        video_path = mp4s[0]

    f_px = pc.W_SMALL * (args.focal_mm / args.sensor_width_mm)
    cx, cy = pc.W_SMALL / 2.0, pc.H_SMALL / 2.0
    print(f"Video: {video_path} (f_px={f_px:.3f} @ {args.focal_mm:.1f} mm)")

    c = av.open(str(video_path))
    fps = float(c.streams.video[0].average_rate)
    frames = [np.asarray(f.to_image().convert("L").resize((pc.W_SMALL, pc.H_SMALL)), dtype=np.float32) for f in c.decode(video=0)]
    c.close()

    ys, xs = np.mgrid[pc.BORDER : pc.H_SMALL - pc.BORDER, pc.BORDER : pc.W_SMALL - pc.BORDER]
    u_int = ((xs - cx) / f_px).astype(np.float64).ravel()
    v_int = ((ys - cy) / f_px).astype(np.float64).ravel()
    rc = np.deg2rad(np.array([-12, -9, -6, -4, -2, -1, 0, 1, 2, 4, 6, 9, 12], dtype=np.float64))

    n_pairs = len(frames) - 1
    omega_opt = np.zeros((n_pairs, 3), dtype=np.float64)
    mads = np.zeros(n_pairs, dtype=np.float64)
    for i in range(n_pairs):
        a, b = frames[i], frames[i + 1]
        gx_b = np.gradient(b, axis=1).astype(np.float32)
        gy_b = np.gradient(b, axis=0).astype(np.float32)
        a_int = a[pc.BORDER : pc.H_SMALL - pc.BORDER, pc.BORDER : pc.W_SMALL - pc.BORDER].astype(np.float64).ravel()
        th, mad = pc.solve_frame_pair(a, b, gx_b, gy_b, u_int, v_int, a_int, f_px, cx, cy, rc)
        omega_opt[i] = th * fps
        mads[i] = mad
    t_vid = (np.arange(n_pairs, dtype=np.float64) + 0.5) / fps

    # Extract known pkt3 (+0x180) +0x2A/+0x2C BE16 signed gyro for lag alignment
    p3 = blks[:, 0x180:0x200]
    gx_ref = np.array([struct.unpack_from(">h", row.tobytes(), 0x2A)[0] for row in p3], dtype=np.float64)
    gy_ref = np.array([struct.unpack_from(">h", row.tobytes(), 0x2C)[0] for row in p3], dtype=np.float64)

    def score_lag(lag: float) -> float:
        tv = t_vid + lag
        m = (tv >= t_g[0]) & (tv <= t_g[-1]) & (mads < 25.0)
        if int(m.sum()) < 60:
            return -1.0
        gi_x = np.interp(tv[m], t_g, gx_ref)
        gi_y = np.interp(tv[m], t_g, gy_ref)
        return pc.safe_corr(omega_opt[m, 0], gi_x) ** 2 + pc.safe_corr(omega_opt[m, 1], gi_y) ** 2

    best_c = (-1.0, 0.0)
    for lag in np.linspace(-20.0, 20.0, 801):
        sc = score_lag(float(lag))
        if sc > best_c[0]:
            best_c = (sc, float(lag))
    best = best_c
    for lag in np.linspace(best_c[1] - 0.25, best_c[1] + 0.25, 251):
        sc = score_lag(float(lag))
        if sc > best[0]:
            best = (sc, float(lag))
    best_lag = best[1]
    print(f"Best lag from pkt3+0x2A/0x2C: t_mcu = t_vid + {best_lag:+.3f} s (score={best[0]:.4f})")

    tv = t_vid + best_lag
    m = (tv >= t_g[0]) & (tv <= t_g[-1]) & (mads < 25.0)
    tvc = tv[m]
    v_fit = omega_opt[m]
    gxr_i = np.interp(tvc, t_g, gx_ref)
    gyr_i = np.interp(tvc, t_g, gy_ref)
    fit_p = pc.fit_affine_1d(gxr_i, v_fit[:, 0])
    fit_y = pc.fit_affine_1d(gyr_i, v_fit[:, 1])
    res_pitch = v_fit[:, 0] - (fit_p["signed_scale_rad_s_lsb"] * gxr_i + fit_p["intercept_rad_s"])
    res_yaw = v_fit[:, 1] - (fit_y["signed_scale_rad_s_lsb"] * gyr_i + fit_y["intercept_rad_s"])
    # Quietest window in pkt3 ref
    ref_arr = np.column_stack((t_g, gx_ref, gy_ref, np.zeros_like(gx_ref)))
    _, q0, q1 = pc.quietest_medians(ref_arr, win=min(15, max(5, len(t_g) // 10)))
    qm = (t_g >= q0) & (t_g <= q1)

    # Scan all 5 packets x 64 16-bit offsets in BE16/LE16 signed & unsigned
    findings: list[dict] = []
    for pkt in range(5):
        pbytes = blks[:, pkt * 128 : (pkt + 1) * 128]
        for off in range(0, 128, 2):
            raw_pair = pbytes[:, off : off + 2].tobytes()
            for fmt_name, dtype in (("be_s16", ">i2"), ("be_u16", ">u2"), ("le_s16", "<i2"), ("le_u16", "<u2")):
                arr = np.frombuffer(raw_pair, dtype=dtype).astype(np.float64)
                n_uniq = int(len(np.unique(arr)))
                if n_uniq < 5:
                    continue
                interp = np.interp(tvc, t_g, arr)
                dinterp = np.gradient(interp, tvc)
                c_p = pc.safe_corr(interp, v_fit[:, 0])
                c_y = pc.safe_corr(interp, v_fit[:, 1])
                c_r = pc.safe_corr(interp, v_fit[:, 2])
                c_rp = pc.safe_corr(interp, res_pitch)
                c_ry = pc.safe_corr(interp, res_yaw)
                cd_rp = pc.safe_corr(dinterp, res_pitch)
                cd_ry = pc.safe_corr(dinterp, res_yaw)
                top = max(abs(c_p), abs(c_y), abs(c_r), abs(c_rp), abs(c_ry), abs(cd_rp), abs(cd_ry))
                if top < 0.25 and n_uniq < 20:
                    continue
                lo, hi = float(arr.min()), float(arr.max())
                n_edge = int(np.sum((arr == lo) | (arr == hi)))
                findings.append({
                    "pkt": pkt,
                    "off": f"0x{off:02x}",
                    "abs_off": f"0x{pkt*128 + off:03x}",
                    "fmt": fmt_name,
                    "min": lo,
                    "max": hi,
                    "uniq": n_uniq,
                    "quiet_med": float(np.median(arr[qm])) if qm.any() else float(np.median(arr)),
                    "edge_cnt": n_edge,
                    "r_pitch": round(c_p, 4),
                    "r_yaw": round(c_y, 4),
                    "r_roll": round(c_r, 4),
                    "r_res_p": round(c_rp, 4),
                    "r_res_y": round(c_ry, 4),
                    "rd_res_p": round(cd_rp, 4),
                    "rd_res_y": round(cd_ry, 4),
                    "top_abs_r": round(top, 4),
                })

    # Keep best encoding per (pkt, off) for concise ranked console display
    best_by_slot: dict[tuple[int, str], dict] = {}
    for row in findings:
        key = (row["pkt"], row["off"])
        if key not in best_by_slot or row["top_abs_r"] > best_by_slot[key]["top_abs_r"]:
            best_by_slot[key] = row
    ranked = sorted(best_by_slot.values(), key=lambda r: r["top_abs_r"], reverse=True)

    print(f"\nTop changing 16-bit channels across pkt0..pkt4 ({len(ranked)} unique slots):")
    print("  pkt  off  fmt     uniq  min..max            qmed   edge |  r_pit   r_yaw   r_rol | r_resP  r_resY | rd_resP rd_resY")
    for r in ranked[:45]:
        rng = f"{r['min']:.0f}..{r['max']:.0f}"
        print(
            f"   {r['pkt']}  {r['off']} {r['fmt']:6s} {r['uniq']:4d}  {rng:18s} {r['quiet_med']:+6.0f} {r['edge_cnt']:4d} | "
            f"{r['r_pitch']:+6.3f} {r['r_yaw']:+6.3f} {r['r_roll']:+6.3f} | "
            f"{r['r_res_p']:+6.3f} {r['r_res_y']:+6.3f} | {r['rd_res_p']:+6.3f} {r['rd_res_y']:+6.3f}"
        )

    out_json = D / "mcu_dump_scan.json"
    out_json.write_text(json.dumps({
        "header": hdr,
        "video": str(video_path),
        "best_lag_s": round(best_lag, 4),
        "overlap_frames": int(m.sum()),
        "ranked_slots": ranked,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote: {out_json}")


if __name__ == "__main__":
    main()
