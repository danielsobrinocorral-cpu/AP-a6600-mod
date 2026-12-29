#!/usr/bin/env python3
"""Offline correlation & calibration of ILCE-6600 live gyro+Hall logs against C0008.MP4."""
from __future__ import annotations

import argparse
import csv
import math
import statistics as st
from pathlib import Path

import av
import numpy as np

DEFAULT_DIR = Path(r"C:\Users\danie\Downloads\a6600-mod\a6600_port\gyro_test_4_cal")


def phase_shift(a: np.ndarray, b: np.ndarray) -> tuple[float, float]:
    """Return (ix, iy) such that b(x, y) ~= a(x - ix, y - iy).
    Wait: fa * conj(fb) has peak at +shift if b is shifted by -shift; check sign below.
    """
    fa = np.fft.rfft2(a - a.mean())
    fb = np.fft.rfft2(b - b.mean())
    r = fb * np.conj(fa)
    r /= np.abs(r) + 1e-6
    cc = np.fft.irfft2(r)
    h, w = cc.shape
    iy, ix = np.unravel_index(np.argmax(cc), cc.shape)
    if iy > h // 2:
        iy -= h
    if ix > w // 2:
        ix -= w
    return float(ix), float(iy)


def main() -> None:
    ap = argparse.ArgumentParser(description="Offline correlation & calibration of ILCE-6600 live gyro+Hall logs.")
    ap.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="Directory containing capture.gcsv, capture_hall.csv, and MP4 clip.")
    ap.add_argument("--video", type=Path, default=None, help="Explicit MP4 path (defaults to newest *.MP4 in --dir, else C0008.MP4).")
    args = ap.parse_args()
    D = args.dir
    if args.video is not None:
        video_path = args.video
    else:
        mp4s = sorted(D.glob("*.MP4"), key=lambda p: p.stat().st_mtime, reverse=True)
        video_path = mp4s[0] if mp4s else (D / "C0008.MP4")

    # 1. Load & zero-center capture.gcsv
    g_lines = (D / "capture.gcsv").read_text(encoding="ascii").splitlines()
    hdr, raw_rows = g_lines[:7], [list(map(int, l.split(","))) for l in g_lines[7:] if l.strip()]
    best_var, best_i = None, 0
    for i in range(0, len(raw_rows) - 50, 5):
        w = raw_rows[i : i + 50]
        v = sum(st.pvariance([r[c] for r in w]) for c in (1, 2, 3))
        if best_var is None or v < best_var:
            best_var, best_i = v, i
    qw = raw_rows[best_i : best_i + 50]
    med = [int(round(st.median([r[c] for r in qw]))) for c in (1, 2, 3)]
    print(f"Gyro rows: {len(raw_rows)}, dur={raw_rows[-1][0]/1e6:.2f}s ({len(raw_rows)/(raw_rows[-1][0]/1e6):.1f} Hz)")
    print(f"Quietest window t={qw[0][0]/1e6:.2f}..{qw[-1][0]/1e6:.2f}s: resting medians gx={med[0]}, gy={med[1]}, gz={med[2]}")

    # Write capture_centered.gcsv
    c_lines = list(hdr)
    g_arr = np.zeros((len(raw_rows), 4), dtype=np.float64)
    for idx, (t, gx, gy, gz) in enumerate(raw_rows):
        cx, cy, cz = gx - med[0], gy - med[1], gz - med[2]
        g_arr[idx] = (t / 1e6, cx, cy, cz)
        c_lines.append(f"{t},{cx},{cy},{cz}")
    (D / "capture_centered.gcsv").write_text("\n".join(c_lines) + "\n", encoding="ascii")
    for k, nm in ((1, "gx"), (2, "gy"), (3, "gz")):
        print(f"  centered {nm}: min={g_arr[:,k].min():+.0f} max={g_arr[:,k].max():+.0f}")

    # 2. Load capture_hall.csv if present
    hall_path = D / "capture_hall.csv"
    h_arr = None
    if hall_path.exists():
        h_rows = list(csv.DictReader(hall_path.open(encoding="ascii")))
        h_arr = np.array(
            [[int(r["t_us"]) / 1e6, int(r["mg0"]), int(r["mg1"]), int(r["mg2"]), int(r["mh0"]), int(r["mh1"])] for r in h_rows],
            dtype=np.float64,
        )
        print(f"Hall rows: {len(h_arr)}, mh0={h_arr[:,4].min():.0f}..{h_arr[:,4].max():.0f} ({len(set(h_arr[:,4]))} uniq), mh1={h_arr[:,5].min():.0f}..{h_arr[:,5].max():.0f} ({len(set(h_arr[:,5]))} uniq)")

    # 3. Extract frame-to-frame optical motion from video
    print(f"Using video: {video_path}")
    c = av.open(str(video_path))
    vs = c.streams.video[0]
    fps = float(vs.average_rate)
    w_small, h_small = 160, 90
    frames = []
    for f in c.decode(video=0):
        img = f.to_image().convert("L").resize((w_small, h_small))
        frames.append(np.asarray(img, dtype=np.float32))
    c.close()
    print(f"Video: {len(frames)} frames @ {fps:.2f} fps ({len(frames)/fps:.2f} s)")

    dx, dy, droll = [], [], []
    for i in range(len(frames) - 1):
        a, b = frames[i], frames[i + 1]
        sx, sy = phase_shift(a, b)
        # Split top & bottom halves for roll estimate (CCW image rotation -> top moves LEFT (-), bottom moves RIGHT (+))
        sxt, _ = phase_shift(a[: h_small // 2, :], b[: h_small // 2, :])
        sxb, _ = phase_shift(a[h_small // 2 :, :], b[h_small // 2 :, :])
        dx.append(sx)     # + = scene moved RIGHT = camera panned LEFT
        dy.append(sy)     # + = scene moved DOWN  = camera pitched UP
        droll.append(sxt - sxb)  # + = top moved RIGHT relative to bottom = camera rolled CCW
    dx = np.array(dx, dtype=np.float64)
    dy = np.array(dy, dtype=np.float64)
    droll = np.array(droll, dtype=np.float64)
    t_vid = (np.arange(len(dx)) + 0.5) / fps
    t_g = g_arr[:, 0]

    # Mask out wild wrap-around spikes (> 35 px/frame)
    dx_clean = np.clip(dx, -30, 30)
    dy_clean = np.clip(dy, -25, 25)
    dr_clean = np.clip(droll, -30, 30)

    # 4. Search lag: t_gyro = t_vid + lag
    best = (-1.0, 0.0, None, 0)
    for lag in np.linspace(-20.0, 20.0, 801):
        m = (t_vid + lag >= 0.0) & (t_vid + lag <= t_g[-1])
        if m.sum() < 150:
            continue
        tv = t_vid[m] + lag
        gi = np.column_stack([np.interp(tv, t_g, g_arr[:, k]) for k in (1, 2, 3)])
        vi = np.column_stack([dx_clean[m], dy_clean[m], dr_clean[m]])
        C = np.zeros((3, 3))
        for i in range(3):
            for j in range(3):
                if vi[:, i].std() > 1e-3 and gi[:, j].std() > 1e-3:
                    C[i, j] = np.corrcoef(vi[:, i], gi[:, j])[0, 1]
        score = float(np.max(np.abs(C[0])) + np.max(np.abs(C[1])) + 0.5 * np.max(np.abs(C[2])))
        if score > best[0]:
            best = (score, float(lag), C, int(m.sum()))

    score, lag, C, n_ov = best
    print(f"\nBEST LAG: t_gyro = t_vid + {lag:+.2f}s (overlap={n_ov} frames = {n_ov/fps:.2f}s), score={score:.3f}")
    print("Correlation matrix (rows=video motion, cols=gyro axis):")
    print("  (vid_dx+: camera pan LEFT | vid_dy+: camera pitch UP | vid_droll+: camera roll CCW)")
    for i, vn in enumerate(("vid_dx(yaw)", "vid_dy(pitch)", "vid_droll")):
        print(f"  {vn:14s}: gx={C[i,0]:+.3f}  gy={C[i,1]:+.3f}  gz={C[i,2]:+.3f}")

    # Physical axis mapping summary
    names = ["gx", "gy", "gz"]
    labels = ["pan_LEFT (yaw)", "pitch_UP", "roll_CCW"]
    print("\nDominant axis mapping:")
    for i, lbl in enumerate(labels):
        j = int(np.argmax(np.abs(C[i])))
        sgn = "+" if C[i, j] > 0 else "-"
        print(f"  {lbl:16s} -> {sgn}{names[j]} (corr={C[i, j]:+.3f})")

    # Print 0.5s side-by-side table across the overlap window
    m = (t_vid + lag >= 0.0) & (t_vid + lag <= t_g[-1])
    ov_idx = np.where(m)[0]
    t0_v, t1_v = float(t_vid[ov_idx[0]]), float(t_vid[ov_idx[-1]])
    print(f"\n0.5s timeline across overlap (vid {t0_v:.1f}..{t1_v:.1f}s <-> gyro {t0_v+lag:.1f}..{t1_v+lag:.1f}s):")
    print("  vid_t   gyro_t |   dx    dy  droll |     gx      gy      gz")
    t = t0_v
    while t < t1_v:
        wm = (t_vid >= t) & (t_vid < t + 0.5) & m
        if wm.any():
            tv_m = t_vid[wm] + lag
            gx_m = np.interp(tv_m, t_g, g_arr[:, 1]).mean()
            gy_m = np.interp(tv_m, t_g, g_arr[:, 2]).mean()
            gz_m = np.interp(tv_m, t_g, g_arr[:, 3]).mean()
            print(f"  {t:5.1f}s  {t+lag:5.1f}s | {dx_clean[wm].mean():+5.1f} {dy_clean[wm].mean():+5.1f} {dr_clean[wm].mean():+6.1f} | {gx_m:+6.0f}  {gy_m:+6.0f}  {gz_m:+6.0f}")
        t += 0.5

    # 5. Hall-effect correlation at same lag
    if h_arr is not None:
        t_h = h_arr[:, 0]
        mh = (t_vid + lag >= t_h[0]) & (t_vid + lag <= t_h[-1])
        if mh.sum() > 50:
            tvh = t_vid[mh] + lag
            h0i = np.interp(tvh, t_h, h_arr[:, 4])
            h1i = np.interp(tvh, t_h, h_arr[:, 5])
            g_interp = [np.interp(tvh, t_g, g_arr[:, k]) for k in (1, 2, 3)]
            print("\nHall-effect correlation at best lag:")
            for hn, hv in (("mh0 (Hall X)", h0i), ("mh1 (Hall Y)", h1i)):
                print(
                    f"  {hn:13s}: vid_dx={np.corrcoef(hv, dx_clean[mh])[0,1]:+.3f} "
                    f"vid_dy={np.corrcoef(hv, dy_clean[mh])[0,1]:+.3f} "
                    f"gx={np.corrcoef(hv, g_interp[0])[0,1]:+.3f} "
                    f"gy={np.corrcoef(hv, g_interp[1])[0,1]:+.3f} "
                    f"gz={np.corrcoef(hv, g_interp[2])[0,1]:+.3f}"
                )

    # 6. Estimate gscale (rad/s per LSB) from dominant Pan (dx) slope via robust ratio
    j_yaw = int(np.argmax(np.abs(C[0])))
    j_pit = int(np.argmax(np.abs(C[1])))
    tv = t_vid[m] + lag
    gyaw = np.interp(tv, t_g, g_arr[:, 1 + j_yaw])
    gpitch = np.interp(tv, t_g, g_arr[:, 1 + j_pit])
    # Use clean non-saturated moving frames for slope estimate
    my = (np.abs(dx_clean[m]) >= 2.0) & (np.abs(dx_clean[m]) <= 22.0) & (np.abs(gyaw) >= 100.0) & (np.abs(gyaw) <= 1500.0)
    mp = (np.abs(dy_clean[m]) >= 2.0) & (np.abs(dy_clean[m]) <= 18.0) & (np.abs(gpitch) >= 100.0) & (np.abs(gpitch) <= 1500.0)
    print("\nAngular rate scale estimates (rad/s per raw LSB, APS-C 23.5 mm wide):")
    gscale_24 = 0.001065264
    if my.sum() >= 10:
        px_per_sec_per_lsb_x = float(np.median(np.abs(dx_clean[m][my] * fps / gyaw[my])))
        for fl_mm in (18.0, 23.0, 24.0, 50.0):
            hfov = 2.0 * math.atan(23.5 / (2.0 * fl_mm))
            rad_per_px = hfov / w_small
            gs = px_per_sec_per_lsb_x * rad_per_px
            if fl_mm == 24.0:
                gscale_24 = gs
            print(f"  Yaw   @ {fl_mm:4.0f}mm (HFOV={math.degrees(hfov):.1f} deg): gscale={gs:.6f} rad/s/LSB (deg/s/LSB={math.degrees(gs):.4f})")
    if mp.sum() >= 10:
        px_per_sec_per_lsb_y = float(np.median(np.abs(dy_clean[m][mp] * fps / gpitch[mp])))
        for fl_mm in (18.0, 23.0, 24.0, 50.0):
            vfov = 2.0 * math.atan((23.5 * 9.0 / 16.0) / (2.0 * fl_mm))
            rad_per_px = vfov / h_small
            gs = px_per_sec_per_lsb_y * rad_per_px
            print(f"  Pitch @ {fl_mm:4.0f}mm (VFOV={math.degrees(vfov):.1f} deg): gscale={gs:.6f} rad/s/LSB (deg/s/LSB={math.degrees(gs):.4f})")

    # Write capture_calibrated.gcsv with estimated 24mm gscale
    cal_hdr = [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,XYZ",
        "tscale,0.000001",
        f"gscale,{gscale_24:.9f}",
        "t,gx,gy,gz",
    ]
    cal_lines = cal_hdr + c_lines[7:]
    (D / "capture_calibrated.gcsv").write_text("\n".join(cal_lines) + "\n", encoding="ascii")
    print(f"\nWrote capture_centered.gcsv and capture_calibrated.gcsv (gscale_24mm={gscale_24:.9f})")


if __name__ == "__main__":
    main()
