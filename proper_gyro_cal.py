#!/usr/bin/env python3
"""Exact 18 mm 3-DoF pinhole camera-rotation calibration for ILCE-6600 live gyro + Hall logs.

Uses pure NumPy + PyAV + Pillow:
  1. Decodes video frames to grayscale W=160 x H=90.
  2. Solves 3-DoF camera rotation R(theta_x, theta_y, theta_z) between consecutive frames
     via coarse FFT phase-corr + 13-angle roll sweep + 8-iter Huber Gauss-Newton IRLS
     with exact pinhole Jacobian:
       +theta_x = pitch UP   (image moves down +v)
       +theta_y = yaw RIGHT  (image moves left -u)
       +theta_z = roll CW    (looking through viewfinder; image rotates CCW)
  3. Compares Run 5 quietest-window medians with Run 3 (if present) to separate fixed
     hardware offset from drift.
  4. Runs coarse (50 ms) + fine (1 ms) lag search, computes full 3x3 correlation matrix,
     per-axis OLS + trimmed linear regression (gscale, bias, R^2, RMS deg/s), full 3x3
     calibration matrix M + cross-axis misalignment angles, and isotropic gscale.
  5. Analyzes IBIS Hall-effect sensors (mh0, mh1) and their derivatives against optical
     velocity, gyro rate, and optical-minus-gyro IBIS residual.
  6. Writes calibration_18mm.json and <stem>_18mm_cal.gcsv into --dir.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics as st
from pathlib import Path

import av
import numpy as np

DEFAULT_DIR = Path(r"C:\Users\danie\Downloads\a6600-mod\a6600_port\gyro_test_5_cal")
RUN3_GCSV = Path(r"C:\Users\danie\Downloads\a6600-mod\a6600_port\gyro_test_3_mcu_ring\capture.gcsv")
W_SMALL = 160
H_SMALL = 90
BORDER = 6


def rot_mat(tx: float, ty: float, tz: float) -> np.ndarray:
    """Exact Rodrigues rotation matrix for rotation vector theta = [tx, ty, tz]."""
    v = np.array([tx, ty, tz], dtype=np.float64)
    ang = float(np.linalg.norm(v))
    if ang < 1e-12:
        return np.eye(3, dtype=np.float64)
    k = v / ang
    K = np.array([
        [0.0, -k[2], k[1]],
        [k[2], 0.0, -k[0]],
        [-k[1], k[0], 0.0],
    ], dtype=np.float64)
    return np.eye(3, dtype=np.float64) + math.sin(ang) * K + (1.0 - math.cos(ang)) * (K @ K)


def phase_shift(a: np.ndarray, b: np.ndarray) -> tuple[float, float]:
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


def bilinear_sample(img: np.ndarray, x: np.ndarray, y: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    h, w = img.shape
    valid = (x >= 1.0) & (x <= w - 2.0) & (y >= 1.0) & (y <= h - 2.0)
    xc = np.clip(x, 1.0, w - 2.0)
    yc = np.clip(y, 1.0, h - 2.0)
    x0 = np.floor(xc).astype(np.int32)
    y0 = np.floor(yc).astype(np.int32)
    dx = xc - x0
    dy = yc - y0
    val = (
        (1.0 - dx) * (1.0 - dy) * img[y0, x0]
        + dx * (1.0 - dy) * img[y0, x0 + 1]
        + (1.0 - dx) * dy * img[y0 + 1, x0]
        + dx * dy * img[y0 + 1, x0 + 1]
    )
    return val, valid


def project_rays(R_t: np.ndarray, u: np.ndarray, v: np.ndarray, f_px: float, cx: float, cy: float) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    # p' = R^T * [u, v, 1]
    px = R_t[0, 0] * u + R_t[0, 1] * v + R_t[0, 2]
    py = R_t[1, 0] * u + R_t[1, 1] * v + R_t[1, 2]
    pz = R_t[2, 0] * u + R_t[2, 1] * v + R_t[2, 2]
    invz = 1.0 / np.where(np.abs(pz) > 1e-4, pz, 1e-4)
    up = px * invz
    vp = py * invz
    return f_px * up + cx, f_px * vp + cy, up, vp


def solve_frame_pair(
    img_a: np.ndarray,
    img_b: np.ndarray,
    gx_b: np.ndarray,
    gy_b: np.ndarray,
    u_int: np.ndarray,
    v_int: np.ndarray,
    a_int: np.ndarray,
    f_px: float,
    cx: float,
    cy: float,
    roll_candidates_rad: np.ndarray,
) -> tuple[np.ndarray, float]:
    sx, sy = phase_shift(img_a, img_b)
    tx0 = float(np.clip(sy / f_px, -0.45, 0.45))
    ty0 = float(np.clip(-sx / f_px, -0.45, 0.45))

    best_mad = 1e9
    best_tz = 0.0
    for tz0 in roll_candidates_rad:
        R_t = rot_mat(tx0, ty0, float(tz0)).T
        xp, yp, _, _ = project_rays(R_t, u_int, v_int, f_px, cx, cy)
        wb, valid = bilinear_sample(img_b, xp, yp)
        if valid.sum() < 500:
            continue
        mad = float(np.mean(np.abs(wb[valid] - a_int[valid])))
        if mad < best_mad:
            best_mad = mad
            best_tz = float(tz0)

    theta = np.array([tx0, ty0, best_tz], dtype=np.float64)
    huber_delta = 12.0
    last_mad = best_mad

    for _ in range(8):
        R = rot_mat(float(theta[0]), float(theta[1]), float(theta[2]))
        R_t = R.T
        xp, yp, up, vp = project_rays(R_t, u_int, v_int, f_px, cx, cy)
        wb, valid = bilinear_sample(img_b, xp, yp)
        if valid.sum() < 500:
            break
        ix, _ = bilinear_sample(gx_b, xp, yp)
        iy, _ = bilinear_sample(gy_b, xp, yp)

        res = wb[valid] - a_int[valid]
        abs_res = np.abs(res)
        last_mad = float(np.mean(abs_res))
        w = np.where(abs_res <= huber_delta, 1.0, huber_delta / (abs_res + 1e-9))

        uv = up[valid]
        vv = vp[valid]
        ixv = ix[valid]
        iyv = iy[valid]

        # Exact pinhole Jacobian (du'/dtheta, dv'/dtheta)
        j0 = f_px * (ixv * (uv * vv) + iyv * (1.0 + vv * vv))
        j1 = f_px * (ixv * (-(1.0 + uv * uv)) + iyv * (-uv * vv))
        j2 = f_px * (ixv * vv + iyv * (-uv))

        J = np.column_stack((j0, j1, j2))
        Jw = J * w[:, None]
        H = Jw.T @ J + 1e-2 * np.eye(3, dtype=np.float64)
        g = -(Jw.T @ res)
        try:
            dtheta = np.linalg.solve(H, g)
        except np.linalg.LinAlgError:
            break
        dtheta = np.clip(dtheta, -0.15, 0.15)
        theta = theta + dtheta
        if float(np.linalg.norm(dtheta)) < 1e-5:
            break

    # Final MAD evaluation
    R_t = rot_mat(float(theta[0]), float(theta[1]), float(theta[2])).T
    xp, yp, _, _ = project_rays(R_t, u_int, v_int, f_px, cx, cy)
    wb, valid = bilinear_sample(img_b, xp, yp)
    if valid.sum() >= 500:
        last_mad = float(np.mean(np.abs(wb[valid] - a_int[valid])))
    return theta, last_mad


def load_gcsv(path: Path) -> tuple[list[str], np.ndarray]:
    lines = path.read_text(encoding="ascii").splitlines()
    hdr = lines[:7]
    rows = [list(map(int, l.split(","))) for l in lines[7:] if l.strip()]
    arr = np.array(rows, dtype=np.float64)
    arr[:, 0] /= 1e6  # seconds
    return hdr, arr


def quietest_medians(g_arr: np.ndarray, win: int = 50) -> tuple[np.ndarray, float, float]:
    best_var = None
    best_i = 0
    step = max(1, win // 10)
    for i in range(0, max(1, len(g_arr) - win), step):
        w = g_arr[i : i + win]
        v = float(np.sum(np.var(w[:, 1:4], axis=0)))
        if best_var is None or v < best_var:
            best_var = v
            best_i = i
    qw = g_arr[best_i : best_i + win]
    med = np.median(qw[:, 1:4], axis=0)
    return med, float(qw[0, 0]), float(qw[-1, 0])


def fit_affine_1d(x: np.ndarray, y: np.ndarray) -> dict[str, float]:
    """Fit y = scale * x + intercept (so bias = -intercept / scale) with OLS and 5% trimmed fit."""
    A = np.column_stack((x, np.ones_like(x)))
    coef_ols, *_ = np.linalg.lstsq(A, y, rcond=None)
    pred_ols = A @ coef_ols
    res_ols = np.abs(y - pred_ols)
    cut = float(np.percentile(res_ols, 95))
    keep = res_ols <= cut
    if keep.sum() < 20:
        keep = np.ones_like(res_ols, dtype=bool)
    coef, *_ = np.linalg.lstsq(A[keep], y[keep], rcond=None)
    scale, intercept = float(coef[0]), float(coef[1])
    pred = A[keep] @ coef
    yk = y[keep]
    ss_res = float(np.sum((yk - pred) ** 2))
    ss_tot = float(np.sum((yk - np.mean(yk)) ** 2))
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 1e-12 else 0.0
    rms_deg_s = math.degrees(float(np.sqrt(np.mean((yk - pred) ** 2))))
    bias = -intercept / scale if abs(scale) > 1e-12 else 0.0

    # Also compute OLS R^2/RMS for comparison
    ss_res_o = float(np.sum((y - pred_ols) ** 2))
    ss_tot_o = float(np.sum((y - np.mean(y)) ** 2))
    r2_ols = 1.0 - ss_res_o / ss_tot_o if ss_tot_o > 1e-12 else 0.0
    rms_ols_deg_s = math.degrees(float(np.sqrt(np.mean((y - pred_ols) ** 2))))

    return {
        "scale_rad_s_lsb": abs(scale),
        "signed_scale_rad_s_lsb": scale,
        "scale_deg_s_lsb": math.degrees(abs(scale)),
        "intercept_rad_s": intercept,
        "bias_lsb": bias,
        "r2_trimmed": r2,
        "rms_deg_s_trimmed": rms_deg_s,
        "n_trimmed": int(keep.sum()),
        "scale_ols_rad_s_lsb": abs(float(coef_ols[0])),
        "bias_ols_lsb": -float(coef_ols[1]) / float(coef_ols[0]) if abs(float(coef_ols[0])) > 1e-12 else 0.0,
        "r2_ols": r2_ols,
        "rms_deg_s_ols": rms_ols_deg_s,
    }


def safe_corr(a: np.ndarray, b: np.ndarray) -> float:
    if len(a) < 5 or float(np.std(a)) < 1e-9 or float(np.std(b)) < 1e-9:
        return 0.0
    return float(np.corrcoef(a, b)[0, 1])


def main() -> None:
    ap = argparse.ArgumentParser(description="Exact 18 mm 3-DoF pinhole gyro + Hall calibration.")
    ap.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    ap.add_argument("--video", type=Path, default=None)
    ap.add_argument("--focal-mm", type=float, default=18.0)
    ap.add_argument("--sensor-width-mm", type=float, default=23.5)
    args = ap.parse_args()

    D = args.dir
    if args.video is not None:
        video_path = args.video
    else:
        mp4s = sorted(D.glob("*.MP4"), key=lambda p: p.stat().st_mtime, reverse=True)
        video_path = mp4s[0] if mp4s else (D / "C0009.MP4")

    f_px = W_SMALL * (args.focal_mm / args.sensor_width_mm)
    cx = W_SMALL / 2.0
    cy = H_SMALL / 2.0
    print(f"Video: {video_path}")
    print(f"Pinhole model: {W_SMALL}x{H_SMALL}, focal={args.focal_mm:.1f} mm, sensor_w={args.sensor_width_mm:.1f} mm -> f_px={f_px:.3f}")

    # 1. Decode video
    c = av.open(str(video_path))
    vs = c.streams.video[0]
    fps = float(vs.average_rate)
    frames: list[np.ndarray] = []
    for f in c.decode(video=0):
        img = f.to_image().convert("L").resize((W_SMALL, H_SMALL))
        frames.append(np.asarray(img, dtype=np.float32))
    c.close()
    print(f"Decoded {len(frames)} frames @ {fps:.3f} fps ({len(frames)/fps:.2f} s)")

    # Precompute interior pixel grid (excluding BORDER)
    ys, xs = np.mgrid[BORDER : H_SMALL - BORDER, BORDER : W_SMALL - BORDER]
    u_int = ((xs - cx) / f_px).astype(np.float64).ravel()
    v_int = ((ys - cy) / f_px).astype(np.float64).ravel()
    roll_candidates = np.deg2rad(np.array([-12, -9, -6, -4, -2, -1, 0, 1, 2, 4, 6, 9, 12], dtype=np.float64))

    n_pairs = len(frames) - 1
    thetas = np.zeros((n_pairs, 3), dtype=np.float64)
    mads = np.zeros(n_pairs, dtype=np.float64)
    for i in range(n_pairs):
        a = frames[i]
        b = frames[i + 1]
        gx_b = np.gradient(b, axis=1).astype(np.float32)
        gy_b = np.gradient(b, axis=0).astype(np.float32)
        a_int = a[BORDER : H_SMALL - BORDER, BORDER : W_SMALL - BORDER].astype(np.float64).ravel()
        th, mad = solve_frame_pair(a, b, gx_b, gy_b, u_int, v_int, a_int, f_px, cx, cy, roll_candidates)
        thetas[i] = th
        mads[i] = mad

    omega_opt = thetas * fps  # rad/s: [pitch_UP, yaw_RIGHT, roll_CW]
    t_vid = (np.arange(n_pairs, dtype=np.float64) + 0.5) / fps
    print(f"3-DoF optical solve done: MAD median={np.median(mads):.2f}, p95={np.percentile(mads, 95):.2f}, max={np.max(mads):.2f}")
    print(f"  omega_pitch_UP : min={math.degrees(omega_opt[:,0].min()):+6.1f}  max={math.degrees(omega_opt[:,0].max()):+6.1f} deg/s")
    print(f"  omega_yaw_RIGHT: min={math.degrees(omega_opt[:,1].min()):+6.1f}  max={math.degrees(omega_opt[:,1].max()):+6.1f} deg/s")
    print(f"  omega_roll_CW  : min={math.degrees(omega_opt[:,2].min()):+6.1f}  max={math.degrees(omega_opt[:,2].max()):+6.1f} deg/s")

    # 2. Load capture.gcsv & compare quiet medians with Run 3
    hdr, g_raw = load_gcsv(D / "capture.gcsv")
    t_g = g_raw[:, 0]
    med, q_t0, q_t1 = quietest_medians(g_raw, win=50)
    print(f"\nGyro: {len(g_raw)} rows, dur={t_g[-1]:.2f} s ({len(g_raw)/t_g[-1]:.2f} Hz)")
    print(f"Run 5 quietest window t={q_t0:.2f}..{q_t1:.2f} s: med gx={med[0]:.1f}, gy={med[1]:.1f}, gz={med[2]:.1f}")

    run3_cmp = None
    if RUN3_GCSV.exists():
        _, g3 = load_gcsv(RUN3_GCSV)
        med3, q3_t0, q3_t1 = quietest_medians(g3, win=50)
        run3_cmp = {
            "t_window_s": [round(q3_t0, 3), round(q3_t1, 3)],
            "med_raw": [float(v) for v in med3],
            "diff_run5_minus_run3": [float(med[k] - med3[k]) for k in range(3)],
        }
        print(
            f"Run 3 quietest window t={q3_t0:.2f}..{q3_t1:.2f} s: med gx={med3[0]:.1f}, gy={med3[1]:.1f}, gz={med3[2]:.1f} "
            f"(Run5-Run3: dx={med[0]-med3[0]:+.1f}, dy={med[1]-med3[1]:+.1f}, dz={med[2]-med3[2]:+.1f})"
        )

    sat_gx = int(np.sum(np.abs(g_raw[:, 1]) >= 1950))
    sat_gy = int(np.sum(np.abs(g_raw[:, 2]) >= 1950))
    sat_gz = int(np.sum((g_raw[:, 3] <= 150) | (g_raw[:, 3] >= 3800)))
    print(f"Near-saturation raw samples: gx(|v|>=1950)={sat_gx}, gy(|v|>=1950)={sat_gy}, gz(<=150|>=3800)={sat_gz}")

    # Sample-level saturation flag interpolated to video timestamps
    sat_sample = ((np.abs(g_raw[:, 1]) >= 1950) | (np.abs(g_raw[:, 2]) >= 1950) | (g_raw[:, 3] <= 150) | (g_raw[:, 3] >= 3800)).astype(np.float64)

    # 3. Coarse (50 ms) + Fine (1 ms) lag search
    def lag_score(lag: float) -> tuple[float, np.ndarray | None, int]:
        tv = t_vid + lag
        m = (tv >= t_g[0]) & (tv <= t_g[-1]) & (mads < 25.0)
        if int(m.sum()) < 150:
            return -1.0, None, 0
        tvm = tv[m]
        sat_m = np.interp(tvm, t_g, sat_sample) > 0.05
        m_clean = m.copy()
        m_clean[np.where(m)[0][sat_m]] = False
        if int(m_clean.sum()) < 150:
            m_clean = m
        tvc = tv[m_clean]
        gi = np.column_stack([np.interp(tvc, t_g, g_raw[:, k]) for k in (1, 2, 3)])
        vi = omega_opt[m_clean]
        C = np.zeros((3, 3), dtype=np.float64)
        for r in range(3):
            for col in range(3):
                C[r, col] = safe_corr(vi[:, r], gi[:, col])
        score = float(np.sum(np.max(C * C, axis=1)))
        return score, C, int(m_clean.sum())

    best_coarse = (-1.0, 0.0, None, 0)
    for lag in np.linspace(-20.0, 20.0, 801):
        sc, C, n_ov = lag_score(float(lag))
        if sc > best_coarse[0]:
            best_coarse = (sc, float(lag), C, n_ov)

    best = best_coarse
    for lag in np.linspace(best_coarse[1] - 0.25, best_coarse[1] + 0.25, 501):
        sc, C, n_ov = lag_score(float(lag))
        if sc > best[0]:
            best = (sc, float(lag), C, n_ov)

    score, best_lag, C, n_ov = best
    assert C is not None
    print(f"\nBEST LAG: t_gyro = t_vid + {best_lag:+.3f} s (coarse={best_coarse[1]:+.3f} s, overlap={n_ov} frames = {n_ov/fps:.2f} s), score(sum max r^2)={score:.4f}")

    cam_names = ["pitch_UP", "yaw_RIGHT", "roll_CW"]
    gyro_names = ["gx", "gy", "gz"]
    print("\n3x3 Pearson Correlation Matrix (rows=optical omega, cols=raw gyro):")
    for r, rn in enumerate(cam_names):
        print(f"  {rn:10s}: gx={C[r,0]:+.4f}  gy={C[r,1]:+.4f}  gz={C[r,2]:+.4f}")

    axis_map: dict[str, dict] = {}
    print("\nDominant axis mapping:")
    for r, rn in enumerate(cam_names):
        j = int(np.argmax(np.abs(C[r])))
        sgn = "+" if C[r, j] >= 0 else "-"
        print(f"  {rn:10s} -> {sgn}{gyro_names[j]} (r={C[r, j]:+.4f})")
        axis_map[rn] = {"gyro_axis": gyro_names[j], "gyro_idx": j, "sign": 1 if C[r, j] >= 0 else -1, "corr": float(C[r, j])}

    # Build clean matched arrays at best_lag
    tv_all = t_vid + best_lag
    m_ov = (tv_all >= t_g[0]) & (tv_all <= t_g[-1]) & (mads < 25.0)
    sat_ov = np.interp(tv_all[m_ov], t_g, sat_sample) > 0.05
    m_fit = m_ov.copy()
    m_fit[np.where(m_ov)[0][sat_ov]] = False
    tvc = tv_all[m_fit]
    g_fit = np.column_stack([np.interp(tvc, t_g, g_raw[:, k]) for k in (1, 2, 3)])
    v_fit = omega_opt[m_fit]

    # Per-axis affine regressions
    print("\nPer-axis linear calibration: omega_cam = scale * (g_raw - bias)")
    fits: dict[str, dict[str, float]] = {}
    reg_bias = np.zeros(3, dtype=np.float64)
    scales = []
    for r, rn in enumerate(cam_names):
        j = axis_map[rn]["gyro_idx"]
        fit = fit_affine_1d(g_fit[:, j], v_fit[:, r])
        fits[rn] = fit
        reg_bias[j] = fit["bias_lsb"]
        scales.append(fit["scale_rad_s_lsb"])
        print(
            f"  {rn:10s} ({gyro_names[j]}): scale={fit['scale_rad_s_lsb']:.6f} rad/s/LSB ({fit['scale_deg_s_lsb']:.5f} deg/s/LSB) | "
            f"bias={fit['bias_lsb']:+7.1f} (quiet={med[j]:+7.1f}) | R^2={fit['r2_trimmed']:.4f} | RMS={fit['rms_deg_s_trimmed']:.2f} deg/s "
            f"[OLS: scale={fit['scale_ols_rad_s_lsb']:.6f}, R^2={fit['r2_ols']:.4f}, RMS={fit['rms_deg_s_ols']:.2f}]"
        )

    iso_mean = float(np.mean(scales))
    iso_med = float(np.median(scales))
    spread_pct = (max(scales) - min(scales)) / iso_mean * 100.0
    print(f"\nIsotropic gscale summary: mean={iso_mean:.6f} ({math.degrees(iso_mean):.5f} deg/s/LSB), median={iso_med:.6f}, spread={spread_pct:.2f}%")

    # Full 3x3 calibration matrix omega_cam = M @ (g_raw - med) + c
    gc_fit = g_fit - med[None, :]
    A3 = np.column_stack((gc_fit, np.ones(len(gc_fit), dtype=np.float64)))
    W3, *_ = np.linalg.lstsq(A3, v_fit, rcond=None)
    M = W3[:3, :].T  # (3, 3): rows=cam [pitch_UP, yaw_RIGHT, roll_CW], cols=gyro [gx, gy, gz]
    c_off = W3[3, :]
    print("\nFull 3x3 matrix M (rad/s per raw LSB, rows=[pitch_UP, yaw_RIGHT, roll_CW], cols=[gx, gy, gz]):")
    for r, rn in enumerate(cam_names):
        print(f"  {rn:10s}: [{M[r,0]:+.6f}, {M[r,1]:+.6f}, {M[r,2]:+.6f}]  c={math.degrees(c_off[r]):+.2f} deg/s")

    # Cross-axis coupling angles (angle between dominant row vector and pure axis)
    cross_angles_deg: dict[str, dict[str, float]] = {}
    print("\nCross-axis coupling angles (deg):")
    for r, rn in enumerate(cam_names):
        j_dom = axis_map[rn]["gyro_idx"]
        dom = abs(float(M[r, j_dom]))
        ang_d: dict[str, float] = {}
        parts = []
        for j in range(3):
            if j == j_dom:
                continue
            deg = math.degrees(math.atan2(abs(float(M[r, j])), max(dom, 1e-12)))
            ang_d[gyro_names[j]] = round(deg, 3)
            parts.append(f"{gyro_names[j]}={deg:.2f} deg")
        cross_angles_deg[rn] = ang_d
        print(f"  {rn:10s}: " + ", ".join(parts))

    # 4. Hall-effect IBIS analysis
    hall_path = D / "capture_hall.csv"
    hall_summary: dict | None = None
    if hall_path.exists():
        h_rows = list(csv.DictReader(hall_path.open(encoding="ascii")))
        h_arr = np.array(
            [[int(r["t_us"]) / 1e6, int(r["mg0"]), int(r["mg1"]), int(r["mg2"]), int(r["mh0"]), int(r["mh1"])] for r in h_rows],
            dtype=np.float64,
        )
        t_h = h_arr[:, 0]
        mh0, mh1 = h_arr[:, 4], h_arr[:, 5]
        dmh0 = np.gradient(mh0, t_h)
        dmh1 = np.gradient(mh1, t_h)
        qm = (t_h >= q_t0) & (t_h <= q_t1)
        h_quiet = [float(np.median(mh0[qm])), float(np.median(mh1[qm]))] if qm.any() else [float(np.median(mh0)), float(np.median(mh1))]
        corr_h01 = safe_corr(mh0, mh1)
        print(f"\nHall-effect analysis ({len(h_arr)} rows):")
        print(f"  mh0: min={mh0.min():.0f}, max={mh0.max():.0f}, std={mh0.std():.1f}, quiet_med={h_quiet[0]:.1f}")
        print(f"  mh1: min={mh1.min():.0f}, max={mh1.max():.0f}, std={mh1.std():.1f}, quiet_med={h_quiet[1]:.1f}")
        print(f"  corr(mh0, mh1) = {corr_h01:+.4f}")

        # Interpolate at matched video timestamps inside Hall range
        mh_mask = (tvc >= t_h[0]) & (tvc <= t_h[-1])
        tvh = tvc[mh_mask]
        vh = v_fit[mh_mask]
        gh = g_fit[mh_mask]
        gh_pred = (A3[mh_mask] @ W3)
        resid = vh - gh_pred  # optical - gyro_predicted (IBIS compensation signature!)

        h_feats = {
            "mh0": np.interp(tvh, t_h, mh0),
            "mh1": np.interp(tvh, t_h, mh1),
            "dmh0_dt": np.interp(tvh, t_h, dmh0),
            "dmh1_dt": np.interp(tvh, t_h, dmh1),
        }
        hall_corrs: dict[str, dict[str, float]] = {}
        print("  Correlations against optical omega, raw gyro, and IBIS residual (opt - gyro_pred):")
        for fn, fv in h_feats.items():
            row_c = {
                "opt_pitch": safe_corr(fv, vh[:, 0]),
                "opt_yaw": safe_corr(fv, vh[:, 1]),
                "opt_roll": safe_corr(fv, vh[:, 2]),
                "gx": safe_corr(fv, gh[:, 0]),
                "gy": safe_corr(fv, gh[:, 1]),
                "gz": safe_corr(fv, gh[:, 2]),
                "res_pitch": safe_corr(fv, resid[:, 0]),
                "res_yaw": safe_corr(fv, resid[:, 1]),
                "res_roll": safe_corr(fv, resid[:, 2]),
            }
            hall_corrs[fn] = row_c
            print(
                f"    {fn:8s}: opt=({row_c['opt_pitch']:+.3f},{row_c['opt_yaw']:+.3f},{row_c['opt_roll']:+.3f}) | "
                f"gyro=({row_c['gx']:+.3f},{row_c['gy']:+.3f},{row_c['gz']:+.3f}) | "
                f"res=({row_c['res_pitch']:+.3f},{row_c['res_yaw']:+.3f},{row_c['res_roll']:+.3f})"
            )
        hall_summary = {
            "rows": int(len(h_arr)),
            "mh0_range": [float(mh0.min()), float(mh0.max())],
            "mh1_range": [float(mh1.min()), float(mh1.max())],
            "mh0_std": float(mh0.std()),
            "mh1_std": float(mh1.std()),
            "quiet_med": h_quiet,
            "corr_mh0_mh1": corr_h01,
            "residual_rms_deg_s": [math.degrees(float(np.sqrt(np.mean(resid[:, k] ** 2)))) for k in range(3)],
            "correlations": hall_corrs,
        }

    # 5. Build recommended right-handed camera-frame mapping & write Gyroflow .gcsv
    # Verify determinant of signed permutation matrix mapping raw (gx, gy, gz) -> (pitch_UP, yaw_RIGHT, roll_CW)
    P = np.zeros((3, 3), dtype=np.float64)
    for r, rn in enumerate(cam_names):
        P[r, axis_map[rn]["gyro_idx"]] = axis_map[rn]["sign"]
    det_p = float(np.linalg.det(P))
    # Express cam-frame (X=pitch_UP, Y=yaw_RIGHT, Z=roll_CW) in terms of raw IMU letters
    letters = ["X", "Y", "Z"]
    orient_raw_to_cam = "".join(
        letters[axis_map[rn]["gyro_idx"]] if axis_map[rn]["sign"] > 0 else letters[axis_map[rn]["gyro_idx"]].lower()
        for rn in cam_names
    )
    print(f"\nAxis permutation det={det_p:+.1f} | (pitch_UP, yaw_RIGHT, roll_CW) from raw (gx,gy,gz): {orient_raw_to_cam}")

    # Write calibrated .gcsv using regression bias (fallback to quiet median if fit unreliable)
    use_bias = np.array([reg_bias[k] if abs(reg_bias[k] - med[k]) < 300 else med[k] for k in range(3)], dtype=np.float64)
    cal_name = f"{video_path.stem}_{int(round(args.focal_mm))}mm_cal.gcsv"
    cal_path = D / cal_name
    g_lines = [
        "GYROFLOW IMU LOG",
        "version,1.3",
        "id,ILCE-6600",
        "orientation,XYZ",
        "tscale,0.000001",
        f"gscale,{iso_med:.9f}",
        "t,gx,gy,gz",
    ]
    for row in g_raw:
        t_us = int(round(row[0] * 1e6))
        cx_v = row[1] - use_bias[0]
        cy_v = row[2] - use_bias[1]
        cz_v = row[3] - use_bias[2]
        # Store pre-mapped right-handed camera frame (pitch_UP, yaw_RIGHT, roll_CW) so orientation can be tested cleanly
        gx_out = int(round(P[0, 0] * cx_v + P[0, 1] * cy_v + P[0, 2] * cz_v))
        gy_out = int(round(P[1, 0] * cx_v + P[1, 1] * cy_v + P[1, 2] * cz_v))
        gz_out = int(round(P[2, 0] * cx_v + P[2, 1] * cy_v + P[2, 2] * cz_v))
        g_lines.append(f"{t_us},{gx_out},{gy_out},{gz_out}")
    cal_path.write_text("\n".join(g_lines) + "\n", encoding="ascii")

    out_json = {
        "video": str(video_path),
        "focal_mm": args.focal_mm,
        "sensor_width_mm": args.sensor_width_mm,
        "f_px": round(f_px, 4),
        "fps": fps,
        "frames": len(frames),
        "gyro_rows": int(len(g_raw)),
        "gyro_rate_hz": round(len(g_raw) / t_g[-1], 3),
        "best_lag_s": round(best_lag, 4),
        "coarse_lag_s": round(best_coarse[1], 4),
        "overlap_frames": n_ov,
        "overlap_s": round(n_ov / fps, 3),
        "quiet_window_s": [round(q_t0, 3), round(q_t1, 3)],
        "quiet_medians_raw": [float(v) for v in med],
        "regression_bias_raw": [float(v) for v in reg_bias],
        "used_bias_raw": [float(v) for v in use_bias],
        "run3_bias_comparison": run3_cmp,
        "near_saturation_counts": {"gx": sat_gx, "gy": sat_gy, "gz": sat_gz},
        "corr_matrix_cam_vs_raw_gyro": {
            rn: {gyro_names[col]: round(float(C[r, col]), 5) for col in range(3)}
            for r, rn in enumerate(cam_names)
        },
        "axis_map": axis_map,
        "perm_det": det_p,
        "raw_to_cam_string": orient_raw_to_cam,
        "per_axis_fits": fits,
        "isotropic_gscale_mean_rad_s_lsb": iso_mean,
        "isotropic_gscale_median_rad_s_lsb": iso_med,
        "gscale_spread_pct": round(spread_pct, 3),
        "matrix_M_rad_s_per_lsb": [[float(v) for v in row] for row in M],
        "matrix_offset_deg_s": [math.degrees(float(v)) for v in c_off],
        "cross_axis_angles_deg": cross_angles_deg,
        "hall_effect": hall_summary,
        "calibrated_gcsv": str(cal_path),
        "note": "Test calibrated_gcsv in Gyroflow and use 'Guess IMU orientation' to confirm Gyroflow's final 3-letter tag.",
    }
    json_path = D / f"calibration_{int(round(args.focal_mm))}mm.json"
    json_path.write_text(json.dumps(out_json, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote: {json_path}")
    print(f"Wrote: {cal_path}")


if __name__ == "__main__":
    main()
