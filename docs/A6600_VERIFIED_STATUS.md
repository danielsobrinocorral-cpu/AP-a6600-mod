# Sony ILCE-6600 (`38114_05.2021081001`) — Verified Working vs. Not Working

Concise ground-truth summary of everything physically verified on this Sony a6600 (FW v1.10 factory Aug 2021 sub-build `38114_05.2021081001`). Use this file as the compact handoff reference before/after `/compact` or across new chats.

> **Exact hardware & memory addresses:** See [`HARDWARE_MAP.md`](./HARDWARE_MAP.md).
> **Current daily-driver RAM kit:** `a6600_port/build/daily_combo_20210810/MLV2_DAILY_A6600_20210810.TAR` (`Cine422` + `GyroLogV5`, 100% RAM-only, zero flash writes, resets cleanly on battery pull).

---

## 1. What Works (Live-Verified on Camera)

### A. Daily-Driver Video Mod (`Cine422_a6600_20210810.mod`)
All 5 submenu options are 100% clean and verified:

| Menu Setting | What It Does | In-Camera Playback? | Live Proof |
|---|---|---|---|
| **Video Mode: `Stock 420`** | Sony stock 8-bit 4:2:0 everywhere | Yes | Verified bit-exact stock |
| **Video Mode: `4K 8b 420`** | 6K-oversampled 4K 8-bit 4:2:0 boosted to `150` / `200` / `240 Mbps` (must select Sony `100M` menu mode) | **Yes** | Clean 8-bit H.264 stream |
| **Video Mode: `4K 10b 420`** | 4K High 10 10-bit 4:2:0 up to `240 Mbps` + regular `1080p 24–60p 50M` auto-upgraded to **10-bit 4:2:2 @ `100 Mbps`** | **No** (PC/Mac/phone only) | `C0027` (`145.2 Mbps` 4K), `C0030` (`104.9 Mbps` 50p 4:2:2, vertical chroma ratio `0.866`) |
| **Video Mode: `6K-1080 10b`** | Full-sensor 6K oversampled down to **`1920×1080` 10-bit 4:2:2** up to `240 Mbps` (record using Sony's 4K `100M` menu mode!) + regular 1080p 24–60p 10-bit 4:2:2 @ `100 Mbps` | **No** (PC/Mac/phone only) | `C0031` (`143.9 Mbps`, 25p, 204/204 frames, razor-sharp pans, vertical chroma ratio `0.805`) |
| **4K/6K Rate** | `Stock 100M` \| `150 Mbps` \| `200 Mbps` \| `240 Mbps` (applies to `4K 8b 420`, `4K 10b 420`, `6K-1080 10b`) | Depends on mode above | Live-verified up to `145+ Mbps` |
| **100p Rate** | `Stock 100M` \| **`150 Mbps`** (clean 8-bit 4:2:0 bitrate boost on Sony's `100p/120p 100M` menu modes) | **Yes** | Clean 8-bit H.264 boost |
| **GOP** | `Short no-B` \| `Short` \| `Stock` (default) | Depends on mode above | Unicorn + live verified |
| **Debayer** | `Soft 50%` (bind-mounts halved movie PSF sharpening tables) \| `Stock` (default) | Yes | Verified clean mount/unmount |

> **Important Note on 10-bit vs. 4:2:2:** Per hardware analysis (`E0815`), **4:2:2 chroma sampling is genuine** on `CXD90045` (measured per-scanline vertical chroma ratio `0.805–0.866`), while 10-bit is H.264 encoder/container precision (reduces banding/quantization noise in S-Log/HLG, not a true 10-bit ISP pipeline).

### B. Unlimited On-Card Gyro + IBIS Logger (`GyroLogV5_a6600_20210810.mod`)
- **Zero-Flicker Pre-Swap GPU Overlay:** Hooks `eglSwapBuffers` (`libObj.so + 0x007875c0`) and renders the green `GYROLOG READY` / `GYRO SAVED Gxxxx.R5` pill (`5.0 s`), red warnings (`8.0 s`), and persistent top-right red corner error badge directly into Sony's GPU backbuffer via 10 prologue-verified OpenGL ES 2.0 calls before PPF DMA flush. **Zero flicker on Live View & Menu**, zero GPU calls when idle, full GLES2 state save/restore.
- **Unlimited Streaming to SD Card (`/GYROLOG/G0000.R5`..`G9999.R5`):** Streams directly via Sony's audited RTOS `libInfraFsys.so` in 32 KiB chunks (~23 s each) — no 25-minute RAM limit! Automatically detects whichever drive letter (`A:` or `B:`) holds `/dev/mmca` (never touches internal flash), never overwrites existing files, enforces 32 MiB free-space floor, verifies every closed clip with `Fsys_Stat` + FNV-1a, and rescues flushed chunks on mid-clip battery pull.
- **Zero-Drop 50.00 Hz Hardware Ring + 6-DoF + Dynamic Zoom:** Drains all 16 slots of Sony's 50 Hz hardware gyro ring (`320 ms` buffer, zero drops across Linux pauses) + 3-axis accelerometer (`±2g`, enables dead-level Horizon Lock) + live electronic lens focal length (`0.1 mm` steps, injected frame-by-frame into `.gyroflow` projects) + live IBIS pitch/yaw shift (`pkt3 +0x30/+0x32`).
- **Verified Gyroflow Stabilization (`make_gyroflow_v3.py` / `ibis_gyroflow.py`):**
  - Orientation `yxz`, rolling shutter `33.3 ms` (`TopToBottom`), `6dof.gcsv` (required for Horizon Lock).
  - **IBIS OFF + Gyroflow:** Works cleanly on all lenses (recommended for OSS lenses).
  - **Body-IBIS ON + Gyroflow (non-OSS lenses like Sniper 23mm f/1.2):** Works with `sigma = 0.0` + burst interpolation (`0.3004 µm/LSB` pitch, `0.2709 µm/LSB` yaw, `0 ms` lag -> `r = 0.952 / 0.944`), FFT phase-correlation sync (`-(fft_offset_s - 0.0125) * 1000` ms), and standard settings (`max_zoom = 140%`, HL OFF) — beats IBIS-OFF walking pitch jitter (`0.46` vs `0.56`).

### C. Safe USB Launch & Clip Pull Infrastructure
- **Silent 15 s USB Launch (`a6600_ram_launch.py --run`):** 100% reliable (~26 s wall time) with **no `--poll-receipt`** (avoids `E0846` USB freeze race). Always launch from **Live View** after a 1-second battery pop when switching kits.
- **Read-Only SD Pull (`a6600_sd_pull_clips.py --pull-latest N`)** and **`<= 12 KiB` chunked tmpfs pull (`10 s` Service Mode settle):** 100% reliable.

---

## 2. What Does NOT Work (Hardware Limits & Confirmed Traps)

### A. Video Hardware Limits on `ILCE-6600` (`CXD90045` / `IMX284`)
- **`4K 10b 422 Z90` — BLOCKED (Removed):** Stalls the 4K encoder at `0 sec` (`0 B` file, requires battery pull; A7 III only).
- **`4K 10b 422 All-Intra` — BLOCKED (Removed):** Static frames look OK, but any pan causes severe vertical chroma wrap + gray/pink combing (`CXD90045` 4K YC input DMA buffers are 4:2:0-sized).
- **`100p / 120p 10b 422` — BLOCKED (Removed):** Top-half mosaic static + right-side magenta/blue corruption at both 100M (`C0032`) and 150M (`C0033`). `IMOLA`'s `207M px/s` 8-slice high-speed mode hits the exact same 4:2:2 ceiling as 4K.
- **Unskipped (non-line-skipped) `100p` `1080p` — IMPOSSIBLE IN SENSOR HARDWARE:** All 19 `IMX284` readout modes audited in `av-cam.bin`: none is unskipped 100 fps, and the sensor's stock `1:1` line readout time (`11.49 µs/line`) physically caps 1,080 unskipped lines at ~74 fps.
- **In-Camera Playback of `10b 422` / `6K-1080` Clips — UNSUPPORTED ON BODY:** The a6600 lacks the PXW-Z90 10-bit 4:2:2 decoder pool, and `6K-1080` writes a `3840×2160` MP4 header around a `1920×1080` H.264 stream. Pressing Play in-camera on those clips can hang Playback (clip remains 100% intact on SD and plays cleanly on PC/Mac/phone). **Rule:** Only use in-camera Playback on `Stock 420`, `4K 8b 420`, or `100p Rate` clips — never on `4K 10b 420` or `6K-1080 10b` clips.

### B. Gyro / Stabilization Limits & Gotchas
- **Roll Gyro Hardware Cap (`±42°/s`):** Sony's IBIS MCU hard-clips roll rate (`pkt3 +0x5C`) at `±42°/s` (pitch `±154°/s` and yaw `±143°/s` are fine).
- **OSS Lenses + IBIS ON + Gyroflow:** Not worth calibrating/using (OSS optical shift isn't exposed cleanly in `LENS_SHIFT_PA`); run **IBIS/OSS OFF + Gyroflow** on OSS lenses.
- **Official Gyroflow a6600 Profiles:** Ship with `"frame_readout_time": null` (rolling shutter OFF!). Always use our calibrated `33.3 ms` JSON profiles in `a6600_port/docs/`.
- **Do NOT Gaussian-Smooth IBIS Shift or Rely on Indoor KLT AutoSync:** `sigma > 0` smears hand tremor; dark indoor scenes can drift KLT AutoSync by ~60 ms (use full-clip FFT sync instead).

### C. System & Safety Traps (Never Repeat!)
- **Private Factory Build (`38114_05.2021081001`):** Differs from public July 2020 (`38114_02.2020071501`) — NEVER use prebuilt public `.exe`/a6400 addresses without live-verifying or compiling from source against `ORIL_DATA_VA=0x6450E500` and `LIB_MPR=12665872:409f7b77`.
- **Sony's `60M` Menu Setting Ignores `Cine422` Bitrate Boosts:** Always set Sony's in-camera menu to **`100M`** (for 4K / 6K-1080 / 100p) or **`50M`** (for 1080p 24–60p).
- **NEVER Pass `--poll-receipt` on `--run`:** Polling `GET_FILE2` while `guard` suspends `im.elf` triggers `E0846` USB freeze.
- **NEVER Cache OSD Framebuffer VAs Across Menu ↔ Live View:** Sony unmaps `/dev/stream 0x23a80000` on Live View/REC and switches to single-buffered ESRAM `0xfe33a000`; writing a stale VA crashes `im.elf`.
- **NEVER Mount `/dev/mmca1` RW from Linux:** RTOS owns exFAT on non-Android `CXD90045` bodies; always use `libInfraFsys.so` (`Fsys_*`).
- **Always Pop Battery 1 s Between Different RAM Kits:** Sony's power switch is suspend-to-RAM (`E0902`), leaving `/tmp_bt` populated.

---

## 3. Built Offline — Ready for Live 5-Second Super-Scan & Testing (`38114_05.2021081001`)

All 7 remaining mods plus one unified strictly read-only Super-Scanner are **compiled with Zig, audited (0 NEON, 0 bad libc helpers, 0 forbidden PIC relocs), and Unicorn-verified (9/9 suites, 47/47 checks + 6/6 `--check` PASS)** with zero USB contact. All accept `--scan-report <super_scan_report.txt>` to swap in confirmed Aug 2021 offsets before live testing:

| Kit / Builder Script | `.mod` / `.so` Size | Unicorn Checks | Status & Key Notes |
|---|---|---|---|
| **Super-Scanner** (`build_super_scan_20210810_kit.py`) | `14,468 B` `.so` | PASS | Strictly `O_RDONLY`, writes only `/tmp_bt/super_scan_report.txt`, 0 `DT_NEEDED`, 0 forbidden strings (includes Playback signatures) |
| **`WiFiSync`** (`build_wifisync_20210810_kit.py`) | `196,644 B` `.mod` | 5/5 PASS | Built in strict read-only `--dry-run` probe mode (`WS_MODE_DRY_RUN`, `on_allowed=0`) |
| **`MenuTouchFull`** (`build_menu_touch_full_20210810_kit.py`) | `4,948 B` `.mod` | 3/3 PASS | Single-target `TGT1` ORIL lock; fixed `op_new = 0x000fda9c` (`.rel.plt` verified) |
| **`PhotonBin 6MP`** (`build_photon_bin_6mp_20210810_kit.py`) | `8,324 B` `.mod` | 4/4 PASS | `TGT1` + runtime ORIL lock, 6-item `SMNU`, Mconv + 1H2H + 6MP Bayer ARW |
| **`FocusPull`** (`build_focus_pull_20210810_kit.py`) | `4,928 B` `.mod` | 6/6 PASS | Zero-hook, non-blocking `SYS_clone` worker, Cinema S minimum-jerk 257-entry table, Ping-Pong |
| **`DoubleExposure`** (`build_double_exposure_20210810_kit.py`) | `5,124 B` `.mod` | 5/5 PASS | Exact Sony `Fsys_Open(path,&h,flags)` ABI + `/dev/mmca` lock, 16-bit Uncomp + ARW 2.3 cRAW |
| **`Playback AF Box`** (`build_af_box_burst_20210810_kit.py`) | `4,256 B` `.mod` | 6/6 PASS | Hooks `MprIf::PlayStillImage` for live EXIF MakerNote `0x2027` (`FocusLocation`) + GLES2 box/cross strictly in unzoomed Single Photo Playback |
| **`OpenGate4K`** (`build_opengate_20210810_kit.py`) | `4,008 B` `.mod` | `--check` PASS | Parameterized `ORIL`, 1 `RLC1` reloc word, fail-closed until live `av-cam.bin` diff |

> **Mutual Exclusions (`EXC1` Auto-Switching via upgraded `core.bin` `b854d1f9...`):**
> Enabling any mod automatically disables the conflicting active mod in the same group **before** checking hook bytes — verified by `audit/test_excl_groups_verify.py` (0 ungrouped hook overlaps across all 9 mods):
> - **Group 1 (RAW):** `PhotonBin 6MP` ↔ `DoubleExposure` (`libObj.so + 0x00DF1D20`)
> - **Group 2 (GLES2 overlay):** `GyroLogV5` ↔ `Playback AF Box` (`libObj.so + 0x00793cf4`)
> - **Group 3 (Video sensor/encoder):** `Cine422` ↔ `OpenGate4K`

## 4. Future / Optional Next Projects
1. **Magic-Lantern-Style SD Autoload (`docs/AUTOLOAD_PRISMBOOT_DESIGN.md`):** Design ready (stock SD = 100% stock, modded SD = auto-loads from `PRIVATE/PRISM/`); intentionally deferred until explicitly requested.
2. **AlphaPrism Upstream Contribution:** Sanitized `ILCE-6600` findings report (zero personal data/binaries).
