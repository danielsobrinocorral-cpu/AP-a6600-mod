# Hardware & Firmware Map — Sony ILCE-6600 (`38114_05.2021081001`)

Single source of truth for all **live-verified** physical RAM addresses, sensor layouts, calibration constants, and Gyroflow integration specs on the user's August 2021 factory sub-build (`38114_05.2021081001`).

> **VA ↔ PA Mapping:** `PA = VA - 0x60000000` (`av-cam.bin` loads at `VA 0x635C6000` / `PA 0x035C6000`).

---

## 1. Firmware Fingerprints (Live Scan Verified)

| Field | Value (`38114_05.2021081001`) | Notes |
|---|---|---|
| `VERSION` | `38114_05.2021081001` | Factory Aug 2021 v1.10 (differs from July 2020 `38114_02.2020071501`!) |
| `AVCAM_SIZE` | `16925472` B | `/system/av-cam.bin` |
| `AVCAM_FNV64` | `b68bf888dfebef69` | Full-file FNV-1a 64-bit |
| `ORIL_MAGIC` | `0x4C49524F` | Offset `+0x04` of `av-cam.bin` |
| `ORIL_DATA_VA` | `0x6450E500` | Fail-closed guard offset `+0xB8` |
| `ORIL_DATA_SZ` | `0x000D103C` | Fail-closed guard offset `+0xBC` |
| `LIB_IM` | `21820:bb127ecb` | `/usr/bin/im.elf` (`size:fnv4k`) |
| `LIB_MPR` | `12665872:409f7b77` | `/usr/lib/libmpr.so` — **differs from July 2020!** |
| `LIB_FSYS` | `411504:e1c5b626` | `/usr/lib/libInfraFsys.so` |

---

## 2. Live-Verified Physical RAM Addresses (`38114_05.2021081001`)

| Symbol | Physical Addr (`PA`) | Virtual Addr (`VA`) | Format / Fields | Verified Live On |
|---|---|---|---|---|
| `MCU_PKT0_PA` | `0x040E4320` | `0x640E4320` | 128 B SPI packet 0 (same 4 KiB page `0x040E4000` as pkt1–4) | Run 6 |
| `MCU_PKT1_PA` | `0x040E43A0` | `0x640E43A0` | `+0x5A` BE16 `ax_raw` (`-1g` upright), `+0x5C` BE16 `ay_raw`, `+0x5E` BE16 `az_raw` (`±2g` 3-axis accel) | Run 6, Phase A, Probe 1, v3 |
| `MCU_PKT3_PA` | `0x040E44A0` | `0x640E44A0` | `+0x2A` BE16 `gx` (Pitch), `+0x2C` BE16 `gy` (Yaw), `+0x5C` BE16 `gz` (Roll, offset-binary `96..3854`, `±42°/s` cap), `+0x30` BE16 IBIS **Pitch** Shift (**`0.3004 µm/LSB`**, `k=-1.6414×0.183`, `sigma=0.0`), `+0x32` BE16 IBIS **Yaw** Shift (**`0.2709 µm/LSB`**, `k=-1.4803×0.183`, `sigma=0.0`), `+0x56/+0x58` BE16 Pitch/Roll Hall L/R (12.5 Hz; `sum`=Pitch coils, `diff`=Roll) | Runs 3–6, Phase A, Probe 1, v3, v4 (`C0014`) |
| `RING_IDX_PA` | `0x0444E98A` | `0x6444E98A` | `uint16_t` (`0..15`), advances at crystal-exact **50.0000 Hz** (`19.99999 ms`) in PAL 25p (2× fps; 16 slots = 320 ms hardware buffer) | Runs 3–4, Probe 1, v3 |
| `RING_16X10_PA` | `0x0444E992` | `0x6444E992` | 16 × 20 B native **LE16** slots: `+0x00` `gx`, `+0x02` `gy`, `+0x04` `gz`, `+0x06` `flen_mm`, `+0x08/+0x0A` cached IBIS X/Y (can zero in some modes — prefer `pkt3 +0x30/+0x32`), `+0x0E` rate/mode, `+0x10/+0x11` status | Runs 3–4, Probe 1, v3 |
| `IMG_REC_FLAG_PA` | `0x0450C492` | `0x6450C492` | `uint8_t`: `0` in standby/menu/USB, flips cleanly `0 → 1` ~566 ms before video frame 0 on REC START, flips `1 → 0` on REC STOP | Probe 1 (`C0012`), v3 (`C0013`) |
| `IMG_4K_FLAG_PA` | `0x0450C49A` | `0x6450C49A` | `uint8_t` Imager 4K thermal state flag | Probe 1 |
| `IMG_MOV_THERM_PA` | `0x045BA140` | `0x645BA140` | Imager thermal timer struct (`+0x00` mode 0, `+0x10` mode 1) | Probe 1 |
| `IBIS_CFG_PA` | `0x0434F454` | `0x6434F454` | `+0x00` `u32` IBIS enable (`0`=OFF, `1`=ON), `+0x20` `u32` mode flag (reads `1` on both OSS and non-OSS electronic lenses — detect OSS via IBIS shift amplitude instead!), `+0x24` movie mode, `+0x38` lens mode, `+0x120` manual SteadyShot flen | Probe 1, v3, v4 (`C0014`/`C0015`) |
| `LENS_MANUAL_PA` | `0x044C7988` | `0x644C7988` | `uint8_t`: `0` = electronic E-mount lens, `1` = manual/unmounted lens | Probe 1, v3 |
| `LENS_FLEN_PA` | `0x04453F98` | `0x64453F98` | `+0x02` `uint16_t` LE: live electronic lens focal length in **`0.1 mm`** (`180` = `18.0 mm`, `1050` = `105.0 mm`) | Probe 1 (`18..105 mm`), v3 (`18..34 mm`) |
| `LENS_SHIFT_PA` | `0x044541B6` | `0x644541B6` | `+0x00/+0x02` LE16 lens shift (read `0` on 18–105mm G OSS in Probe 1) | Probe 1 |
| `SEQ_CTX_PA` | `0x044411CC` | `0x644411CC` | Sequence context (`+0x114` `movrec_mode`, `+0x788` SteadyShot movie state, `+0x790` manual flen) | Gyro Scan, Probe 1 |
| `GYRO_STRUCT_PA` | `0x043D8F3C` | `0x643D8F3C` | Static/calibration gyro resource (`api_get_gyro_act_sens_rsrc`) | Gyro Scan |
| `IBIS_AXIS_BASE_PA` | `0x04106948` | `0x64106948` | IBIS diagnostic struct (stride `0x2A8`), `IBIS_COMMON_PA = 0x0434EF4C` | Gyro Scan |
| `CINE_ROW_BASE_PA` | `0x03E51108` | `0x63E51108` | `config_start_param_avc` (stride `0x64`): rows `0..5` = 4K, `6..7` = 120p/100p 100M (`prof 643301000107`, `mn 003c0002/00300002`), `10..14` = HD 50M | Live Scan, `c6k_probe_run1` |
| `CINE_CH_4K_BASE_PA` | `0x03E55AA8` | `0x63E55AA8` | `create_ch` table (stride `0x28`): `0..5` 4K (`000101030507`), `6..7` 120p/100p (`0x03E55B98`, `000101020107`), `10..14` HD (`0x03E55C38`) | Live Scan, `c6k_probe_run1` |
| `SSYC_YC_MODE_PA` | `0x04369F2C` | `0x64369F2C` | `SSYC[0]` `.bss` (`yc_mode_b0` `+0x00`, `f8` `+0x48=0x04369F74`, `11c` `+0x6C=0x04369F98`; stock `{0x295, 1}`, patched `{0x2D9, 0}` for `6K-1080`; exact `NR_WORK - 0x8014 + 0x163A4`) | `c6k_probe_run1` |
| `SITE7_APL0_PA` | `0x0391EED4` | `0x6391EED4` | `Sequence_Movie` APL0 bypass (`8 B`, stock `013b042b1ad8e64b`, patched `002b1bd0012317e0`; 64/64 B window bit-identical to ref) | `c6k_probe_run1` |
| `SITE8_CHROMA_PA` | `0x03686BEE` | `0x63686BEE` | `IMOLA input_image_chroma` (`2 B`, stock `0023` -> patched `0123`) | `c6k_probe_run1` |
| `SITE9_IBUFWIDTH_PA` | `0x039EED68` | `0x639EED68` | `IMOLA InputBufferWidth ×2` when `compress == 0` (`26 B`) | `c6k_probe_run1` |

---

## 3. Verified Gyroflow Calibration & Coordinate Frame

- **Right-handed intermediate camera frame (`make_gyroflow_v3.py`, unified `GSCALE_OUT = 0.000250000 rad/s/LSB`):**
  - `gx_out` (`pitch_UP`) = `-0.001320 * (gx_raw - bx) / 0.000250` (`R² = 0.9866`, `±154°/s`)
  - `gy_out` (`yaw_RIGHT`) = `-0.001223 * (gy_raw - by) / 0.000250` (`R² = 0.9942`, `±143°/s`)
  - `gz_out` (`roll_CW`) = `+0.000379 * (gz_raw - bz) / 0.000250` (`R² = 0.9399`, hard-clips `±42°/s` in MCU)
  - `ax_out = +ay_raw` (`pkt1 +0x5C`), `ay_out = +ax_raw` (`pkt1 +0x5A`, reads `-16,167 LSB = -1g` upright), `az_out = +az_raw` (`pkt1 +0x5E`), `ascale = 1 / |a_quiet| ≈ 0.00006198 g/LSB`.
- **Gyroflow v1.7.1 orientation tag:** **`orientation,yxz`** (verified by Gyroflow Auto Sync ±1 ms AND visually verified Horizon Lock straightening a 32° sideways tilt to `0.0°`!).
- **Rolling shutter (4K 25p full-width 6K-oversampled):** **`frame_readout_time = 33.3 ms`**, `frame_readout_direction = "TopToBottom"`. Effective 4K 25p sensor width = `22.30 mm` (`172.23 px/mm`, matching Sony's official 18mm profile `fx = 3100.06 px` → `23mm` `fx = fy = 3961.2 px`, stored in `docs/sony_a6600_23mm_33ms.json`).
- **Verified Body-IBIS Calibration (`C0014`/`C0015`, Sniper 23mm f/1.2 electronic, `docs/a6600_ibis_cal_sniper23.json`):**
  - **CRITICAL (`sigma = 0.0` + burst interpolation):** Gaussian-smoothing `ibis_x`/`ibis_y` before differentiating smudges out 3–10 Hz hand tremor and attenuates gain! Linearly interpolating burst-duplicate samples (`meta bit 8 == 1`) and differentiating unblurred (`smooth_sigma = 0.0`) achieves **`r = +0.9520` (Pitch) and `r = +0.9439` (Yaw)** direct 50 Hz cancellation on frozen handheld video (`C0014` quiet segment `0.6–3.8 s`).
  - `pkt3 +0x30` (`ibis_x`) = **Pitch** sensor shift (`0 ms` lag vs gyro, `k_p_ix = -1.6414` relative to `0.1830 µm/LSB` → **`0.3004 µm/LSB`**).
  - `pkt3 +0x32` (`ibis_y`) = **Yaw** sensor shift (`0 ms` lag vs gyro, `k_y_iy = -1.4803` relative to `0.1830 µm/LSB` → **`0.2709 µm/LSB`**).
  - `pkt3 +0x56/+0x58` (`hall_l`/`hall_r`): 12.5 Hz (every 4 samples) symmetric left/right pitch voice-coil Hall sensors (`hall_l + hall_r` tracks pitch, `hall_l - hall_r` tracks roll).
  - **Sync & Zoom Gotcha:** Full-clip 2D FFT phase-correlation sync is far more reliable indoors than Gyroflow's 5-point KLT AutoSync (which drifted 61 ms late on dark indoor `C0014`). Convert FFT midpoint offset to Gyroflow offset via `gf_offset_ms = -(fft_offset_s - 0.0125) * 1000` (accounts for half-frame + rolling-shutter center; verified on both `C0014` `-554.0 ms` and `C0015` `-428.0 ms`). With `max_zoom = 140%` (HL OFF), `C0014` IBIS-ON walking pitch jitter (`0.46`) beats SteadyShot-OFF `C0015` (`0.56`)!
- **Dynamic Zoom `.gyroflow` injection (`make_gyroflow_v3.py`):**
  - Export project with `--export-project 3` (embeds `file_metadata` as `base91(zlib(CBOR))`).
  - Decode CBOR map, populate `lens_positions` (`{vid_us: fl_mm}`) and `lens_params` (`{vid_us: {"focal_length": fl_mm, ...}}`) shifted by exact autosync offset (`-566 ms`), add `calibration_data.interpolations` (`18, 24, 35, 50, 70, 105 mm`), re-encode CBOR → zlib → base91, and clear `gyro_source.filepath = ""`.
  - Verified live on `C0013.MP4`: Gyroflow tracks `18.0 → 21.0 → 28.0 → 34.0 → 26.0 → 18.0 mm` frame-by-frame!

---

## 4. Live-Verified OSD Display Buffers (`38114_05.2021081001`, `osd_probe_run1`)

Captured 100% read-only inside `im.elf` (`PID 149`) across USB / Menu / Live View / Movie REC (`REC=0 -> 1`):
- **Menu / USB (`SNAP 1..3`):** Two `0x96000` (`640×480` RGBA4444) `/dev/stream` buffers mapped (`off=0x23a80000` + `off=0x23b16000`), plus two `0x81000` `/dev/stream` buffers (`off=0x23c30000` + `off=0x23cb0000`).
- **Live View & Movie REC (`SNAP 4..5`):** Sony **UNMAPS `off=0x23a80000` completely** and switches the active `0x96000` (`640×480` RGBA4444) plane to **single-buffered ESRAM `/dev/mem` (`off=0xfe33a000`)**!
- **Mandatory Safety Rule:** NEVER cache an OSD VA across Menu → Live View → Movie mode switches! Always re-scan `/proc/self/maps` right before every draw (`osd_refresh_live_surfaces()`) AND always finish `Fsys_WriteAndFlush` + `Fsys_Close` + `Fsys_Stat` before drawing any post-REC toast!
- **Synchronous POST-GPU / PRE-DISPLAY VDF OSD Commit Hook (`libObj.so`, `TGT1` ORIL-locked):**
  - `libObj.so` live RX size = `0x012fd000` (exact match to unpacked ref `0x12fc580` page-rounded).
  - Full verified rendering order inside `libObj.so`:
    1. `ux::gfxeng::GraphicsEngine::renderFrame` (`+0x005f3968`, live-verified `RHOOK_HITS=199` on `38114_05.2021081001`) queues DMP SMAPH-S30 OpenGL ES 2.0 draw calls (`0x5ec9c4`) -> calls `0x0063ebe0` (`[g_gfx_ctx + 0x5c]`, OSD brightness shader pass — GPU has NOT finished yet!) -> calls `0x0063e9a8` (`eglSwapBuffers`).
    2. `eglSwapBuffers` runs DMP SMAPH-S30 P3D rasterization + hardware **PPF DMA copy** (`640×480×2` = `614,400 B`) into the active `grm::bmp::BitmapImpl` framebuffer (`23a80000`/`23b16000` in Menu, `fe33a000` ESRAM in Live View) — which overwrote earlier CPU draws done at `0x0063ebe0`!
    3. `dmpNative::WindowImpl` (`+0x0071307c` -> `+0x0070c2d8`) builds 32-byte display commit entries (`+0x00/+0x02` vis_w/h, `+0x1c` `BitmapImpl*`) and calls **`libObj.so + 0x0070b08a(vdf_if, entries, count)`**, which tail-calls `0x0070f5dc` (`OSDPin::send` to `av-cam`/VDF).
  - Verified `grm::bmp::BitmapImpl` layout in a6600 `libObj.so` (`vtable 0x01355308`, getters `0x6792b8..0x67932e`): `info = *(bmp + 0x04)`, `va = *(bmp + 0x08)`, `vis_w = *(u16*)(info + 0x10)`, `vis_h = *(u16*)(info + 0x12)`, `alloc_w = *(u16*)(info + 0x18)`, `fmt = *(u32*)(info + 0x1c)` (`1` = RGBA4444).
  - Hooking **`libObj.so + 0x0070b08a`** (`orig_hex = 2de9f04700f1080800af0446`, 12 bytes, zero PC-relative instructions, `TGT1` `word_patches` resume `0x0070b097`) runs **AFTER** GPU PPF copy finishes and **BEFORE** `0x0070f5dc` sends the frame to VDF/LCD, reading exact `entries[i].bmp->va` (zero per-frame `/proc/self/maps` parsing!) and flushing CPU D-cache via ARM `cacheflush` (`0x000f0002`, matching AlphaPrism `arrivederci_live.c`).
- **Zero-Flicker Pre-`eglSwapBuffers` GPU GLES2 Hook (`libObj.so + 0x00793cf4`, `GyroLogV5` upgraded):**
  - Why post-GPU VDF still showed a faint Live View pulse: Live View ESRAM (`0xfe33a000`) is **single-buffered** and continuously scanned out by LCD/EVF while Sony's PPF DMA overwrites it before CPU compositing runs at `0x0070b08a`.
  - **Note on `0x007875c0` (dead path!):** Earlier hook at `libObj.so + 0x007875c0` never fired (`RHOOK_HITS=0` live!) because Sony's UI uses `eglSwapBuffers` (`0x00738af0`) -> `rm_kick_thread` (`0x0072dde0`) -> `0x00787a20` -> `0x00786ac0`, NOT synchronous `0x007875c0`.
  - Exact verified live call chain in `libObj.so`: `ux::gfxeng::GraphicsEngine::renderFrame` (`0x005f3968`) -> `0x0063e9a8` -> `gemini::GraphicsContext3DOGL::swapBuffers` (`0x00799bb0`) -> **`gemini::GraphicsContext3DShaderMusashi::swapBuffers` (`0x00793cf4`)** -> `bl #0x00738af0` (`eglSwapBuffers(dpy, surf)`) -> `0x0073a930` (`es_swap_buffers`) -> `rm_kick_thread` (`0x0072dde0`) -> PPF DMA to ESRAM `0xfe33a000` / Menu `0x23a80000`.
  - Hooking **`libObj.so + 0x00793cf4`** (`orig_hex = 90b583b0044602afd0f86811`, 12 bytes, zero PC-relative instructions, `TGT1` `word_patches` resume `0x00793d01`) renders the pill/badge directly into the active GLES2 backbuffer right before `eglSwapBuffers` submits the frame — one single atomic hardware transfer!
  - All 10 statically linked OpenGL ES 2.0 functions in `libObj.so` (softfp ABI, bottom-left `y_gl = fb_h - y - h` verified at `0x79942e`, all 10 verified fail-closed against exact 8-byte prologues at runtime):
    - `glEnable` `+0x0076a490` (`2de9f04700af0546`)
    - `glDisable` `+0x0076a700` (`2de9f04700af0546`)
    - `glIsEnabled` `+0x00767e80` (`2de9f04700af0546`)
    - `glScissor` `+0x00767470` (`2de9f04f85b002af`, writes `[ctx+0x60c..0x618]`)
    - `glClearColor` `+0x0076b960` (`2de9f04f85b002af`, 4 softfp IEEE-754 float words in `r0..r3`, writes `[ctx+0x6a8..0x6b4]`)
    - `glClear` `+0x0076ba00` (`2de9f04700af0546`, validates `0x4000` -> `b.w #0x773700`)
    - `glColorMask` `+0x0076b7a0` (`2de9f04f85b002af`, writes `[ctx+0x698..0x69b]`)
    - `glGetIntegerv` `+0x00768dd0` (`2de9f04700af0e46`)
    - `glGetFloatv` `+0x007690d0` (`2de9f04700af0e46`)
    - `glGetBooleanv` `+0x007693e0` (`2de9f04700af0e46`)
