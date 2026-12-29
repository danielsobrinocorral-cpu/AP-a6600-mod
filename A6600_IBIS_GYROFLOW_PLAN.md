# Sony a6600 (`ILCE-6600`, FW v1.10) — IBIS + Gyroflow Implementation Plan

**Safety contract:** 100% RAM-only, read-only toward the IBIS control loop, zero flash writes, zero interference with live recording or IBIS stabilization.

---

## 1. What We Already Confirmed in Your `ILCE-6600` Firmware (Offline)

1. **Your camera's `.MP4` files ALREADY contain a Sony `RTMD` (`Timed Metadata Media`) track!**
   - Verified on `C0001.MP4`: 3 tracks (`vide`, `soun`, `meta` = 192 SMPTE KLV samples of `1,024 B`, 1 per video frame). It currently logs Iris (`0x8000`), Focus (`0x8001`), Shutter (`0x8109`), and ISO (`0x8115`), **without** Focal Length (`0x8008`), Gyro (`0xE431`), or IBIS/OIS (`0xE432`/`0xE433`).
2. **`av-cam.bin` ALREADY tracks 3-axis Gyro, 2-axis IBIS Hall sensors, Lens OSS feedback, AND live Focal Length (`flen`):**
   - **3-axis Gyro:** `[ACTSENS_R_I]: %s %d gyro x[%06d],y[%06d],z[%06d]`, `Gyro Data >> (yaw:%d, pit:%d, roll:%d)`, `api_get_gyro_act_sens_rsrc`, `gyro_sync_id: %u`
   - **2-axis IBIS Hall-effect & servo telemetry:** `KDGyro_AD_0/1`, `KTGyro_AD_0/1`, `Hall_AD_0/1`, `FIT_OUT_0/1`, `FusionOUT_0/1`, `HallPIDOUT_0/1`, `GyroPIDOUT_0/1`, `AllPIDOUT_0/1`, `PWMOUT_0/1`
   - **Lens Focal Length (Zoom) & OSS feedback (e.g. Sony E PZ 18–105mm f/4 G OSS):** `flen` (live focal length for per-frame FOV & rolling-shutter correction during zoom) and `CallBack_SteadyShotInfo_Com` / `LC<-LENS` (lens OIS feedback, since with an OSS lens SteadyShot ON uses 5-axis hybrid: lens OSS for pitch/yaw + body IBIS for X/Y/roll).
3. **CPU 3 is completely free of real-time camera IRQs (AlphaPrism E1880):**
   - `liro` (the RTOS running `av-cam.bin` and IBIS) runs on CPUs `0, 1, 2`. **CPU 3 serves zero `liro` IRQs** — making it the ideal home for a passive Linux userspace logger thread.

---

## 2. Storage & Real-Time Safety Architecture (Zero Frame Drops, Zero IBIS Interference)

### Why NOT byte-by-byte writes or blocking hooks?
- **Never block IBIS:** Sony's IBIS voice-coil servo loop runs at high frequency (typically 1–4 kHz). Pausing or doing I/O inside it would cause IBIS oscillation/jitter or dropped video frames.
- **Never write byte-by-byte to SD:** Small unbuffered writes cause SD card flash-page stalls that compete with 4K video writes (12.5–30 MB/s).

### The Safe Architecture: Passive Read-Only Tap + RAM Ring Buffer + Calm Flush
1. **How we read data (Priority order — safest first):**
   - **Preferred (ZERO `av-cam.bin` hooks!):** A Linux thread pinned to **CPU 3** opens `/dev/mem` **`O_RDONLY` (`PROT_READ` only!)** and passively polls the live gyro + Hall-effect RAM struct at **200–500 Hz** alongside `clock_gettime(CLOCK_MONOTONIC)`. Literally **zero instructions patched in `av-cam.bin`** and **zero effect on IBIS**.
   - **Fallback (only if passive polling misses sub-frame timing):** A tiny ~10-instruction **lock-free SPSC ring buffer** (~20 ns per sample, zero locks, zero syscalls) written by `av-cam.bin` into a reserved RAM slot and drained asynchronously by the CPU-3 Linux thread.
2. **How much RAM does gyro + Hall data actually take?**
   - Packed sample (`20 B`): `uint32_t ts_us`, `int16_t gx, gy, gz`, `int16_t hall_x, hall_y`, `uint16_t sync_id`, `uint16_t flags`.
   - At **500 Hz**: `500 × 20 B = 10 KB/s` (**0.08%** of a 100 Mbps 4K video stream!).
   - **1 minute = `600 KB`** · **5 minutes = `3 MB`** (camera has ~53 MB free Linux RAM).
3. **How we save to SD without ever dropping a frame:**
   - **Short clips (Phases 1–3, up to ~5 min):** Record 100% into a pre-allocated **4 MB RAM buffer** (zero SD writes during recording!). The moment recording stops (`REC: 1 → 0`), flush once sequentially to the SD card next to the clip (`Cxxxx_gyro.gcsv`, `Cxxxx_hall.csv`).
   - **Long clips (Phase 4+):** Double-buffered **64 KB** blocks flushed asynchronously from CPU 3 every ~6.4 seconds (tiny sequential burst, zero contention with video).

---

## 3. Step-by-Step Implementation Route

### Phase 0 — Offline Reverse Engineering (Can Start RIGHT NOW While Traveling!)
*100% offline on your PC using unpacked `ILCE-6600` `av-cam.bin` — zero camera needed.*
1. Locate and disassemble the callers of:
   - `[ACTSENS_R_I]` (`gyro x, y, z`) and `api_get_gyro_act_sens_rsrc`
   - `Gyro Data >> (yaw, pit, roll)` and `gyro_sync_id`
   - `Hall_AD_0` / `Hall_AD_1` / `KDGyro_AD_0/1` IBIS telemetry formatter
2. Identify the exact **global RAM struct addresses**, data types (`int16`/`int32`), units/scale factors, and a **recording-active flag** (so the logger auto-starts and auto-stops with the REC button).
3. Add those signatures to a strictly read-only **5-second scanner** (`libJit_scan_gyro_a6600.so`) so we can resolve their shifted `38114_05.2021081001` addresses when you're back with your camera.

### Phase 1 — IBIS OFF + Raw Gyro File (`Cxxxx_gyro.gcsv`)
*Goal: Prove clean, drift-free Gyroflow stabilization with the sensor mechanically locked.*
1. Turn **SteadyShot OFF** in Sony's menu.
2. Run passive `/dev/mem` (`PROT_READ` only) logger on CPU 3 → RAM buffer → flush on REC stop to **`Cxxxx_gyro.gcsv`** (Gyroflow's native open `.gcsv` format: `GYROFLOW IMU LOG`, `tscale`, `gscale`, `t,gx,gy,gz`).
3. Test in **Gyroflow** on PC with a handheld 4K test clip (`Cxxxx.MP4` + `Cxxxx_gyro.gcsv`):
   - Determine exact 3-axis orientation (`XYZ` / signs), `gscale` (`rad/s per LSB`), and rolling-shutter readout time (~25–30 ms on a6600 4K 25p/24p).
   - Verify rock-solid Gyroflow stabilization with **0 dropped frames** and **0 IBIS issues**.

### Phase 2 — IBIS ON + Separate Hall-Effect File (`Cxxxx_hall.csv`)
*Goal: Capture IBIS sensor shift cleanly alongside gyro without touching IBIS.*
1. Turn **SteadyShot ON** in Sony's menu.
2. Extend the exact same passive RAM logger to write **two** files on REC stop:
   - `Cxxxx_gyro.gcsv` (`ts_us, gx, gy, gz`)
   - `Cxxxx_hall.csv` (`ts_us, hall_0, hall_1, kdgyro_0, kdgyro_1, sync_id`)
3. Record a slow pan/tilt + walking test clip and calibrate offline on PC:
   - Measure exact `Hall_AD_0/1` range, sign, axis mapping (X/Y sensor shift), **conversion factor (`LSB → mm` / `LSB → pixels`)**, and phase lag between gyro and Hall actuator.

### Phase 3 — Unified IBIS + Gyroflow File
*Goal: One drop-in file per clip that works cleanly in Gyroflow with IBIS ON!*
Two complementary options (we will prototype both offline on Phase 2's captured clips first!):
- **Option A — Unified `.gcsv` (`Cxxxx_unified.gcsv`):** Combine gyro angular velocity with the calibrated Hall-effect sensor-shift derivative (scaled by focal length from `CxxxxM01.XML` / `RTMD`) so Gyroflow sees the **net optical motion** the sensor actually experienced.
- **Option B — Native Sony `RTMD` KLV injection (`0xE431` Gyro + `0xE432` IBIS Shift):** Since `C0001.MP4` **already has a Sony `RTMD` track** and Gyroflow's `telemetry-parser` natively supports Sony's exact `0xE431` + `0xE432` IBIS compensation math, a small PC companion tool (or later on-camera post-REC helper) can write both streams straight into the MP4's `RTMD` metadata — zero custom math needed inside Gyroflow!

### Phase 4 — Production Polish (After Phases 1–3 Are Proven)
- Add automatic **double-buffered 64 KB async flushing** for recordings > 5 minutes.
- Add a clean `Mods → GyroLog` toggle (`OFF` / `ON (RAM->SD)`) alongside `Cine422` in your `Mods` tab.
- Contribute the full `ILCE-6600` gyro/Hall struct map and receipts to AlphaPrism!
