# Phase 0 Offline Map — `ILCE-6600` Gyro & IBIS Hall-Effect RAM Structs

> **Important:** All VAs/PAs below are from the unpacked July 2020 updater (`38114_02.2020071501`, `av-cam.bin` 16,825,940 B). They are used **ONLY** as a structural map to build **read-only byte-signature scanners** that will resolve the exact shifted addresses on the user's physical **`38114_05.2021081001`** camera. Never hardcode July 2020 addresses for `38114_05.2021081001`.

---

## 1. Live 3-Axis Gyro Struct (`api_get_gyro_act_sens_rsrc`)

- **Function VA (July 2020):** `0x63A79870` (log string `[ACTSENS_R_I]: %s %d gyro x[%06d],y[%06d],z[%06d]` @ `0x63F7EF21`)
- **Global RAM struct pointer (July 2020):** VA `0x643C28C4` → PA **`0x043C28C4`** (resolved via `0x63A79870: ldr r3, [pc, #0xb0]; ...; add r3, pc`)
- **Verified UNIQUE 32-byte signature (`matches = 1` in entire 16.8 MB `av-cam.bin`):**
  ```hex
  93f89240 93f89120 93f89410 42ea0424 93f89320 93f89650 42ea0121 93f89520
  ```
  *(Matches `0x63A79878..0x63A79898`; the `ldr r3, [pc, #imm]` + `add r3, pc` sits 8 bytes earlier, letting a read-only scanner compute the exact shifted RAM struct PA on `38114_05.2021081001` automatically!)*
- **Verified struct layout (from `0x63A79878..0x63A798EA`):**
  - `+0x91`, `+0x92`: `raw_x = (u16(b[0x92]) << 8) | b[0x91]`
  - `+0x93`, `+0x94`: `raw_y = (u16(b[0x94]) << 8) | b[0x93]`
  - `+0x95`, `+0x96`: `raw_z = (u16(b[0x96]) << 8) | b[0x95]`
  - `+0xBD..+0xC5`: Factory 3×3 axis-orientation matrix (`int8_t m[3][3]`)
    - `gyro_x = (int16_t)(m[0]*raw_x + m[1]*raw_y + m[2]*raw_z)`
    - `gyro_y = (int16_t)(m[3]*raw_x + m[4]*raw_y + m[5]*raw_z)`
    - `gyro_z = (int16_t)(m[6]*raw_x + m[7]*raw_y + m[8]*raw_z)`
- **Safety advantage:** Pure static global RAM struct! A Linux userspace thread on **CPU 3** can read `+0x91..+0x96` and `+0xBD..+0xC5` via read-only `/dev/mem` (`PROT_READ`) with **ZERO hooks in `av-cam.bin`**.

---

## 2. Live 2-Axis IBIS Servo & Hall-Effect Struct Array (`get_ibis_axis_struct`)

- **Getter VA (July 2020):** `0x638A6B00` (called by IBIS CSV telemetry formatter `0x63855024`, header `KDGyro_AD_0, KTGyro_AD_0, Hall_AD_0, ..., KDGyro_AD_1, KTGyro_AD_1, Hall_AD_1, ...`)
- **Disassembly of `get_ibis_axis_struct(uint32_t axis)`:**
  ```asm
  0x638a6b00: ldr   r3, [pc, #0xc]    ; pool = 0x0084de3e -> base = 0x640f4948 (PA 0x040f4948)
  0x638a6b02: mov.w r2, #0x2a8        ; stride = 0x2A8 bytes per axis
  0x638a6b06: add   r3, pc
  0x638a6b08: mla   r0, r2, r0, r3    ; returns &ibis_axis[axis] (axis 0 & axis 1)
  0x638a6b0c: bx    lr
  ```
- **Verified UNIQUE 12-byte signature (`matches = 1` in entire 16.8 MB `av-cam.bin`):**
  ```hex
  4ff42a72 7b44 02fb0030 7047
  ```
  *(Matches `0x638a6b02..0x638a6b0e`; the `ldr r3, [pc, #0xc]` sits 2 bytes earlier, letting a read-only scanner compute the exact shifted `ibis_axis[0..1]` base PA on `38114_05.2021081001` automatically!)*
- **Common IBIS struct getter (`0x638A6B14`):** VA `0x64338BA8` → PA `0x04338BA8`
- **IBIS telemetry control struct (`0x6384F4F4`):** VA `0x6431F0A8` → PA `0x0431F0A8`
- **Verified live field offsets inside each `0x2A8`-byte `ibis_axis[0..1]` struct (`0x6385503E..0x638551D8`):**
  - `+0x2A0` (`uint16_t`): Live ring-buffer head index `idx`
  - `+0xCC` (`int32_t`): `KDGyro_AD`
  - `+0xD8` (`int32_t`): `KTGyro_AD`
  - **`+0x194 + idx*4` (`int32_t`):** **`Hall_AD_0` / `Hall_AD_1`** (live IBIS Hall-effect sensor position!)
  - `+0x124 + idx*4` (`int32_t`): `FIT_OUT`
  - `+0x4C + idx*4` (`int32_t`): `FusionOUT`
  - `+0x264`, `+0x26C`, `+0x278`, `+0x288`: `HallPIDOUT`, `GyroPIDOUT`, `AllPIDOUT`, `PWMOUT`

## 3. Lens OSS Callback, Live Focal Length & SteadyShot Movie State

- **OSS Lens callback (`CallBack_SteadyShotInfo_Com_1st`):** `0x63871EF0` — parses lens SteadyShot info packet from the E-mount lens (auto-detects OSS lenses like Sony 18–105mm G OSS vs non-OSS like Sirui Sniper 23mm f/1.2 vs dumb adapters).
- **Live Focal Length (`Scene,%d,FocalLength,%d`, `0x63B6CFFA`):** `uint16_t` at `[scene_ctx + 0x70C]` (tracks live zoom on electronic lenses like the 18–105mm G OSS!).
- **SteadyShot Movie Status & Manual Focal Length (`0x63BF4318..0x63BF4358`):**
  - `[seq_ctx + 0x788]` (`uint32_t`): `steadyshot_info_movie` (SteadyShot ON/OFF state)
  - `[seq_ctx + 0x790]` (`uint16_t`): `us_steadyshot_focal_length_movie` (manual focal length in mm for vintage 50mm / CCTV lenses)
- **Additional `Gyro Data >> (yaw, pit, roll)` + `gyro_sync_id` consumer:** `0x63B1FA9C` / `0x63B1FB42` (TC / sequence sync IDs for frame-accurate alignment).

---

## 4. Next Offline Steps (While Traveling — Zero Camera Needed)

1. Finish mapping the exact field-to-column mapping of `Hall_AD_0/1` inside `0x63855024..0x63855200` and locate the exact `flen` (live focal length) + `OSS active` + `REC active` global RAM offsets.
2. Build & Unicorn-verify a **read-only Phase-0 scanner (`libJit_scan_gyro_a6600.so`)** that scans your physical `38114_05.2021081001` `/system/av-cam.bin` using these unique signatures and reports the exact shifted PAs for:
   - 3-axis gyro struct (`r3`)
   - 2-axis IBIS axis array (`ibis_axis[0..1]`, stride `0x2A8`)
   - Focal length (`flen`), OSS flag, and REC-active flag
3. Build & Unicorn-verify the **Phase-1 passive CPU-3 logger prototype** (reads `/dev/mem` `O_RDONLY`, buffers in RAM, writes native Gyroflow `.gcsv`) so it's ready to test the day you're back with your camera!
