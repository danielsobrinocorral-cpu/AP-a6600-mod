# Sony `ILCE-6600` (FW v1.10) Hardware Bring-Up & Porting Findings

> **Contributor note:** All findings below were verified read-only / RAM-only on a physical retail Sony `ILCE-6600` (FW v1.10) with zero persistent NAND writes, zero `/etc/ld.so.preload` edits, and zero `/setting` mutations. Personal paths and camera serial numbers have been scrubbed.

## 1. Summary & Bring-Up Status

| Milestone | Status | Notes |
| --- | --- | --- |
| USB MSC → Service Mode (`054C:0D0E` → `054C:0336`) | **Physically PASS** | Windows 10/11 + WinUSB (Zadig) on both PIDs; `enter_service_s ≈ 3.4–3.9 s` |
| `JIRITSU_MOUNT` (`cmd_mask=0x4000`) | **Physically PASS** | `jiritsu_mount_ok: true`, clean unmount |
| `GET_FILE2` parent traversal (`../../tmp_bt/...`, `../../version.txt`, `../../setting/kemco.txt`) | **Physically PASS** | `0x4011` with selector `0x00 0xFF 0x00` resolves cleanly |
| `mlv2` RAM-only install + `Mods` tab #7 (`HelloA6600`) | **Physically PASS** | `FREEZE skip=1 comm=psm_dig_level_m`, `RESUME result=0`, `A7M3_RAM_PERSISTENT_UNCHANGED`, clean battery-pull revert |
| Two `ILCE-6600` FW v1.10 sub-builds discovered | **Physically CONFIRMED** | Mirrors the `ILCE-6400` `90d515cf` vs `dd8f8d0c` split (E1880) |
| Live read-only `/system/av-cam.bin` + DCV scan (`38114_05.2021081001`) | **Physically PASS** | Unique `ROW_BASE_PA` hit, all 11 AVC + 11 `create_ch` + 3 DCV tables verified |
| `Cine422` (`38114_05.2021081001`) live test — `4K 8b 422` | **Physically TESTED (`st=ok`, IMAGE CORRUPTED)** | Valid `High 4:2:2` bitstream (`0` FFmpeg errors), but encoder buffer corrupts frames ≥ 1 (see §7) |

---

## 2. Critical Discovery: Two Different `ILCE-6600` FW v1.10 Builds

Both builds report **Ver. 1.10** in the camera menu and share the same `kemco.txt` memory reservation map and `viewUnified2.so` `mlv2` offsets — **only `/system/av-cam.bin` shifted**:

| Item | Public updater (`Update_ILCE6600V110.exe`) | Physical camera build |
| --- | --- | --- |
| `/version.txt` | `38114_02.2020071501` | **`38114_05.2021081001`** |
| Updater SHA-256 | `67a1d92be9b9d1ea3c483502918edf6423653ecadcf4b0184303b096a601d76f` | *(factory build, no public updater)* |
| `av-cam.bin` size | `16,825,940 B` | **`16,925,472 B`** (`+99,532 B`) |
| `av-cam.bin` FNV-1a 64-bit | `0x99be264994c85de7` | **`0xb68bf888dfebef69`** |
| `ORIL` magic / version / base | `0xEA00000A` / `0x4C49524F` / `4` / `0x635C6044` | `0xEA00000A` / `0x4C49524F` / `4` / `0x635C6044` |
| `ORIL_DATA_VA` (`+0xB8`) | `0x644F7A00` | **`0x6450E500`** (`+0x16B00`) |
| `ORIL_DATA_SZ` (`+0xBC`) | `0x000CF70C` | **`0x000D103C`** (`+0x1930`) |

When `Cine422` compiled with the July 2020 fingerprint was toggled ON on the August 2021 body, `check_oril()` failed closed (`st=oril_err`) and wrote zero bytes. Supporting both builds in `CINE_UNIVERSAL` / target tables is essential for `ILCE-6600` owners.

---

## 3. USB, Service Mode & Memory Map (Hardware-Verified)

- `VID = 0x054C`
- `MSC_PID = 0x0D0E`
- `SERVICE_PID = 0x0336`
- `cmd_mask = 0x4000`
- `senserKeysSha256[0..2]` match `Sony-PMCA-RE` 512/512 B.
- `get_file2_parent_traversal_verified = True` (tested with `../../tmp_bt/mlv2/receipt`, `../../tmp_bt/mods/mod_loader.log`, `../../tmp_bt/mods/cine422.log`, `../../tmp_bt/scan/report.txt`, `../../version.txt`, `../../setting/kemco.txt`).
- **Windows driver note:** Stock `USBSTOR` cannot send raw vendor control/bulk transfers for `SonySenserAuthDevice`; both `054C:0D0E` and `054C:0336` require `WinUSB` (via Zadig) on Windows.
- **`kemco.txt` (identical on both builds):**
  - `memrsv=0x1A5E000@0x02E68000`
  - `klog.addr=0x035A5000 klog.size=0x20000`
  - `AVCAM_PHYS_BASE = 0x035C6000`
- **Power-switch note:** Turning the power switch OFF suspends to RAM. A true cold reset that clears `/tmp_bt` requires removing the battery for ~10 seconds.

---

## 4. Two Critical `ILCE-6600` Runtime Quirks & Fixes (Hardware-Verified)

### 4.1 `/tmp_bt` is pre-mounted at boot even with Bluetooth Function OFF
- On the physical `ILCE-6600`, Sony mounts `/tmp_bt` (`tmpfs`, `rw`, `size=1024k`) and starts `bsa_server` at boot even when Bluetooth is turned OFF in the menu.
- A launcher constructor that blindly refuses to run when `/tmp_bt` is already mounted exits with status `2`.
- **Fix verified on hardware:** parse `/proc/mounts` line-by-line; if `/tmp_bt` is already mounted as **`rw tmpfs`**, reuse it safely (still strictly fail closed on non-`tmpfs`, read-only mounts, or an existing `/tmp_bt/kit` directory).

### 4.2 `psm_dig_level_m` unfreezable thread accrues non-zero `utime`
- `libdig_level.so` spawns `psm_dig_level_main_thread` (comm truncated to 15 chars: `psm_dig_level_m`), which does not stop on `SIGSTOP`.
- Observed on hardware:
  - Boot A (Phase 1): `FREEZE_MATCH tid=659 utime=28` → `FREEZE skip=1 comm=psm_dig_level_m` → `FREEZE threads=180` → `RESUME count=180 result=0`
  - Boot B (Phase 2): `FREEZE_MATCH tid=1221 utime=0` → `FREEZE skip=1 comm=psm_dig_level_m` → `FREEZE threads=180` → `RESUME count=180 result=0`
- **Fix verified on hardware:** compile `mlv2_guard.c` with `MLV2_FREEZE_SKIP_COMM="psm_dig_level_m"` and `MLV2_FREEZE_SKIP_MAX_UTIME=256`.

### 4.3 On-camera BusyBox / kernel summary (observed in `receipt`)
- Kernel: `Linux 3.0.27_nl-rt106+ #1 SMP PREEMPT RT` (ARMv7 Cortex-A5, soft-float EABI5)
- `libtestcmd.so` / `viewUnified2.so` live biases observed on `38114_05.2021081001`:
  - `view_bias=0xffc94000`, `testcmd_bias=0x00562000`, `tab_icon_tab6=0xffefa000`
- BusyBox v1.29.3 includes all standard launch applets (`tar`, `sha256sum`, `awk`/`sed`/`grep`/`cat`/`dd`, etc.); lacks `nc` and `head`.

---

## 5. Verified `mlv2` (`viewUnified2.so`) Offsets for `MLV2_TARGET_ILCE6600`

Verified end-to-end on physical hardware (`38114_05.2021081001`):

```c
#elif defined(MLV2_TARGET_ILCE6600)
/* ILCE-6600 1.10 (viewUnified2.so; verified on 38114_05.2021081001 hardware) */
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x14ff2cu
#define MLV2_SET_MODE_OFF     0x1562f0u
#define MLV2_MENU_REFRESH_OFF 0x5adae0u
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xb7e780u)
#define MLV2_REF_SHIM_ADDR    0x05662800u

/* mlv2_trampoline.S */
#define HOOK_SET_ROOT_OFF     0x5ad024
#define HOOK_REFRESH_OFF      0x5ad450
#define HOOK_OPEN_ITEM_OFF    0x5ada14

/* mlv2_guard.c */
#define RECT_TBL1_SLOT6       (REF_VIEW_BASE + 0x807364u)
#define RECT_TBL2_SLOT6       (REF_VIEW_BASE + 0x8073e4u)
```

---

## 6. Verified `Cine422` `av-cam.bin` & `DCV` Tables (Both v1.10 Builds)

| Symbol | `38114_02.2020071501` (July 2020) | `38114_05.2021081001` (Aug 2021, live scan) | Shift |
| --- | --- | --- | --- |
| `ORIL_DATA_VA` | `0x644F7A00` | **`0x6450E500`** | `+0x16B00` |
| `ORIL_DATA_SZ` | `0x000CF70C` | **`0x000D103C`** | `+0x1930` |
| `CINE_ROW_BASE_PA` (`config_start_param_avc` row 0) | `0x03E40080` | **`0x03E51108`** | `+0x11088` |
| `CINE_CH_4K_BASE_PA` (rows 0..5, stride `0x28`) | `0x03E44A20` | **`0x03E55AA8`** | `+0x11088` |
| `CINE_CH_HD_BASE_PA` (rows 10..14, stride `0x28`) | `0x03E44BB0` | **`0x03E55C38`** | `+0x11088` |
| `dcv_psf_table_movie.bin` (10,728 B) | `0xc895f1e0` | **`0xc895f1e0`** | identical |
| `dcv_psf_table_movie_4k.bin` (10,728 B) | `0xf7a5de6e` | **`0xf7a5de6e`** | identical |
| `dcv_psf_table_movie_bayer.bin` (18,288 B) | `0x3075f916` | **`0x3075f916`** | identical |

### Drop-in `cine_target_desc` entries (`prism-mods/mods/cine422/cine422.c`)

```c
/* ILCE-6600 FW 1.10 (38114_02.2020071501, public updater) */
{0x644F7A00u, 0x000CF70Cu, 0x03E40080u, 0x03E44A20u, 0x03E44BB0u,
 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
 0xc895f1e0u, 0xf7a5de6eu, 0x3075f916u, 0x6d9baa01u, 0x3c2f6e07u, 0x4ed6a75fu,
 CINE_FLAG_NO_NR | CINE_FLAG_NO_HD1080},

/* ILCE-6600 FW 1.10 (38114_05.2021081001, factory retail build — hardware-scanned) */
{0x6450E500u, 0x000D103Cu, 0x03E51108u, 0x03E55AA8u, 0x03E55C38u,
 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u,
 0xc895f1e0u, 0xf7a5de6eu, 0x3075f916u, 0x6d9baa01u, 0x3c2f6e07u, 0x4ed6a75fu,
 CINE_FLAG_NO_NR | CINE_FLAG_NO_HD1080},
```

### Verified stock bytes on `38114_05.2021081001` (`ROW_BASE_HITS=1`, `CH_4K_AT_REL_OK=1`)

- All 6 4K rows (`K4_0..5`) at `0x03E51108 + r * 0x64` match `PROF_4K_STK = 64 33 01 00 05 07`, expected `MN`/`IDR`, and `100M` (rows 0, 1, 4) / `60M` (rows 2, 3, 5) bitrate words.
- All 5 HD rows (`HD_10..14`) at `0x03E514F0 + k * 0x64` match `PROF_HD_L42`/`L41`, expected `MN`/`IDR`, and `50M` bitrate words.
- All 6 4K `create_ch` rows (`CHK4_0..5`) at `0x03E55AA8` and all 5 HD `create_ch` rows (`CHHD_10..14`) at `0x03E55C38` match `CH_STK = 00 01 01 03 05 07`.

---

## 7. Live `Cine422` (`38114_05.2021081001`) Hardware Test Results

### 7.1 Verified RAM logs (`st=ok`)
- `receipt`: `FREEZE_MATCH tid=659 utime=75` → `FREEZE skip=1 comm=psm_dig_level_m` → `FREEZE threads=180` → `RESUME count=180 result=0` → `A7M3_RAM_PERSISTENT_UNCHANGED` (`utime` observed across boots: `0`, `28`, and `75` — confirms `MLV2_FREEZE_SKIP_MAX_UTIME=256` is needed!).
- `cine422.log`: `CINE_ON rsn=1 cfg=20210 st=ok dcv=sss nr=- cnt=00000001` (`4K 8b 422`, `Stock 100M`, `GOP: Stock`, `Debayer: Stock`).

### 7.2 Clip 1 (`OFF` baseline) vs Clip 2 (`cfg=20210` = `4K 8b 422`)

| Field | `C0001.MP4` (Stock `OFF`) | `C0002.MP4` (`4K 8b 422`) |
| --- | --- | --- |
| Resolution / FPS / Frames | `3840x2160` @ `25p` (`192` f, `7.68 s`) | `3840x2160` @ `25p` (`192` f, `7.68 s`) |
| H.264 Profile / Level | `High` (`100`) L5.1 | **`High 4:2:2` (`122`) L5.1** |
| Chroma / Bit Depth | `4:2:0` (`yuv420p`) / 8-bit | **`4:2:2` (`yuv422p`) / 8-bit** |
| First-30 slices | `IDR B B P B B P ...` (`IDR=24`) | **`IDR P P P ...`** (`M=1` enforced, `IDR=24`) |
| Avg / 1s Peak Bitrate | `57.05` / `70.81 Mbps` | `63.79` / `87.65 Mbps` |
| FFmpeg/PyAV decode errors | `0` | **`0`** (syntactically valid MP4/H.264) |
| **Visual inspection** | **Clean** | **CORRUPTED inside MP4** (details below) |

### 7.3 Root-cause signature of `4K 8b 422` corruption on `ILCE-6600`
- **Frame 0 (`IDR`):** 100% clean, sharp `4:2:2`.
- **Frame 1 (`P`):** Faint horizontal ghost copy of the left half of the scene shifted onto the right half (classic hardware encoder buffer/chroma-stride mismatch).
- **Frames 2..11 (`P`), repeating every 12-frame GOP:** Severe magenta/green block corruption on the right half (right-half magenta metric spikes from `+8` to `+94..+132`).
- **Frames 12, 24, 96 (`I`):** Top ~75% replaced with vertical striping noise; bottom ~25% slice boundary stays clean.
- **Note:** Because FFmpeg reports `0` bitstream errors and frame 0 is clean, this is **not** a camera LCD playback-only quirk — it is a real hardware encoder / `EbcMode=(5,7)` / buffer-layout bug in the `4K 8b 422` (`PROF_4K_8B_422`, `PredMode=1`) path on `ILCE-6600` (`38114_05.2021081001`).
- **Firmware evidence (`av-cam.bin` rows 43–65):** Inspecting Sony's own 23 native `High 4:2:2` (`0x7A`) rows in `ILCE-6600` `config_start_param_avc` + `create_ch` confirms Sony uses **`EbcMode=(4,4)`** (rows 43–60) and **`EbcMode=(4,6)`** (rows 61–65) — **zero** native Sony `4:2:2` rows ever use `EbcMode=(5,7)` (which is `4:2:0`-only). Furthermore, `ILCE-6600` ships the exact same `vcd_firmware.bin` (`5,445,340 B`, `SW_VER_12_21_31_0`) as `ILCE-6400`.
- **Proposed fixes built & Unicorn-verified (awaiting physical clip test):**
  1. **`4K 8b 422 I`** — `PredMode=0` All-Intra (`MN=0x00010001`, `IDR=1`), `EbcMode=(6,6)`, `100M` cap (eliminates inter-frame DPB readback).
  2. **`4K 8b 422 E46`** — `PredMode=1` IPPP no-B, **`EbcMode=(4,6)`** (replaces `(5,7)` with Sony's native `4:2:2` EBC mode).

### 7.4 Pending Next Verification

- [ ] Test **`4K 8b 422 I`** (`PredMode=0`, `EbcMode=(6,6)`) and **`4K 8b 422 E46`** (`PredMode=1`, `EbcMode=(4,6)`) on physical hardware.
- [ ] Test **`4K 10b 420`** (`EbcMode=(4,6)`, `High 10` L5.1, `150 Mbps`, `Short no-B`) — shares stock `4:2:0` chroma geometry.
- [ ] Test **`4K 10b 422 I`** (`EbcMode=(6,6)`, `PredMode=0` All-Intra, `100M` cap) — avoids inter-frame DPB prediction.
- [ ] Test `DCV Soft 50%` (`dcv=mmm` / `dcv=uuu`) and verify clean `OFF` restore + post-battery-pull stock boot.
