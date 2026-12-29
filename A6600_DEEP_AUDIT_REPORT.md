# Sony a6600 (`ILCE-6600`, FW v1.10) — Deep Offline Audit & Extended Research Report

**Date:** 2026-12-26  
**Scope:** 100% offline audit against `Update_ILCE6600V110.exe` (SHA-256 `67a1d92be9b9d1ea3c483502918edf6423653ecadcf4b0184303b096a601d76f`, build `8.2.6.0` / `38114_02.2020071501`).  
**Camera contact:** **ZERO.** No USB packets sent, no Windows drivers changed, upstream repos untouched.

---

## Executive Scorecard (Green / Yellow / Red)

| Area | Status | Verdict |
|---|---|---|
| **Kernel & Rootfs Profile** | GREEN | `Linux 3.0.27_nl-rt106+` (Sony CE Linux `8.2.6.0`, SMP PREEMPT RT, Jul 15 2020), `glibc 2.11.2`, `BusyBox v1.29.3`, `/tmp_bt` exists natively in `nflasha7`. |
| **Mod Loader v2 (`shim.bin` + `core.bin` + `mlv2.req`)** | GREEN | Verified end-to-end in Unicorn **at deliberately shifted non-reference bases** (`view_bias=0x0091a000`, `testcmd_bias=0x001a0000`) against real `ILCE-6600` `viewUnified2.so` & `libtestcmd.so`: **6/6 PASS**, injected `Mods` tab #7, listed all 3 real mods, rejected corrupted `core.bin`. |
| **`mlv2_guard_arm` Static Guard** | **YELLOW (1 real catch!)** | Binary ABI & syscalls are **100% GREEN** for Linux `3.0.27` (static ARM EABI v5 soft-float, zero `time64`/post-3.0.27 syscalls, zero `glibc` dependency). **Real catch:** `libdig_level.so` creates thread `psm_dig_level_main_thread` (truncated to `"psm_dig_level_m"`). Our guard skips it, *but* currently requires `utime == 0`; real hardware on another body (`ILCE-7RM4A` `E0902`) accrued `utime = 6`, so bump `MLV2_FREEZE_SKIP_MAX_UTIME` to `256` before building a live RAM kit! |
| **USB Service Mode Auth (`libsencore.so` + `libJiritsu.so`)** | **GREEN (offline)** / **Hardware probe pending** | **ALL 3 `Sony-PMCA-RE` `senserKeysSha256` keys match byte-for-byte** (512 B each at `0x52107`, `0x52559`, `0x52359`). `pFunc=0x40` (Jiritsu host) is allowed at Levels A, B, **and** C. `libJiritsu.so` confirms `cmd_mask=0x4000`, `/tmp/jmode` existence gate, `dlopen("/tmp/jiritsu/libJit.so", RTLD_LAZY)` with **zero signature/MD5 check**. Only the physical `--probe` handshake remains hardware-only. |
| **Optional Wi-Fi Push Listener (`ram_launch_ilce7m3_usb.sh`)** | YELLOW (non-blocking) | `ILCE-6600` BusyBox `v1.29.3` **has** all core USB-chunk launch applets (`mount`, `tar`, `sha256sum`, `cat`, `gunzip`, `sort`, `grep`, `chmod`, `sleep`, `rm`, `mkdir`, `mv`, `cp`), but **lacks `nc` and `head`**, so the optional Wi-Fi live-push listener inside the launcher won't work without a static binary. Main USB-chunk install path is unaffected. |
| **`BitrateBoost_a6600.mod` & `Cine422_a6600.mod`** | GREEN (offline) | Valid SMOD v2 (`flags=32`, lifecycle, no hooks, fail-closed ORIL check). Unicorn verified 4K 200M / HD 100M / 8 slices & modes 0/1/2, 0 dirty bytes after OFF. Remember: `CXD90045` pre-IMOLA YC bus is architecturally 8-bit 4:2:2 (`E0815`), so 10-bit is container/encode precision + higher bitrate/4:2:2 chroma, not true 10-bit ISP baseband. |
| **`OpenGate4K_a6600.mod`** | **YELLOW (quirks noted)** | Valid SMOD v2 (`flags=36`, `RLC1`, 1 hook `+0x8376cc` in `libmpr.so`, fail-closed ORIL check). Single 1-byte patch (`0x039389d6: 0x12→0x0c`) verified against real `SyncRCCalc` switch (`16:9 → 3:2`). **Quirks:** (1) Stock LCD/EVF will stretch 3:2 to 16:9 (`1.185×` wide) until `OG_GRP_LCD_DESQUEEZE` is ported; (2) **Zero physical OpenGate tests exist on IBIS bodies yet** across AlphaPrism (`ILCE-7M3`/`7C`/`7RM4A` are unported). |

---

## 1. Real Issues & Pre-Flight Improvements Caught by This Audit

1. **P1 — `mlv2_guard.c` `psm_dig_level_m` `utime` tolerance (`build_a6600.py`):**
   - Verified `libdig_level.so` on `ILCE-6600` contains `psm_dig_level_main_thread` (Linux truncates `comm` to 15 chars: `"psm_dig_level_m"`), and `accel.ko` uses `psm_acc_async_thread` (`osal_create_waitable_thread` at `.text+0x7cc`, same pattern as `ILCE-7RM4A` `E0828`).
   - Current staged `mlv2_guard.c` skips `"psm_dig_level_m"` only when `utime == 0`. Upstream `E0902` (on `ILCE-7RM4A`) discovered real hardware accrued `utime = 6` (~60 ms) and relaxed the limit to `MLV2_FREEZE_SKIP_MAX_UTIME = 256` (~2.5 s).
   - **Action when building the live RAM kit later:** patch the staged `mlv2_guard.c` `utime == 0` check to `utime <= 256` so the guard doesn't needlessly refuse (`-96`) on real hardware. *(Current fail-closed behavior is safe — it refuses before calling `ptrace`.)*
2. **P2 — `ILCE-6600` BusyBox lacks `nc` and `head`:**
   - Verified inside `nflasha7_unpacked\bin\busybox` (`v1.29.3`): core launch applets are all present; `nc` and `head` are absent. The USB-chunk install route does **not** use `nc` or `head`. Only the optional Wi-Fi hot-push listener in `ram_launch_ilce7m3_usb.sh` uses them.
3. **P2 — `OpenGate4K` LCD/EVF framing & IBIS untested caveat:**
   - No physical OpenGate tests exist on IBIS bodies (`ILCE-7M3`/`ILCE-7C`/`ILCE-7RM4A`) in `prism-research` or `prism-mods`. All tested OpenGate recordings are non-IBIS APS-C (`ILCE-6400`, `ILCE-6100`).
   - Without `OG_GRP_LCD_DESQUEEZE` (`VphCalcPanelAutoAspectBars`), the rear LCD stretches 3:2 footage horizontally by `1.185×` while recording.
4. **P3 — Note on `test_mlv2_full_a6600_unicorn.py`:**
   - Logged `reloc_nolib 00000000` only because the minimal Unicorn harness omitted `/proc/self/maps` for `libmpr.so`. All 6 checks passed.
   - Note also: `a6600_port/build/build_summary.json` / `BUILD_AND_TEST_REPORT.md` matches every hash, and `test_a6600_unicorn.py` re-ran cleanly (`TEST_EXIT=0`).
5. **P3 — Note on `OpenGate4K` HD M10 + `SyncRCCalc` interaction (for future port):**
   - If `OG_GRP_HD_SYNCRCCALC` is ever ported on `ILCE-6600`, remember `E0898` (`ILCE-6400`): it must be masked OFF whenever `5.1K OpenGate` (`SyncRCCalc tbb[0]`) is active, or it overwrites the 3:2 crop back to full `3912×2376`.

---

## 2. Verified Low-Level Audit Results

### A. Kernel, Partitions & Rootfs (`audit_kernel_and_mlv2.py`)
- **Kernel banner:** `Linux version 3.0.27_nl-rt106+ (jp10239@dic-build-scm-344) (gcc version 4.5.1 (20181205 (Sony CE Linux 8.2.6.0)) ) #1 SMP PREEMPT RT Wed Jul 15 02:41:16 JST 2020`
- **Module vermagic:** `3.0.27_nl-rt106+ SMP preempt mod_unload ARMv7 ` (checked `accel.ko`, `usb_extcmd.ko`, `usbg_sen.ko`, `dmm.ko`).
- **C library:** `libc-2.11.2.so` (`max_glibc: GLIBC_2.9`).
- **Partitions (`mount.conf`):** `/tmp` = `/dev/nflasha10` (12 MB VFAT NAND, NOT RAM); `/setting` = `/dev/nflasha2` (20 MB VFAT); `/tmp_bt` directory exists natively in `nflasha7` (used as volatile `tmpfs` mount point).
- **BusyBox (`v1.29.3`):** `mount`, `tar`, `sha256sum`, `cat`, `rm`, `mkdir`, `rmdir`, `mv`, `cp`, `sleep`, `grep`, `sort`, `gunzip`, `chmod`, `ls`, `tr` = **present**; `nc`, `head` = **absent**.

### B. `mlv2_guard_arm` Syscall & ABI Compatibility (`audit_kernel_and_mlv2.py`, `audit_details_deep.py`)
- Static `EM_ARM`, `e_flags=0x5000200` (ARM EABI v5, **soft-float**), `PT_INTERP`: **none** (zero glibc dependency).
- **41 `svc #0` instructions audited:** every static syscall is classic Linux 3.0.27 (`exit`, `read`, `open`, `close`, `ptrace`, `ioctl`, `munmap`, `_llseek`, `readv`, `writev`, `mremap` #163, `poll` #168, `mmap2`, `getdents64`, `fcntl64`, `futex`, `sched_getaffinity` #242, `exit_group`, `set_tid_address`).
- **6 indirect `svc #0` sites audited:** all benign musl helpers (`locking_getc`, `__fdopen`, `__lockfile`, `__stdio_write`, `__lock`, `__syscall_cp_c`).
- **Zero** post-3.0.27 / `time64` syscalls (`clock_gettime64` #403, `statx` #397, `getrandom` #384, `futex_time64` #423).

### C. `libtestcmd.so`, `viewUnified2.so`, `libObj.so`
- **`libtestcmd.so` cave:** `PT_LOAD[0]` RX ends at `0x203c` (page end `0x3000`). Cave `0x2800..0x3000` is clear of all code (`1,988 B` gap before cave) and inside the RX page.
- **`viewUnified2.so` `RECT_PREFIX` tables (`0x807334` & `0x8073b4`):**
  - Slots `0..5`: 6 stock tabs, `91×66` px each at `x = 17, 103, 189, 275, 361, 447` (`86 px` step), `y = 0`.
  - Slot `6` (`0x807364`, `0x8073e4`): **`0000000000000000`** (genuinely empty). `patch_rect` places the `Mods` tab at `x = 533` (`447 + 86`), `y = 0`, `91×66`.
- **`viewUnified2.so` PLTs/GOT:** `0x94a1ac` = `_ZN9GEN_Label13setTextDirectEPKc`, `0x94bf14` = `_ZN2ux6wgtsys6Widget7setModeENS1_10WidgetModeE`, both Thumb veneers `7847c046` (`bx pc; nop`).
- **`viewUnified2.so` `.bss`:** `0xb0c6c0 + 0x720c0 = 0xb7e780` (`v1_anchor`), `2,176 B` free before page end `0xb7f000`.
- **`libObj.so`:** `_Znwj` PLT `0xfda9c` (resolves to `0x1371720` in `.rel.plt`), `_ZN5EventC1Emhh` = `0x8414dd`, `_ZN12EventManager4pushEP5Eventb` = `0x842a89`, `g_pEvtMgr` = `0x142bd40`.
- **Full relocated Unicorn test (`test_mlv2_full_a6600_unicorn.py`):** **6/6 PASS** (`Mods` tab inserted, 3 real mods discovered, corrupted `core.bin` refused).

### D. `libsencore.so` & `libJiritsu.so` (`audit_senser_jiritsu.py`, `audit_details_deep.py`)
- **`libsencore.so` (349,760 B):**
  - `pmca.usb.constants.senserKeysSha256[0..2]` **all match 512/512 bytes**: `0x52107`, `0x52559`, `0x52359` (`sha1_keys` absent → camera uses SHA-256 auth path `ret == 8`, already implemented in `Sony-PMCA-RE`).
  - `pFunc_level_A`: `0x10, 0x20, 0x30, 0x40, 0xff00, 0xff01, 0xff02, 0xff03`
  - `pFunc_level_B`: **`0x40`**, `0x10, 0x20`
  - `pFunc_level_C`: **`0x40`** (`AdjustControlFunc`, which hosts `@JIRITSU_MODE` / `JIRITSU_MOUNT` category `0x1001`).
- **`libJiritsu.so` (166,616 B):**
  - `jit_thread` (`0x7548..0x7578`): checks `/tmp/jmode` (`__xstat` via `0x90bc`), then `and r3, r3, #0xf000; cmp.w r3, #0x4000; beq 0x7ac8` → **`cmd_mask = 0x4000` confirmed**.
  - `adj_cmd_set_file2` (`0x5db4..0x5db8`): `dlopen("/tmp/jiritsu/libJit.so", RTLD_LAZY)` — **zero MD5/signature check**.
  - `adj_cmd_set_file_path` (`0x52da`): `0x201` (513 B) path buffer, no `..` filter seen in `set_file_path` (parent traversal still kept conservatively `get_file2_parent_traversal_verified=False` until physically tested).
  - **Remember (E0902 / Sony hardware quirk):** flipping the power switch OFF is **suspend-to-RAM** (retains `/tmp_bt`). **Pulling the battery for ~10 seconds** is required for a true cold reboot that wipes RAM completely.

---

## 3. All 19 `IMX284` Sensor Modes & High-FPS Math (`ILCE-6600` `av-cam.bin`)

Extracted from `SIZE_ROWS = 0x63E2E0E8` (stride `0x4C`) and `DRIVE_KEYS = 0x63E2E68C` (`u32[19]`):

| Mode | Drive Key | `vactive` (lines) | Likely Role (matches `ILCE-6400` table) |
|---|---:|---:|---|
| `M00`–`M03`, `M18` | `0x0b, 0x37, 0x68, 0x4e, 0x2f` | `4000` | Full 6000×4000 stills readout |
| `M04`–`M05` | `0x01, 0x12` | `570` | Low-res / live-view / binned mode |
| `M06`–`M08` | `0x08, 0x66, 0x0a` | `438` | High-speed live-view / binned mode |
| `M09` | `0x03` | `800` | Binned readout |
| `M10` | `0x44` | `1332` | HD / readout mode |
| `M11`–`M12` | `0x05, 0x07` | `1122` | 1080p high-FPS readout (100p/120p) |
| `M13` | `0x46` | `986` | Intermediate readout |
| `M14` | `0x0f` | `684` | HD readout |
| `M15` | `0x13` | `2760` | 4K 30p (~1.22× crop) |
| `M16` | `0x1f` | `3376` | **4K 24p** full-width 6000×3376 (OpenGate 3:2 base) |
| `M17` | `0x89` | `3376` | **4K 25p** full-width 6000×3376 (OpenGate 3:2 base) |

**Exact H.264 High@L5.1 encoder ceiling (why 1.6× crop 4K 60p & 1080p 240p are blocked):**
- `H.264 Level 5.1 MaxMBPS = 983,040` macroblocks/s (`MaxBR = 300 Mbit/s`, `VCL CPB = 300 Mbit`).
- `4K 30p`: `240 × 135 × 30 = 972,000 MB/s` (fits inside `983,040`).
- `4K 60p` (even cropped): `240 × 135 × 60 = 1,944,000 MB/s` (**2.0× over** ceiling).
- `1080p 240p`: `120 × 68 × 240 = 1,958,400 MB/s` (**2.0× over** ceiling).
- `720p 240p`: `80 × 45 × 240 = 864,000 MB/s` (**fits under** ceiling, though requires custom sensor/timing work).

**SD card speed check (UHS-I bus ~104 MB/s max, typical V30/V60 = 40–70 MB/s sustained):**
- HD `100 Mbps` ≈ `12.7 MB/s` (V30 safe)
- 4K `150 Mbps` ≈ `18.9 MB/s` (V30 safe)
- 4K `200 Mbps` ≈ `25.2 MB/s` (V30 borderline / V60 recommended)
- 4K `240 Mbps` ≈ `30.2 MB/s` (**V60/V90 required**)

---

## 4. Definitive Answer on Gyro Logging + IBIS (Turn-3 Question)

1. **Does stock a6600 log Gyroflow metadata in MP4?**
   - **No documented gyro payload exists** inside `prism-research` or `prism-mods`, and our byte scan of `ILCE-6600`'s entire `nflasha15` partition (including `libmpr.so`, 12.7 MB) found **zero `RTMD` / `gyro` / `KDGyro` / `Hall_AD` strings** (only `ImageStabilizer` / `bImageStabilizerValid`). Stock XAVC S creates a `meta` (`rtmd`) track on `ILCE-6400` (`E9838`), and no Gyroflow/IMU logging mod exists yet.
2. **What motion data *does* exist inside `ILCE-6600`?**
   - `av-cam.bin` contains `api_get_gyro_act_sens_rsrc`, `DiffGyro_IIR1_*`, `smod_gyro_normalized_inner_product_rate_thr`, `CallBack_SteadyShotInfo_Com_*`, `uc_IrisHallAD`, `uc_NDHallAD` — meaning the camera has raw gyroscope readings inside `av-cam.bin` (`E2169`/`E2731` decoded the matching `ILCE-6400` structs).
3. **Does IBIS fight raw gyro data?**
   - **Yes — conceptually, that's a sharp catch.** A gyroscope mounted to the **camera body** measures how the camera shook, NOT how much the **sensor moved** on its IBIS springs/magnets to counteract that shake. If you feed raw body-gyro data into Gyroflow while IBIS is ON, Gyroflow **double-corrects** the motion (making footage wobble). To work cleanly with Gyroflow, a future custom mod would need either:
     - **Option A:** Turn **IBIS OFF** and log raw body gyro (`api_get_gyro_act_sens_rsrc`) with exact frame timestamps, OR
     - **Option B:** Log **both** raw body gyro **and** the IBIS sensor-shift Hall position feedback (`offsetting` the camera shake by the physical sensor travel).

---

## 5. Full `prism-mods` Video & QoL Feasibility on `ILCE-6600` FW v1.10

| Tier | Mod | What It Gives You | `ILCE-6600` Readiness |
|---|---|---|---|
| **Built & Verified** | `BitrateBoost_a6600.mod` | 4K 150/200/240M, HD 100M, 8 slices, Short GOP | **READY** (offline verified) |
| **Built & Verified** | `Cine422_a6600.mod` | 4K 4:2:2 / 10-bit encode profiles + HD 100M (8-bit ISP bus caveat) | **READY** (offline verified) |
| **Built & Verified** | `OpenGate4K_a6600.mod` | 5.1K→4K 3:2 OpenGate (`3840×2560` DAR) | **READY** (LCD stretch & IBIS untested) |
| **Easy Port (sigs match!)** | `dcv_soft` | 50% softer movie sharpening (less crunchy/digital look) | All 3 `dcv_psf_table_movie*.bin` FNV-1a hashes match `ILCE-6400` **byte-for-byte** (`0xc895f1e0`, `0xf7a5de6e`, `0x3075f916`). |
| **Easy Port (sigs match!)** | `movie_nr` | Turn OFF forced movie noise reduction (cleaner grain/detail) | `CAMNRMOV` (`0x97f7c7`) & `CAMNRSTL` (`0x97eedf`) present in `ILCE-6600` `av-cam.bin`. |
| **Profile Already Exists** | `wifisync` | 5 GHz AP + background photo sync over HTTP `:8765` | Verified `ilce6600-fw110-8260.json` already exists in `prism-mods/mods/wifisync/camera_profiles/`! |
| **Possible (needs mapping)** | `slog3_ext`, `og-lcd-desqueeze`, `rear_lcd_60fps`, `menu_touch_full`, `film_sims` + `FilmPost` | Extended S-Log3 highlights, un-stretched 3:2 LCD preview, 60fps LCD, full touch menus, Fujifilm/cinema looks | Require per-body offsets in `av-cam.bin` / `libObj.so` / `viewUnified2.so` / `libbackup.so`. |
| **Not Applicable / Hardware Limited** | `pp_unlock`, `iso_min_ss`, `codec10` (4K RAW), `hd_comp0` (superseded), 4K 60p / 1080p 240p | Already built-in (`PP`, `Min SS`), superseded by `Cine422`, or blocked by UHS-I / Cortex-A5 / IMOLA L5.1 ceilings. | Skip. |

---

## 6. Generated Audit Artifacts
- [audit_kernel_and_mlv2.py](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_kernel_and_mlv2.py) / [audit_kernel_and_mlv2.json](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_kernel_and_mlv2.json)
- [audit_senser_jiritsu.py](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_senser_jiritsu.py) / [audit_senser_jiritsu.json](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_senser_jiritsu.json)
- [audit_video_mods.py](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_video_mods.py) / [audit_video_mods.json](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_video_mods.json)
- [audit_details_deep.py](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_details_deep.py) / [audit_details_deep.json](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_details_deep.json)
- [decode_imx284_and_jiritsu.py](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/decode_imx284_and_jiritsu.py) / [imx284_modes_a6600.json](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/imx284_modes_a6600.json)
- [audit_remaining_checks.py](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/audit_remaining_checks.py)
- [test_mlv2_full_a6600_unicorn.py](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/audit/test_mlv2_full_a6600_unicorn.py)
- [BUILD_AND_TEST_REPORT.md](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/BUILD_AND_TEST_REPORT.md)
