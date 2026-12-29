# Sony a6600 (`ILCE-6600`, FW v1.10 / `38114_05.2021081001`) — Video & UX Feature Roadmap

All mods below are **100% RAM-only** (no permanent flash writes; pulling the battery for ~10 s restores stock). They are grouped by what we can build & verify **right now offline while you're traveling** vs. what needs one quick 5-second read-only scan when you're back with your camera.

---

## Tier 1 — Zero Extra Camera Scan Needed (Can Build & Unicorn-Verify Offline NOW!)

These mods live either in your already-scanned `av-cam.bin` video tables or in `viewUnified2.so` (which we already physically verified on `38114_05.2021081001`!).

### 1. `Cine422` v2 (FIXED 8-bit 4:2:2 + 10-bit + Bitrate + GOP + Debayer) — **DONE & VERIFIED OFFLINE**
- **What changed from v1:** Replaced the broken `4K 8b 422` (`EbcMode=(5,7)`) preset with **two** clean fixes grounded in Sony's own `av-cam.bin` rows 43–65:
  - **`4K 8b 422 I`** — 8-bit 4:2:2 **All-Intra** (`PredMode=0`, `EbcMode=(6,6)`, `100M` cap). Every frame is a standalone full IDR frame (like clean Frame 0 of `C0002`), and 8-bit opens directly in free DaVinci Resolve / Windows players.
  - **`4K 8b 422 E46`** — 8-bit 4:2:2 IPPP (`PredMode=1`, Sony's native 4:2:2 **`EbcMode=(4,6)`**, `100M` cap) to test whether stronger buffer compression fixes P-frame 8-bit 4:2:2 too.
  - Plus **`4K 10b 420`** (up to `240 Mbps`), **`4K 10b 422 I`** (`100M`), **`Stock 420`** (up to `240 Mbps`), **`GOP`** (`Short no-B` / `Short` / `Stock`), and **`Debayer: Soft 50%`** (`DCV` hashes already verified identical!).
- **Next step (when back with camera):** Load `MLV2_CINE422_A6600_20210810.TAR`, record 4 short 5 s clips (`4K 8b 422 I`, `4K 8b 422 E46`, `4K 10b 422 I`, `4K 10b 420 @ 150 Mbps`), pull & visually inspect frames.

### 2. `ModsTabLook` (Custom `MODS` Tab Icon) — **Ready to Build Offline**
- **What it does:** Replaces the cloned suitcase/setup icon on tab #7 with AlphaPrism's custom `MODS` artwork so your Mods tab looks native.
- **Risk level:** Very low (UI-only, `viewUnified2.so` only — zero `av-cam.bin` or `/dev/mem` writes).
- **Step-by-step plan:**
  1. Inspect `prism-mods/mods/mods_tab_look/` and verify icon asset/hook addresses in unpacked `ILCE-6600` `viewUnified2.so`.
  2. Build `ModsTabLook_a6600.mod` with Zig + PIC/NEON audit.
  3. Verify tab #7 icon rendering in Unicorn against real `viewUnified2.so`.
  4. Bundle alongside `Cine422` in your RAM `.TAR` (zero conflicts).

### 3. `MenuTouchFull` (`MTF2` — Full Touchscreen Menu Navigation) — **Ready to Build Offline**
- **What it does:** Lets you **tap menu tabs, tap items, swipe pages, scroll popups, and tap outside to close** in Sony's menu using the a6600's touchscreen (massive quality-of-life upgrade!).
- **Risk level:** Low (UI-only in `viewUnified2.so`, verified on physical `ILCE-6400` and `ZV-E10`).
- **Step-by-step plan:**
  1. Locate exact `MTF2` hook sites and touch-dispatch symbols in unpacked `ILCE-6600` `viewUnified2.so` (`637457e0...`).
  2. Stage `menu_touch_full_a6600.c` + trampoline, compile with Zig + PIC/NEON audit.
  3. Verify every touch hook & return path in Unicorn against real `ILCE-6600` `viewUnified2.so`.
  4. Test on camera in RAM-only isolation before combining with `Cine422`.

---

## Tier 2 — High-Value Video Upgrades (Build Extended Read-Only Scanner Offline Now; 1 Five-Second Scan When Back!)

Because your camera runs `38114_05.2021081001`, these `av-cam.bin` mods need their shifted addresses read once from `/system/av-cam.bin`. **We can build & Unicorn-verify one extended read-only scanner (`libJit_scan_v2_a6600.so`) right now while you're traveling** so that when you get home, a single 5-second read-only scan unlocks **all four** mods below at once!

### 4. `MovieNR` Off (Disable Mushy Video Temporal Noise Reduction) — **High Video Value**
- **What it does:** Turns off Sony's forced in-camera temporal video noise reduction (`CAMNRMOV` block 1) using AlphaPrism's safe `CamShadow` Backup-redirect guard (zero flash/Backup writes!), giving cleaner film-like grain and sharper fine texture in 4K.
- **Integration:** Can be compiled directly into `Cine422` (restoring the 5th submenu row `Movie NR: Off | Stock`)!
- **Scanner targets to add:** `NR_GOT_SLOT_PA`, `NR_WORK_VA`, `CS_PTR_NR_PA`, `CS_ID_NTSC_PA`, `CS_ID_PAL_PA`, `CS_IS_PAL_PA`, `BK_LIVE_NTSC_OFF`, `BK_LIVE_PAL_OFF`.

### 5. `RearLcd60fps` (Smooth 60 fps Rear LCD Live View) — **High Video Value**
- **What it does:** Unlocks 59.94 fps refresh on the rear LCD when Display Quality = High, making handheld framing and manual focus noticeably smoother.
- **Scanner targets to add:** LCD refresh cadence table / hook site in `av-cam.bin` (we first locate the exact signature in unpacked July 2020 `av-cam.bin`, then add it to the v2 read-only scanner).

### 6. `SLog3Ext` (Extended S-Log3 Highlight Headroom) — **High Video Value**
- **What it does:** Extends S-Log3 highlight roll-off above 4096 in the ISP tone curve for better highlight retention when shooting S-Log3.
- **Scanner targets to add:** S-Log3 LUT/clamp addresses in `av-cam.bin`.

### 7. `FilmSimulations` (13 Fujifilm & Cinema Looks, Photo + Movie) — **High Creative Value**
- **What it does:** Pure RAM-only color profiles (`PP Off` + `S-Log3 PP8`, 13 looks like Classic Chrome, Classic Neg, Eterna, Kodak/ARRI-inspired looks) with Live View preview.
- **Why this over `Arrivederci`:** `FilmSimulations` is 100% volatile RAM-only; `Arrivederci` writes to a color matrix that Sony saves into Backup on normal power-off (requiring strict OFF-before-power-off discipline).
- **Scanner targets to add:** `LCC1` / color-matrix & WB-table sites in `av-cam.bin`.

---

## Tier 3 — Advanced / Experimental (Later, After Tier 1 & 2 Are Proven)

- **`OpenGate4K` (`5.1K -> 4K 3:2 Open Gate`):** Already partially mapped offline for July 2020 (`OpenGate4K_a6600.mod`), **but** has zero physical tests on IBIS bodies (`ILCE-6600` / `a7 III` / `a7C` / `a7R IVA`) yet and stretches the rear LCD `1.185×` wide without a desqueeze patch. Keep gated as a dedicated later phase after Tier 1 & 2 are rock-solid.
- **`SilentShutterUnlock`:** Unlocks Picture Profiles, Auto HDR/DRO, etc. during Silent Shooting (nice photo bonus).
- **`WiFiSync`:** Background 5 GHz Wi-Fi HTTP transfer for `.JPG`/`.ARW`.

---

## What We Can Build Right Now While You're Traveling (Pick Any Order!)
1. **Build & Unicorn-verify `ModsTabLook` + `MenuTouchFull` (`MTF2`)** for `ILCE-6600` (zero extra camera scan needed — ready to load on day 1 when you're back!).
2. **Build & Unicorn-verify the extended read-only scanner (`libJit_scan_v2_a6600.so`)** that finds all `38114_05.2021081001` addresses for `MovieNR`, `RearLcd60fps`, `SLog3Ext`, and `FilmSimulations` in **one single 5-second read-only scan** when you're back with your camera.
3. **Prepare the ready-to-paste AlphaPrism GitHub issue** for `prism-research` whenever you're ready to share.
