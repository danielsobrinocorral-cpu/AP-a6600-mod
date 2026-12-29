# Sony a6600 (`ILCE-6600`) — Phase 3 Connectivity Plan (5 GHz Wi-Fi + Background Upload)

> **Order of Operations:** `1. Cine422 v2` → `2. Gyro + IBIS Logger` → **`3. Connectivity (this plan)`**
> **Status:** 100% researched & pre-staged offline. **Zero live camera changes yet.**

---

## 1. Hardware Confirmation (Verified from Unpacked `ILCE-6600` Firmware)

Your a6600 **physically has a 5 GHz-capable Broadcom `BCM4339` Wi-Fi radio** — the exact same chip and NVRAM layout as the `ILCE-6400` and `ILCE-6100`:
- Driver & firmware: `/usr/kmod/bcmdhd.ko`, `/usr/wlan/bcm/bcm4339.bin` (`558,561 B`)
- Radio NVRAM: `/usr/share/network/nvram/high/bcm4339_H_01..15.txt` (`high/bcm4339_H_14.txt`)
- Power pin (`WL_REG_ON`): GPIO **group 9, bit 18** (read dynamically from Backup `0x00F905ED`/`0x00F905EE`)
- Sony simply **software-locked 5 GHz OFF** on the stock a6600 firmware.

---

## 2. Existing AlphaPrism Mod: `WiFiSync.mod`

AlphaPrism already ships a RAM-only `SMOD v2` mod (`prism-mods/mods/wifisync/WiFiSync.mod`) with:
- **5 GHz Wi-Fi AP (Channel 36, 80 MHz)** or **STA mode** (join your phone/router's 5 GHz Wi-Fi)
- **Background HTTP/1.1 server on TCP `:8765`** (`/status`, `/events`, `/manifest`, `/file`, `/ack`, `/preview`, plus full card catalog `/catalog`, `/cpreview`, `/cfile`, `/cinfo`) — transfers newly shot **`.JPG` and `.ARW` photos** in the background without leaving shooting mode
- **Built-in `ilce6600-fw110-8260` profile** (`body_code=38114`, `camera_id=a6442d46`, `WL_REG_ON=9,18`, `nvram=high/bcm4339_H_14.txt`)
- **External app support:**
  - Works with AlphaPrism's **Android companion app** (`bionz_look_lab`)
  - Works with the reference **PC client** (`prism-mods/tools/research/wifisync_client.py`)
  - Uses a clean, open HTTP/1.1 JSON + Range API on `:8765`, so any custom phone/PC script or app can also pull files directly!
- **Why AlphaPrism couldn't test it on a6600 yet:** Their README notes *"no ILCE-6600 target, so WiFiSync cannot be loaded on this body today"* — **our working `ILCE-6600` Mod Loader v2 solves that!**

---

## 3. Safe Rollout Plan for Your `38114_05.2021081001` Camera (Step-by-Step)

Because your physical a6600 runs the newer **`38114_05.2021081001`** sub-build (Aug 2021), we will follow the exact same fail-closed safety discipline:

### Step 3A — Read-Only Fingerprint Check (5 seconds, zero writes)
Before turning `WiFiSync` ON, verify whether `/usr/lib/libmpr.so`, `/usr/lib/libInfraFsys.so`, and `/usr/bin/im.elf` on `38114_05.2021081001` match `ilce6600-fw110-8260` (note: in our earlier Phase-1/2 runs, `im.elf` and `libmpr.so` already matched `MLv2`!).

### Step 3B — First Live Test in **Zero-Hook Safe Mode** (`wifisync_a6600_safe.cfg`)
We pre-staged [wifisync_a6600_safe.cfg](file:///C:/Users/danie/Downloads/a6600-mod/a6600_port/stage/wifisync/wifisync_a6600_safe.cfg) with:
- `capture_hook=off` → **ZERO bytes patched in `libmpr.so`** (uses pure read-only SD card watcher ~10 s after each shot)
- `allow_untested=1` + `resolver=shadow` → logs full diagnostics without modifying camera code
- `channel=36`, `width=80`, `allow_2g=0` → forces genuine 5 GHz (80 MHz) AP
- `ssid=A6600-5G-SYNC` (change passphrase before live test!)

**What we verify in Step 3B:**
1. Camera brings up `A6600-5G-SYNC` on **5 GHz (Ch 36 / 80 MHz)** cleanly.
2. Phone / PC connects to `192.168.122.1:8765/status` and sees live JSON + `camera_id=a6442d46`.
3. Shoot 2 test photos → confirm background transfer + throughput (MB/s) + clean `OFF` toggle without reboot.

### Step 3C — Full Instant-Trigger Mode + Optional `.MP4` / `.gcsv` Extension
Once Step 3B is verified:
1. Enable `capture_hook=on` (instant photo trigger instead of 10 s card poll) and test power-save sleep/resume.
2. **Optional video + Gyroflow extension:** `WiFiSync` natively syncs `.JPG`/`.ARW` from `DCIM/100MSDCF`. Once 5 GHz `:8765` is proven stable on your a6600, we can add a lightweight companion endpoint (or watch `PRIVATE/M4ROOT/CLIP` + `/tmp_bt/gyro/`) so your **`.MP4` clips + `.gcsv` gyro logs** can also stream straight to your phone/PC over 5 GHz!
