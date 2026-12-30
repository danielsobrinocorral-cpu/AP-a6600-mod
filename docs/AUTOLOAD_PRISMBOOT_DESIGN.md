# Magic-Lantern-Style SD Autoload Design — Sony ILCE-6600 (`38114_05.2021081001`)

> **Status:** DESIGN / PLAN ONLY — **zero flash writes performed.**
> Do NOT install anything onto internal flash until every RAM-only mod (`GyroLog v4`, `IBIS+Gyroflow`, clean `4K 10b 420`, `5 GHz Wi-Fi`) is proven stable and explicitly approved by the user.

---

## 1. Straight Answer: Can We Do True Zero-Flash Autoload?

- **No.** Unlike Canon EOS (where the factory ROM checks `AUTOEXEC.BIN` on the SD card), Sony's stock BIONZ X bootloader does **not** execute unsigned code from an SD card by itself.
- **Yes, with one tiny passive boot hook (Magic-Lantern feel):** You install **one tiny read-only SD checker** once (no mods enabled in flash!). After that:
  - **Insert any normal/stock SD card (or no card):** Camera checks the card read-only, sees no mod folder, exits in milliseconds -> **100% stock camera, zero hooks in `av-cam.bin`, zero mods running, zero writes.**
  - **Insert your modded SD card:** Camera finds your verified payload on the card, checks exact firmware build (`38114_05.2021081001`) + MD5 checksum, loads it into **RAM**, and launches your mods automatically!
  - **Pull the modded card / power off:** Internal memory stays clean of active mods — swapping back to a stock card boots completely stock immediately.

---

## 2. How `ILCE-6600` (`CXD90045` RO-SD) Differs From Android Sony Bodies

Grounded directly in `prism-loader/docs/framework/0_prismboot_files.md`, `1_prismboot.md`, and `tools/native_camera/mlv2/card_read.c`:

- On non-Android `CXD90045` bodies (a6400 / a6600), **Sony's RTOS owns SD card writes.**
- **Critical rule:** Linux must **NEVER** write-mount `/dev/mmca1` while the camera runs — doing so risks corrupting FAT/exFAT on your shooting card!
- Instead, the boot hook reads the SD card **strictly read-only** via raw block reader (`card_read`, opening `/dev/mmca1` `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, validating major/minor `250:11` and FAT32/exFAT structure directly).
- Result: **zero risk of SD corruption**, even if you turn the camera off mid-boot or mid-recording!

---

## 3. Recommended Pure-RAM "Zero-Trace" Autoload Flow

Standard AlphaPrism `prismboot` caches a run copy of `PAYLOAD.ELF` in `/setting/prism/` (NAND) to speed up boots and tracks `BADBOOT.CNT` on NAND. For an A-cam where you specifically want **"nothing modded left behind on stock SD"**, the cleanest variant is **pure-RAM SD-only loading**:

```mermaid
flowchart TD
    A["Camera Power ON"] --> B["Tiny read-only hook starts async<br/>(double-fork, zero UI stall)"]
    B --> C{"/setting/prism/BOOT.OFF<br/>contains '1'?"}
    C -- Yes --> S["Exit immediately -> 100% STOCK"]
    C -- No --> D["Read-only scan of /dev/mmca1<br/>(FAT32 / exFAT, NEVER mounted RW)"]
    D --> E{"Mod card marker found?<br/>PRIVATE/PRISM/PAYLOAD.ELF"}
    E -- No --> S
    E -- Yes --> F{"SD BOOT.OFF == '1'?"}
    F -- Yes --> S
    F -- No --> G{"Verify MD5 + ELF + PRISM note<br/>matches ILCE-6600 / 38114_05.2021081001"}
    G -- Fail --> S
    G -- Pass --> H["Copy payload & MODS/ into RAM<br/>(/tmp_bt/prism/ tmpfs)"]
    H --> I["Start RAM-only mods<br/>(GyroLog v4, 4K 10b 420, 5 GHz Wi-Fi)"]
```

### Why this is ideal for your A-cam
1. **Stock card = 100% stock camera:** No mod code ever enters memory. No menu changes. No `av-cam.bin` patches.
2. **Instant physical kill switch:** Pop out the modded card (or drop `PRIVATE/PRISM/BOOT.OFF` containing `1` from any phone/laptop card reader) -> camera immediately boots stock.
3. **Zero NAND wear per boot (optional pure-RAM mode):** If we load directly to `/tmp_bt/` instead of refreshing `/setting/prism/PAYLOAD.ELF`, pulling the card leaves no payload files on NAND at all.
4. **Firmware-mismatch safety:** The hook checks the `PRISM` ELF target note and exact `38114_05.2021081001` build signature — if Sony ever updated firmware, it refuses to run instead of crashing.
5. **Two-strike rollback (if using `prismboot` NAND counters):** Two failed boots in a row automatically demote `primary -> fallback -> stock`.

---

## 4. Compatible Mod SD Card Layout (FAT32 or exFAT)

Follows AlphaPrism's uppercase 8.3 naming and `<= 60`-character path limits (works cleanly across FAT32/exFAT and Windows/macOS card readers):

```
SD:/
  PRIVATE/
    PRISM/
      PAYLOAD.ELF     # Verified mod loader built for ILCE-6600 (38114_05.2021081001)
      PAYLOAD.MD5     # Expected MD5 digest (32 hex chars)
      FALLBACK.ELF    # Previous known-good PAYLOAD.ELF
      FALLBACK.MD5    # Expected MD5 digest of FALLBACK.ELF
      BOOT.OFF        # Optional escape hatch: file containing "1" forces stock boot
      MODS/           # Read-only .MOD files copied to RAM /tmp_bt/mods/ at boot
        GYROLOG.MOD   # (planned) Multi-clip v4 gyro/IBIS logger
        CINE420.MOD   # (planned) Clean 4K 10b 420 only
        WIFISYN.MOD   # (planned) 5 GHz Wi-Fi built for LIB_MPR=12665872:409f7b77
      APPS/           # Optional future .APP tools
  DCIM/               # Untouched Sony photos
  PRIVATE/M4ROOT/     # Untouched Sony videos (camera RTOS writes normally)
```

> **Note:** On `a6600` (RO-SD), `DATA/` is **never** written to the SD card. Any config/boot state lives either in RAM (`/tmp_bt/`) or in `/setting/prism/DATA/` (if persistent toggles are approved later).

---

## 5. Multi-Clip SD Sidecar Future Path (Without Corrupting FAT/exFAT)

Today, `GyroLog v4` writes to RAM `/tmp_bt/gyro/` (~25 min continuous across 64 clips, zero SD risk). When you want **hours of multi-clip gyro logs saved directly onto the SD card** without a laptop:

1. **DO NOT** write-mount `/dev/mmca1` from Linux.
2. **Safe path:** Audit the exact `libInfraFsys.so` (`411504:e1c5b626`) write entry points (`Fsys_Open`, `Fsys_WriteAndFlush`, `Fsys_Close`) on `38114_05.2021081001` — Sony's own RTOS-synchronized filesystem layer — and test writing a single tiny file inside a dedicated `/GYROLOG/` folder (never touching `PRIVATE/M4ROOT/` or Sony's media database).
3. Until that RTOS `Fsys` contract is audited and Unicorn-verified, `v4` stays strictly RAM-only and `batch_gyroflow_v4.py` exports host-side `/GYROLOG/` sidecars after USB pull.

---

## 6. Pre-Install Checklist (Before Ever Touching `/etc/ld.so.preload`)

- [ ] Confirm `GyroLog v4` multi-clip session live on `38114_05.2021081001` via USB RAM-only launch.
- [ ] Confirm `IBIS + Gyroflow` calibration clip on Sniper 23mm f/1.2 (SteadyShot ON).
- [ ] Confirm clean `4K 10b 420` (with broken `4K 10b 422 I` removed) and custom-built `5 GHz Wi-Fi` for `LIB_MPR=12665872:409f7b77`.
- [ ] Back up the camera's stock `/etc/ld.so.preload` (read-only copy) and confirm recovery path (stock SD card + emergency reset check).
- [ ] Verify the `38114_05.2021081001` hook `.so` + `card_read` in Unicorn & QEMU (both **stock SD** -> exits cleanly with zero patches, and **modded SD** -> verifies MD5 + `PRISM` note and loads into `/tmp_bt/`).
- [ ] Explicit user approval before writing the single one-time boot hook.
