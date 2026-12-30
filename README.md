# AP - a6600 mod (`ILCE-6600` RAM-Only Mods & Gyroflow Telemetry)

Strictly RAM-only, Unicorn-verified tooling and telemetry loggers for the **Sony Alpha a6600 (`ILCE-6600`, FW v1.10, factory sub-build `38114_05.2021081001`)**, enabling:
- **REC-Triggered Zero-Gap Gyroflow Stabilization (`v3`)**: Automatic REC start/stop detection, 50.00 Hz hardware ring-buffer draining (zero dropped samples), 6-axis IMU (3-axis gyro + 3-axis accelerometer for **Horizon Lock**), `33.3 ms` rolling-shutter correction, and **per-frame live Dynamic Zoom (`18–105 mm`)** embedded directly into `.gyroflow` projects.
- **Cine422 (`4K 10b 420`)**: Verified genuine 10-bit recording in RAM (final cleanup pending).
- **Planned:** Direct SD `/GYROLOG/` sidecars via audited RTOS `libInfraFsys.so`, Sniper 23mm IBIS-ON calibration, `5 GHz BCM4339 Wi-Fi` custom-built for `LIB_MPR=12665872:409f7b77`, and optional Magic-Lantern-style SD autoload ([`docs/AUTOLOAD_PRISMBOOT_DESIGN.md`](./docs/AUTOLOAD_PRISMBOOT_DESIGN.md)).
- **Built Offline (Unicorn-Verified, Ready for Live Test):** Multi-clip `v4` zero-gap RAM logger (`REC4V1`, up to 64 clips / ~25 min, FNV-1a checksums, zero SD corruption risk), `batch_gyroflow_v4.py` clip matcher, and `ibis_gyroflow.py` (IBIS analyzer + PyAV FFT optical-flow calibrator + net-motion `.gcsv` exporter).

> **Legal & Privacy Note:** This repository contains **zero** Sony firmware binaries, **zero** compiled `.so` payloads, and **zero** personal videos or photos. All ARM payloads are built locally from clean C source via `build_*.py` and verified offline in Unicorn before touching hardware.

---

## Starting a New Chat / Switching Machines (Antigravity Context Sync)

All persistent project memory lives right in this repository so a fresh Antigravity chat (or another computer) picks up immediately with zero amnesia:

| File | Purpose |
|---|---|
| [`AGENTS.md`](./AGENTS.md) | Permanent camera profile (`38114_05.2021081001`), A-cam safety contract, plain-English rule, and toolchain notes (auto-loaded by Antigravity) |
| [`CONTEXT.md`](./CONTEXT.md) | Living progress checklist, verified decisions, known gotchas, and chronological session handoff log |
| [`docs/HARDWARE_MAP.md`](./docs/HARDWARE_MAP.md) | Every live-verified physical RAM address, 18 mm pinhole gyro calibration, accelerometer mapping, ring-buffer layout, and Gyroflow CBOR dynamic-zoom spec |
| [`docs/sony_a6600_18mm_33ms.json`](./docs/sony_a6600_18mm_33ms.json) | Sony a6600 18–105mm 4K 25p Gyroflow lens profile with `33.3 ms` rolling shutter enabled |
| [`.agents/rules/a6600-safety.md`](./.agents/rules/a6600-safety.md) | Auto-loaded A-cam safety, firmware lock, Unicorn-before-USB, and Git privacy rules |
| [`.agents/rules/auto-sync-docs.md`](./.agents/rules/auto-sync-docs.md) | Auto-loaded rule keeping `CONTEXT.md`, `docs/HARDWARE_MAP.md`, and GitHub automatically updated after every substantive turn |
| `build_*.py` | Freestanding ARM `.so` builders (`build_rec_gyro_v3_kit.py`, `build_rec_ibis_probe_kit.py`, `build_gyro_scan_kit.py`, `build_phase2_cine422_20210810_kit.py`, etc.) |
| `a6600_*_launch.py` & `a6600_sd_pull_clips.py` | Safe USB Service Mode launchers (`--check`, `--arm`, `--pull`) and read-only SD clip puller |
| `make_gyroflow_v3.py` | Converts `rec3.bin` → dejittered 6DoF `.gcsv` + `.gyroflow` dynamic-zoom project + optional Gyroflow CLI render |
| `audit/test_*_unicorn.py` | Offline Unicorn ARM sandbox verification suites |

### How to resume in a brand-new chat
Just open this folder in Antigravity and say:
> *"Read `CONTEXT.md` and `docs/HARDWARE_MAP.md`, and let's continue."*
