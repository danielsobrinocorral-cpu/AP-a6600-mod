# AGENTS.md — Sony Alpha a6600 (`ILCE-6600`) RAM-Only Mod & Gyroflow Telemetry Project

> **Auto-loaded project context for Antigravity (fresh chats & PC ↔ Laptop sync).**
> Always read [`CONTEXT.md`](./CONTEXT.md) and [`docs/HARDWARE_MAP.md`](./docs/HARDWARE_MAP.md) at the start of every session before doing anything.

---

## 1. Camera & Firmware Identity (CRITICAL — NEVER MIX BUILDS!)

- **Camera:** User's **main A-cam** — Sony Alpha **a6600 (`ILCE-6600`)**, FW v1.10.
- **Exact Factory Sub-Build:** **`38114_05.2021081001`** (August 2021).
  - **NOT** the public Sony v1.10 `.exe` build (`38114_02.2020071501`, July 2020)!
  - Every live address shifts between July 2020 and August 2021, and **`libmpr.so` differs** (`LIB_MPR = 12665872:409f7b77`).
  - **Rule:** NEVER load prebuilt AlphaPrism binaries compiled for the public `.exe` without resolving/verifying exact `38114_05.2021081001` offsets and checking in Unicorn first!
- **ORIL Fail-Closed Guard (Mandatory in every `.so`):**
  - `ORIL_MAGIC = 0x4C49524F`, `ORIL_DATA_VA = 0x6450E500`, `ORIL_DATA_SZ = 0x000D103C`
- **User's Lenses:**
  - Sony **18–105mm f/4 G OSS** (`SELP18105G`) — electronic E-mount, live zoom (`0.1 mm` steps!) + lens OSS.
  - **Sniper 23mm f/1.2** (non-OSS — great for testing body-IBIS X/Y shift!).
  - **Vintage 50mm** (manual) & **CCTV 10–100mm** (2/3" manual).

---

## 2. Non-Negotiable A-Cam Safety Rules

1. **RAM-Only Until Everything Is Proven:** NEVER touch permanent flash (`/etc/ld.so.preload`, `/setting`, `/mnt` system partitions, or `prismboot`) until every single mod is rock-solid in RAM and explicitly approved by the user.
2. **Strictly Read-Only Telemetry:** All Gyroflow/IBIS/zoom loggers open `/dev/mem` strictly **`O_RDONLY`** and map pages strictly **`PROT_READ`** (hardware MMU blocks writes), pin to **CPU 3 (`0x08`)**, install **ZERO hooks in `av-cam.bin`**, and write only to temporary RAM `/tmp_bt/gyro/` in **`<= 12 KiB` chunks** (until SD-card logging is explicitly built and Unicorn-verified to write ONLY into a dedicated `/GYROLOG/` folder, never Sony's DB!).
3. **Unicorn ARM Sandbox Mandatory Before Any Live USB Action:** Every compiled ARM `.so` (`zig cc --target=arm-linux-gnueabi -mcpu=cortex_a5+vfp3d16 -mfloat-abi=softfp`, `DT_NEEDED=[]`, `0` NEON instructions, `0` `__aeabi_*div*` / libc symbols) MUST pass its offline Unicorn emulation test (`audit/test_*_unicorn.py`) before touching the camera.
4. **Live USB Protocol:**
   - **Always brief the user** in plain English before any live USB action and wait for **`go`**.
   - **NEVER auto-retry** a failed USB command — stop, inspect, and ask the user.
   - Always use **`--settle-s 10.0`** (10-second settle wait after entering Service Mode) when pulling files from `/tmp_bt/gyro/`.
   - Always split tmpfs pulls into **`<= 12 KiB` chunks** (`GYROPRT\n` marker, `0.05 s` spacing) — single large `GET_FILE2` reads can stall/drop on ILCE-6600.
   - Always immediately `FILE_DELETE2` `libJit.so` after `SET_FILE2` upload, cleanly unmount, and exit Service Mode.
5. **No Invented Video Encoder Modes:** Only use Sony-native verified modes (e.g., `4K 10b 420` confirmed 100% clean; broken `4K 10b 422 I` must be removed). Never bypass Sony security checks.
6. **Privacy & Legal Hygiene (GitHub):** NEVER commit Sony firmware binaries (`av-cam.bin`, `.tar`), personal home videos (`.MP4`), personal frames (`.jpg`/`.png`), serial numbers, or raw personal captures. Keep `ALPHAPRISM_ILCE6600_CONTRIBUTION.md` clean of personal paths/usernames/serials.

---

## 3. Communication Style (User Preference)

- **Plain English always:** The user explicitly asked for **clear, concise plain English** — *"I don't understand raw numbers, I'm not a programmer."*
- Keep hex addresses, register offsets, raw LSBs, and assembly traces inside code/scripts and [`docs/HARDWARE_MAP.md`](./docs/HARDWARE_MAP.md), **NOT** dumped into chat messages.
- Use clickable `file:///` links (forward slashes on Windows) for every file referenced.

---

## 4. Local Environment & Workspace Layout

- **OS / Shell:** Windows + **PowerShell 5.1** (use `;` and `$LASTEXITCODE`, NEVER `&&` or `||`, and never put `\"` inside inline `python -c "..."` strings — use scratch `.py` files instead).
- **Python:** Global `python` on `PATH` (no `.venv`). Has `numpy`, `av` (PyAV), `capstone`, `unicorn`, `pyelftools`, `pyusb`, `libusb_package`.
- **ARM Cross-Compiler:** `..\tools\zig\zig.exe` (relative to `a6600_port/`).
- **Upstream Repos (keep clean, do not edit):** `..\prism-research`, `..\prism-loader`, `..\prism-mods`, `..\fwtool`, `..\Sony-PMCA-RE`.
- **Unpacked Reference Firmware (July 2020 `38114_02.2020071501`, local only, gitignored):** `..\firmware\unpacked_a6600\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin`.
- **Gyroflow v1.7.1 CLI:** `C:\Program Files\WindowsApps\29160AdrianRoss.Gyroflow_1.71.2961.0_x64__q81n4e8pq4bra\Gyroflow.exe` (always invoke via Python `subprocess.run(...)`, pass `"do_autosync": true` inside `-s`, `initial_offset` in **seconds**, `input_horizontal_stretch: 1.0`, `frame_readout_time: 33.3`, `frame_readout_direction: "TopToBottom"`).

---

## 5. Cross-Chat & Cross-Device Continuity Protocol

1. At the **start** of any new chat or on another PC, read [`CONTEXT.md`](./CONTEXT.md) and [`docs/HARDWARE_MAP.md`](./docs/HARDWARE_MAP.md).
2. **Automatically after every substantive reply:** Update [`CONTEXT.md`](./CONTEXT.md) (and `docs/HARDWARE_MAP.md` / `AGENTS.md` / `README.md` if facts changed), commit, and push to `origin` (see [`.agents/rules/auto-sync-docs.md`](./.agents/rules/auto-sync-docs.md)). Skip empty commits on pure Q&A turns.

---

## 6. Repository Map

- `AGENTS.md` — Permanent project brief, firmware lock & safety rules (this file)
- `CONTEXT.md` — Living state, roadmap checklist, verified milestones, known gotchas & session handoff log
- `.agents/rules/a6600-safety.md` — Auto-loaded A-cam safety & plain-English rules
- `.agents/rules/auto-sync-docs.md` — Auto-loaded post-reply doc + Git sync rule
- `docs/HARDWARE_MAP.md` — All live-verified `38114_05.2021081001` RAM addresses, gyro/accel calibration, ring-buffer layout & Gyroflow CBOR dynamic-zoom spec
- `docs/sony_a6600_18mm_33ms.json` — Verified Sony a6600 18–105mm 4K 25p Gyroflow lens profile with `33.3 ms` rolling shutter enabled
- `build_*.py` — Freestanding ARM `.so` builders (scanners, loggers, Cine422)
- `a6600_*_launch.py` & `a6600_sd_pull_clips.py` — Read-only USB Service Mode launchers & SD clip puller
- `make_gyroflow_v3.py`, `make_gyroflow_gcsv.py`, `proper_gyro_cal.py`, `analyze_*.py` — Offline calibration, dejittering, `.gcsv` / `.gyroflow` dynamic-zoom project builder & Gyroflow CLI stabilizer
- `audit/test_*_unicorn.py` — Offline Unicorn ARM emulation test suites
