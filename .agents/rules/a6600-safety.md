---
description: Non-negotiable Sony ILCE-6600 A-cam safety, firmware lock, Unicorn-before-USB, plain-English communication, and Git privacy rules.
---

# Sony ILCE-6600 (`38114_05.2021081001`) A-Cam Safety & Workflow Rules

1. **Exact Firmware Lock:** Target camera is **`ILCE-6600` FW v1.10 factory sub-build `38114_05.2021081001`** (`ORIL_DATA_VA=0x6450E500`, `ORIL_DATA_SZ=0x000D103C`, `LIB_MPR=12665872:409f7b77`). Never load prebuilt public-`.exe` (`38114_02.2020071501`) binaries blindly. Every `.so` must fail closed on ORIL check.
2. **RAM-Only & Strictly Read-Only Telemetry:** Never touch permanent flash (`/etc`, `/setting`, `prismboot`) until explicitly approved. Telemetry loggers must open `/dev/mem` strictly `O_RDONLY`, map strictly `PROT_READ`, install ZERO hooks in `av-cam.bin`, pin to CPU 3, and pass Unicorn tests before touching USB.
3. **Live USB Discipline:** Always brief the user in plain English before any live USB action and wait for confirmation (`go`). Never auto-retry failed USB commands. Use `--settle-s 10.0` on `--pull` and `<= 12 KiB` chunked tmpfs transfers.
4. **Plain-English Replies:** Keep all user-facing messages clear, concise, and free of hex/assembly/raw-LSB dumps (store technical maps in `docs/HARDWARE_MAP.md` and code).
5. **Zero Sony Binaries or Private Media in Git:** Never commit `.bin`, `.so`, `.MP4`, `.jpg`, `.png`, personal paths/serials, or Sony firmware dumps.
