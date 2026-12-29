---
description: Automatically update project state files, commit, and push after every reply that changes decisions, progress, verified addresses, or scripts.
---

# Automatic Post-Reply Documentation & Git Sync Rule

To guarantee seamless continuity across fresh chats and machines (PC ↔ Laptop) even if the user forgets to ask:

1. **Auto-update on every substantive turn:** Before finishing any reply that records new progress, live camera test results, verified addresses/calibration, decisions, gotchas, or script changes, automatically update the affected repository files:
   - `CONTEXT.md` — Update `Last updated`, `Current phase`, Progress Checklist, Decisions/Gotchas table, and Session Handoff Log.
   - `docs/HARDWARE_MAP.md` — Record any newly verified `38114_05.2021081001` physical addresses, calibration numbers, or firmware findings.
   - `AGENTS.md`, `README.md`, or `.agents/rules/*.md` — Update whenever permanent safety rules, constraints, or workflows change.
2. **Privacy gate before every commit:** Verify `git status` contains ZERO `.bin`, `.so`, `.MP4`, `.jpg`, `.png`, `.gcsv`, `.gyroflow`, or Sony firmware/personal media files before committing.
3. **Auto-commit & push:** Stage, commit with a clear message, and push to `origin` before concluding the reply (if remote push fails or is unavailable, commit locally and tell the user clearly).
4. **No-op turns:** Skip empty commits on pure Q&A turns with no state change.
