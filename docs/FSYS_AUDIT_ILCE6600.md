# Sony `libInfraFsys.so` Offline Audit — `ILCE-6600` (`38114_05.2021081001`)

> **Status:** **LIVE-VERIFIED ON `38114_05.2021081001` (2026-12-31)!** Read-only live probe (`a6600_fsys_probe_launch.py --run`, 6.14 s) proved byte-for-byte identical `libInfraFsys.so` (`SHA-256 = 0cc7cd1f...`), **11/11** function prologues exact match in live `im.elf` RAM, `g_fsysStatus = 0x0001` (ready), and `DRIVE_MASK = 0x0003` (`A:` and `B:` mounted!). Zero SD writes, zero flash writes.

---

## 1. Library Fingerprint Check (`38114_02.2020071501` vs `38114_05.2021081001`)

| Field | Reference (`38114_02.2020071501`, local) | Live Camera (`38114_05.2021081001`) | Match? |
|---|---|---|---|
| Size | `411,504` B | `411,504` B | YES |
| First-4 KiB FNV-1a | `e1c5b626` | `e1c5b626` | YES |
| Full SHA-256 | `0cc7cd1f4cce3cbcc4359b3be9781bfb361f8cf828ec53cb703bee4a943e77c9` | `0cc7cd1f4cce3cbcc4359b3be9781bfb361f8cf828ec53cb703bee4a943e77c9` | **EXACT MATCH (LIVE VERIFIED)** |

> **Important (`E0220`):** Matching size + first-4 KiB FNV-1a is strong evidence, **NOT** proof of byte-for-byte equality after offset `0x1000`. That is why the read-only live probe hashes the entire `411,504 B` file AND compares all 16-byte function prologues in live RAM before we trust any offset.

---

## 2. Verified Reference Offsets & Global Symbols (`0cc7cd1f...`)

### Globals
| Symbol | Offset | Size | Purpose |
|---|---:|---:|---|
| `g_fsysStatus` | `0x0006C250` | `2 B` | `uint16_t`: bit `0` = Fsys service initialized (`1` = ready) |
| `g_fsys` | `0x000A9998` | `32,424 B` | First `26 × 4 B` are drive pointers (`A:` = index 0 .. `Z:` = index 25) |

### Key Exported Functions (Thumb, `+1` bit set in `.dynsym`)
| Symbol | Offset | Size | First 16 Bytes (at aligned `va & ~1`) |
|---|---:|---:|---|
| `Fsys_GetMountDrives` | `0x00017D71` | `172` | `24490120f8b5794400af234df9f766ee` |
| `Fsys_Close` | `0x00018389` | `512` | `7a492de9f041054690b00120794400af` |
| `Fsys_Write` | `0x000187B1` | `796` | `2de9f04f8846b84987b0064602209246` |
| `Fsys_WriteAndFlush` | `0x00018ACD` | `852` | `2de9f04f8846c64987b0064602209246` |
| `Fsys_Flush` | `0x00019329` | `336` | `4a490246f0b583b0794400af04460120` |
| `Fsys_Mkdir` | `0x00019E6D` | `468` | `6f49f0b50446a5b00120794400af6d4d` |
| `Fsys_Stat` | `0x0001A545` | `448` | `2de9f0410e46694996b0044601207944` |
| `Fsys_GetFreeSpace` | `0x0001ABAD` | `576` | `2de9f0470e46884982b0054601207944` |
| `Fsys_EnterMovieRec` | `0x0001B791` | `212` | `2f49f0b5044683b00120794400af2d4d` |
| `Fsys_ExitMovieRec` | `0x0001B865` | `212` | `2f49f0b5044683b00120794400af2d4d` |
| `Fsys_Open` | `0x0001BF85` | `2192` | `2de9f04f8946dff82018a9b004460120` |

---

## 3. Verified Call Contracts & Safety Gotchas

Decoded directly from the ARM Thumb disassembly of `0cc7cd1f...` (aligned with AlphaPrism `E0220` / `WIFISYNC_MOD.md`):

- `int Fsys_GetMountDrives(void)`
  - Returns 26-bit mask (bit 0 = `A:`, bit 1 = `B:`, ...); returns `0` if `g_fsysStatus & 1 == 0`.
- `int Fsys_Mkdir(const char *path)`
  - Takes Sony drive-letter path (e.g. `"A:/GYROLOG"`), locks drive mutex (`drv + 0x954`), checks drive state flags (`+0x147`).
- `int Fsys_Open(const char *path, uint32_t *out_handle, uint32_t flags)`
  - Returns status (`< 0` on error, `0x80000010` if uninitialized); handle written to `*out_handle`.
  - **Decoded flag bits (do NOT pass POSIX `O_*` flags!):**
    - `0x01` — Read (default if `(flags & 3) == 0`; handle attr becomes `3`)
    - `0x02` — Write (sets handle attr bit `0x04`)
    - `0x04` — Create (**NOT `O_EXCL`** — can reopen an existing file after `0x80000022`!)
    - `0x20` — Append (sets handle attr bit `0x4000`)
- `int Fsys_Write(uint32_t handle, const void *buf, int32_t size)`
  - Rejects `buf == NULL` or `size < 0`; acquires drive mutex (`drv + 0x954`).
- `int Fsys_WriteAndFlush(uint32_t handle, const void *buf, int32_t size)`
  - Same checks as `Fsys_Write`, flushes after write.
- `int Fsys_Flush(uint32_t handle)`
  - Invokes lower fsync, **but ignores lower fsync return in final status (`E0220`)** — never treat `0` alone as power-loss proof; verify with `Fsys_Close` + `Fsys_Stat` size readback.
- `int Fsys_Close(uint32_t handle)`
  - Releases handle cleanly.

---

## 4. Safe Architecture for Future On-Card `/GYROLOG/` Saving (`v5`)

1. **Must run inside `im.elf` (NOT a standalone process):**
   - `g_fsysStatus` and `g_fsys` belong to Sony's initialized `im.elf` instance. Calling `Fsys_Open` from a separate daemon returns `0x80000010` (uninitialized).
2. **Never write while recording:**
   - Capture stays 100% passive on CPU 3 (`v4`, `O_RDONLY` + `PROT_READ` only) during active REC (`IMG_REC_FLAG == 1`).
   - Only **after** REC stops (`1 -> 0`), send the completed clip buffer to a tiny `im.elf` `SMOD v2` writer that:
     1. Checks `Fsys_GetMountDrives()` (confirms `A:` is mounted) & `Fsys_GetFreeSpace()` (confirms generous free space).
     2. Calls `Fsys_Mkdir("A:/GYROLOG")` (ignores already-exists).
     3. Uses `Fsys_Stat` to pick the **first unused** filename (`A:/GYROLOG/G0000.R4`, `G0001.R4`, ...) — **never overwrites**!
     4. Writes one sequential blob (`Fsys_Open(path, &h, 0x06)` -> `Fsys_WriteAndFlush(h, buf, len)` -> `Fsys_Close(h)`), then verifies with `Fsys_Stat` readback!
     5. **Never** touches `PRIVATE/M4ROOT/`, `DCIM/`, or Sony's media database.
3. **Note on `E0220` MSC-mode observation:** On `ILCE-6400`, all 26 drive pointers read `0` while in USB Mass Storage mode (because Windows owns the card!). Our read-only live probe must check `g_fsys` **in normal camera mode / standby** (or record both modes cleanly).

---

## 5. Private-Build (`38114_05.2021081001`) Verification Gate — PASSED!

Live read-only verification (`a6600_fsys_probe_launch.py --run`, 2026-12-31, 6.14 s, zero SD/flash writes):
- [x] Full SHA-256 of `/usr/lib/libInfraFsys.so` on `38114_05.2021081001`: **EXACT MATCH** (`0cc7cd1f4cce3cbcc4359b3be9781bfb361f8cf828ec53cb703bee4a943e77c9`).
- [x] Live `libInfraFsys.so` RX + RW segment mappings inside `im.elf`: `RX_START=0x04591000 (off 0)`, `RW_START=0x045FB000 (off 0x62000)` → `RX_BIAS = RW_BIAS = 0x04591000`.
- [x] All **11/11** exported `Fsys_*` 16-byte prologues match live RAM byte-for-byte.
- [x] Live `g_fsysStatus = 0x0001` (bit 0 ready) and `DRIVE_MASK = 0x0003` (`A:` and `B:` mounted!).
