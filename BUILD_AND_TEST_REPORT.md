# ILCE-6600 (a6600) FW 1.10 — Offline Build & Unicorn Simulation Report

All builds and simulations ran **100% offline** against the unpacked `Update_ILCE6600V110.exe` binaries. Camera was NOT touched.

| Package | Result | Key Outputs / Verification |
|---|---|---|
| **Mod Loader v2 (`mlv2`)** | `PASS` | shim `1364` B / 2048 B, core `21612` B, req `1508` B, static guard `1,321,852` B; 7/7 `viewUnified2.so` checks matched |
| **`BitrateBoost_a6600.mod`** | `PASS` | `5,372` B, bad-ORIL rejected, 4K 200M + HD 100M + 8 slices verified, 0 dirty bytes after OFF |
| **`Cine422_a6600.mod`** | `PASS` | `6,276` B, bad-ORIL rejected, modes `['mode0:OK', 'mode1:OK', 'mode2:OK']`, 0 dirty bytes after OFF |
| **`OpenGate4K_a6600.mod`** | `PASS` | `4,008` B (`reloc_words=1`), bad-ORIL rejected, 1 site `0x039389d6 (0x1612 -> 0x160c)`, real `SyncRCCalc` case 0 `1 -> 2 (3:2)`, `tkhd` `3840x2160 -> 3840x2560 (restored after orig)`, 0 dirty bytes after OFF |

## SHA-256 Hashes
- `mlv2/shim.bin`: `a6b26094f3ce73b71223678753401705c3947bf0b2199b7fc38b75358a3e615d`
- `mlv2/core.bin`: `52069f645c6ea38be406b25e1a4a6459378a11aee42bdbda39011e137f72971c`
- `mlv2/mlv2.req`: `49f4c2329dff4b5e55283220d3b3770d2fb0eff039b7032a4814275ff77fe251`
- `mlv2/mlv2_guard_arm`: `97d1e1c39f0b3c8e5f2ade98849f3febeb9c42c17111a46a6fd40debd60549c6`
- `bitrate_boost/BitrateBoost_a6600.mod`: `2a30f48bab08871955fffa9b1048e49fa2c994c522d46e0b9026822e5daa1b69`
- `cine422/Cine422_a6600.mod`: `806c874d1f507db0fcd43ce2de1b0875754b22846a9965dbeaf1f11f83a60e8a`
- `opengate4k/OpenGate4K_a6600.mod`: `fab1444761418bdc756525dcccfd7ccabcd437825f4d6f6838453eda61082918`
