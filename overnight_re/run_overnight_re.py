#!/usr/bin/env python3
"""Overnight Ghidra Headless + Local Qwen3.5-35B-A3B Decompiler & Documentation Pipeline.

Runs 100% locally on your Windows laptop (zero cloud tokens!) to map Sony ILCE-6600 firmware
subsystems into compact, ground-truth-anchored Markdown + JSONL indexes for upcoming mods.

Architecture:
  Stage 1 (Ghidra Headless, deterministic):
    Analyzes target binary once (cached in overnight_re/ghidra_projects/), filters to functions
    matching curated subsystem keywords (+ 1-hop callers/callees), and exports exact offsets,
    16-byte prologues, strings, call graph, and decompiled C pseudocode to JSONL.
  Stage 2 (Local Qwen3.5-35B-A3B via llama-server, resumable):
    Reads each decompiled function one by one, calls localhost llama-server, and produces a
    concise structured summary + relevance score (0..5). Checkpoints after EVERY function so
    Ctrl+C / reboot never loses progress, and continuously rebuilds SUMMARY_<profile>.md.

Examples:
  # 1. Verify all tools, model, and unpacked binaries offline:
  python a6600_port\\overnight_re\\run_overnight_re.py --profile focus_pull --check

  # 2. Quick 3-function smoke test (verifies Ghidra + Qwen speed & RAM usage):
  python a6600_port\\overnight_re\\run_overnight_re.py --profile focus_pull --limit 3

  # 3. Full overnight run on one profile (or all_new):
  python a6600_port\\overnight_re\\run_overnight_re.py --profile focus_pull
  python a6600_port\\overnight_re\\run_overnight_re.py --profile all_new
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(r"C:\Users\danie\Downloads\a6600-mod")
FW_ROOT = ROOT / "firmware"
HERE = Path(__file__).resolve().parent
GHIDRA_PROJECTS = HERE / "ghidra_projects"
OUTPUT_ROOT = HERE / "output"

# Curated profiles targeting the user's upcoming a6600 mod wishlist
# Note: unpacked firmware/ binaries are July 2020 (38114_02.2020071501) reference images;
# every entry is tagged with build="ref_20200715" so final hook offsets are always verified
# against live 38114_05.2021081001 before patching!
PROFILES: dict[str, dict[str, Any]] = {
    "focus_pull": {
        "title": "Automated Smooth Video Focus Pull (AF Lens Drive)",
        "goal": (
            "Map Sony's electronic E-mount focus motor drive commands, focus position/distance readback, "
            "step/speed control, MF/AF mode gates, and movie-recording focus hooks so we can build a "
            "mathematically smoothed A-to-B automated video focus pull mod."
        ),
        "targets": [
            {
                "binary": "libObj.so",
                "keywords": [
                    "StepFocus", "FocusDrive", "FocusPos", "FocusSpeed", "LensFocus",
                    "PARAMID_STEP_FOCUS", "ManualFocus", "MfAssist", "AfDrive",
                    "FocusBracket", "FocusMotor", "DirectMf", "FocusRing",
                ],
                "max_funcs": 180,
                "hop_depth": 1,
            },
            {
                "binary": "libmpr.so",
                "keywords": [
                    "StepFocus", "FocusDrive", "FocusPos", "FocusSpeed", "LensDrive",
                    "FocusMotor", "AfMove", "MfMove", "LensFocus",
                ],
                "max_funcs": 120,
                "hop_depth": 1,
            },
        ],
    },
    "af_box": {
        "title": "AF Box Display in Single & Burst Stills",
        "goal": (
            "Map how Sony renders, updates, and hides/suppresses AF focus frames/boxes during "
            "single-shot and continuous/burst still shooting (AF-S / AF-C / Hi / Hi+ drive modes) "
            "so we can keep the AF box visible during single and burst stills."
        ),
        "targets": [
            {
                "binary": "viewUnified2.so",
                "keywords": [
                    "AfArea", "AfFrame", "FocusFrame", "FocusArea", "AfBox",
                    "TrackingAf", "Burst", "Continuous", "DriveMode", "FocusRect",
                    "PhaseAf", "LockOnAf",
                ],
                "max_funcs": 160,
                "hop_depth": 1,
            },
            {
                "binary": "libObj.so",
                "keywords": [
                    "AfArea", "AfFrame", "FocusFrame", "FocusArea", "TrackingAf",
                    "ContinuousShoot", "DriveMode", "FocusDisp",
                ],
                "max_funcs": 160,
                "hop_depth": 1,
            },
        ],
    },
    "double_exp": {
        "title": "In-Camera Double Exposure / Multi-Frame Compositing",
        "goal": (
            "Map Sony's still capture sequence, multi-frame NR / Auto HDR / DRO frame-blending "
            "buffers, WriteStillComp hooks, and YUV/RAW image compositor APIs to see how two still "
            "exposures can be blended in-camera into a double-exposure image."
        ),
        "targets": [
            {
                "binary": "libObj.so",
                "keywords": [
                    "WriteStillComp", "MultiFrame", "AutoHdr", "HdrComp", "DroHdr",
                    "MultiShot", "Composite", "StillCapture", "Blend", "DoubleExp",
                    "RawDev", "PictureEffect",
                ],
                "max_funcs": 180,
                "hop_depth": 1,
            },
            {
                "binary": "libmpr.so",
                "keywords": [
                    "MultiFrame", "AutoHdr", "HdrComp", "MultiShot", "StillComp",
                    "Composite", "RawDev",
                ],
                "max_funcs": 120,
                "hop_depth": 1,
            },
        ],
    },
    "wifi_5ghz": {
        "title": "5 GHz Wi-Fi (BCM4339) & Background Transfer",
        "goal": (
            "Map Sony's Wi-Fi / BCM4339 driver init, 5 GHz band / country-code / channel gates, "
            "AP/STA bringup, and background photo/video HTTP transfer state machine to port "
            "5 GHz WiFiSync cleanly to ILCE-6600."
        ),
        "targets": [
            {
                "binary": "libmpr.so",
                "keywords": [
                    "wlan", "wifi", "5ghz", "bcm4339", "dhd", "country", "channel",
                    "hostapd", "wpa_", "SendToSmartphone", "SmartRemote", "WifiDirect",
                ],
                "max_funcs": 180,
                "hop_depth": 1,
            },
            {
                "binary": "libObj.so",
                "keywords": [
                    "WifiSetting", "SendToSmartphone", "WifiDirect", "WifiTransfer",
                    "HttpServer", "BgTransfer", "Wlan",
                ],
                "max_funcs": 120,
                "hop_depth": 1,
            },
        ],
    },
}

SYSTEM_PROMPT = """You are an embedded ARM/Linux reverse-engineering assistant documenting Sony Alpha ILCE-6600 camera firmware functions from Ghidra C pseudocode for legitimate camera feature mods (focus pull, OSD/AF display, image blending, Wi-Fi config).
Respond with ONLY a single valid JSON object (no markdown fences, no prose outside JSON) with these exact keys:
{
  "suggested_name": "short_snake_or_CamelCase_name",
  "category": "one short subsystem tag",
  "relevance": 0,
  "summary": "1-3 crisp sentences explaining what the function actually does based strictly on the C code and strings.",
  "key_details": ["up to 4 bullet strings: important constants, command IDs, struct offsets, flags, or callees observed in the C code"],
  "mod_hook_idea": "one short sentence on whether/how this function could be hooked or called for the goal, or 'none' if irrelevant"
}
Rules:
- relevance is an integer 0..5 (5 = directly implements core control/gate/hook for the goal; 3 = useful helper/caller; 0 = unrelated boilerplate/noise).
- NEVER invent hex addresses or offsets that are not explicitly shown in the input C code.
- Keep output compact (under 220 tokens)."""


def find_java_bin() -> Path | None:
    # Prefer newest JDK installed (Ghidra 12.2+ requires JDK 25+!)
    cands: list[Path] = []
    for base in (Path(r"C:\Program Files\Eclipse Adoptium"), Path(r"C:\Program Files\Microsoft"), Path(r"C:\Program Files\Java")):
        if base.exists():
            cands.extend(base.rglob("java.exe"))
    hit = shutil.which("java")
    if hit:
        cands.append(Path(hit))
    if not cands:
        return None
    def jdk_ver_key(p: Path) -> tuple[int, str]:
        m = re.search(r"jdk-(\d+)", str(p), flags=re.IGNORECASE)
        return (int(m.group(1)) if m else 0, str(p))
    cands.sort(key=jdk_ver_key, reverse=True)
    return cands[0]


def find_ghidra_headless() -> Path | None:
    for cand in (
        Path(r"C:\Tools\ghidra\support\analyzeHeadless.bat"),
        Path(r"C:\ghidra\support\analyzeHeadless.bat"),
    ):
        if cand.exists():
            return cand
    hit = shutil.which("analyzeHeadless.bat") or shutil.which("analyzeHeadless")
    return Path(hit) if hit else None


def find_llama_server() -> Path | None:
    hit = shutil.which("llama-server")
    if hit:
        return Path(hit)
    local_app = Path(os.environ.get("LOCALAPPDATA", ""))
    for base in (local_app / "Microsoft" / "WinGet" / "Packages", Path(r"C:\Tools\llama")):
        if base.exists():
            cands = sorted(base.rglob("llama-server.exe"), reverse=True)
            if cands:
                return cands[0]
    return None


def find_default_model() -> Path | None:
    mdir = Path(r"C:\Models")
    if not mdir.exists():
        return None
    ggufs = sorted(mdir.rglob("*.gguf"), key=lambda p: p.stat().st_size, reverse=True)
    # Ignore tiny incomplete/partial files or mmproj files
    for g in ggufs:
        if "mmproj" in g.name.lower():
            continue
        if g.stat().st_size > 1_000_000_000:
            return g
    return None


def find_firmware_binary(name: str) -> Path | None:
    if not FW_ROOT.exists():
        return None
    for p in FW_ROOT.rglob(name):
        if p.is_file():
            return p
    return None


def build_child_env(java_bin: Path | None) -> dict[str, str]:
    env = dict(os.environ)
    if java_bin is not None:
        jdk_bin = str(java_bin.parent)
        jdk_home = str(java_bin.parent.parent)
        env["JAVA_HOME"] = jdk_home
        env["PATH"] = jdk_bin + os.pathsep + env.get("PATH", "")
    return env


def run_ghidra_export(
    ghidra_bat: Path,
    java_bin: Path,
    bin_path: Path,
    out_jsonl: Path,
    keywords: list[str],
    max_funcs: int,
    hop_depth: int,
) -> Path:
    GHIDRA_PROJECTS.mkdir(parents=True, exist_ok=True)
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)

    proj_name = f"a6600_{bin_path.name.replace('.', '_')}"
    gpr_file = GHIDRA_PROJECTS / f"{proj_name}.gpr"
    rep_dir = GHIDRA_PROJECTS / f"{proj_name}.rep"
    # Write keywords to a file (1 per line) so Windows cmd.exe .bat parsing never splits on commas/pipes!
    kw_file = out_jsonl.with_suffix(".keywords.txt")
    kw_file.write_text("\n".join(keywords) + "\n", encoding="utf-8")

    # Only reuse a cached Ghidra project if a saved program actually exists in idata/
    has_saved_prog = gpr_file.exists() and (rep_dir / "idata").exists() and any((rep_dir / "idata").rglob("*.prp"))
    if gpr_file.exists() and not has_saved_prog:
        print(f"[ghidra] Removing incomplete cached project {proj_name}...")
        gpr_file.unlink(missing_ok=True)
        if rep_dir.exists():
            shutil.rmtree(rep_dir, ignore_errors=True)

    if has_saved_prog:
        # Reuse existing analyzed Ghidra project! Fast export (~20-60s).
        cmd = [
            str(ghidra_bat),
            str(GHIDRA_PROJECTS),
            proj_name,
            "-process", bin_path.name,
            "-noanalysis",
            "-scriptPath", str(HERE),
            "-postScript", "ExportFilteredFunctions.java",
            str(out_jsonl), str(kw_file), str(max_funcs), str(hop_depth),
        ]
        print(f"[ghidra] Reusing cached project {proj_name} -> exporting up to {max_funcs} functions...")
    else:
        # First-time import + fast low-RAM auto-analysis (ARM/Thumb ELF)
        cmd = [
            str(ghidra_bat),
            str(GHIDRA_PROJECTS),
            proj_name,
            "-import", str(bin_path),
            "-overwrite",
            "-scriptPath", str(HERE),
            "-preScript", "FastAnalysisOptions.java",
            "-postScript", "ExportFilteredFunctions.java",
            str(out_jsonl), str(kw_file), str(max_funcs), str(hop_depth),
        ]
        print(f"[ghidra] First-time fast import & analysis of {bin_path.name} ({bin_path.stat().st_size / 1e6:.1f} MB)...")
        print("         (Takes ~2-5 min once with 8G heap and is cached for all future profiles!)")

    t0 = time.monotonic()
    env = build_child_env(java_bin)
    # Ghidra 12.2 analyzeHeadless.bat reads GHIDRA_HEADLESS_MAXMEM / GHIDRA_MAXMEM (default is only 2G!)
    env["GHIDRA_MAXMEM"] = "8G"
    env["GHIDRA_HEADLESS_MAXMEM"] = "8G"
    # stdin=DEVNULL ensures launch.bat's `pause` on error can NEVER hang an unattended overnight run!
    res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL)
    if res.returncode != 0:
        raise RuntimeError(f"Ghidra analyzeHeadless failed (rc={res.returncode})")
    if not out_jsonl.exists():
        raise RuntimeError(f"Ghidra finished but did not produce {out_jsonl}")
    n_lines = sum(1 for _ in out_jsonl.open("r", encoding="utf-8"))
    print(f"[ghidra] Exported {n_lines} functions in {time.monotonic() - t0:.1f}s -> {out_jsonl}")
    return out_jsonl


def wait_for_server(base_url: str, proc: subprocess.Popen[Any] | None, timeout_s: float = 240.0) -> None:
    health_url = base_url.rstrip("/").removesuffix("/v1") + "/health"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"llama-server exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(health_url, timeout=2.0) as r:
                if r.status == 200:
                    return
        except Exception:
            pass
        time.sleep(1.5)
    raise RuntimeError(f"Timed out waiting for llama-server at {health_url}")


def start_llama_server(
    llama_bin: Path,
    model_path: Path,
    port: int,
    ctx_size: int,
    threads: int,
    log_path: Path,
) -> subprocess.Popen[Any]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(llama_bin),
        "-m", str(model_path),
        "--host", "127.0.0.1",
        "--port", str(port),
        "--device", "none",
        "--n-gpu-layers", "0",
        "--parallel", "1",
        "--ctx-size", str(ctx_size),
        "--threads", str(threads),
        "--threads-batch", str(threads),
        "--cache-type-k", "q8_0",
        "--cache-type-v", "q8_0",
        "--flash-attn", "on",
        "--reasoning-budget", "0",
    ]
    print(f"[llama] Starting CPU-only server: {model_path.name} (ctx={ctx_size}, threads={threads}, port={port})")
    log_f = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
    try:
        wait_for_server(f"http://127.0.0.1:{port}/v1", proc)
    except Exception:
        log_f.flush()
        tail = "\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-15:])
        raise RuntimeError(f"llama-server failed to start. Last log lines:\n{tail}")
    print(f"[llama] Server ready at http://127.0.0.1:{port}/v1 (log: {log_path})")
    return proc


def parse_llm_json(raw: str) -> dict[str, Any]:
    txt = raw.strip()
    # Strip optional <think>...</think> or markdown fences if model emits them
    txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.DOTALL).strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```(?:json)?\s*", "", txt)
        txt = re.sub(r"\s*```$", "", txt)
    try:
        obj = json.loads(txt)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", txt, flags=re.DOTALL)
        if m:
            try:
                obj = json.loads(m.group(0))
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                pass
    return {
        "suggested_name": "parse_fallback",
        "category": "unknown",
        "relevance": 0,
        "summary": txt[:400],
        "key_details": [],
        "mod_hook_idea": "none",
    }


def write_summary_md(profile_name: str, prof: dict[str, Any], out_dir: Path, annotated_files: list[Path]) -> Path:
    rows: list[dict[str, Any]] = []
    for af in annotated_files:
        if not af.exists():
            continue
        with af.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    def sort_key(r: dict[str, Any]) -> tuple[int, int]:
        llm = r.get("llm", {})
        rel = llm.get("relevance", 0)
        if not isinstance(rel, int):
            try:
                rel = int(rel)
            except Exception:
                rel = 0
        return (-rel, -int(r.get("ghidra_score", 0)))

    rows.sort(key=sort_key)
    md_path = out_dir / f"SUMMARY_{profile_name}.md"
    high = [r for r in rows if int(r.get("llm", {}).get("relevance", 0) or 0) >= 3]

    lines = [
        f"# Overnight RE Summary — {prof['title']} (`{profile_name}`)",
        "",
        f"- **Goal:** {prof['goal']}",
        "- **Analyzed Firmware Build:** `ref_20200715` (July 2020 unpacked reference — verify final offsets/prologues against live `38114_05.2021081001` before patching!)",
        f"- **Functions Annotated:** {len(rows)} total | **{len(high)} high-relevance (score >= 3)**",
        "",
        "---",
        "",
        "## Top Candidate Functions (Relevance >= 3)",
        "",
    ]

    if not high:
        lines.append("_No relevance >= 3 functions recorded yet._")
        lines.append("")

    for r in high:
        llm = r.get("llm", {})
        rel = llm.get("relevance", 0)
        sname = llm.get("suggested_name", r.get("ghidra_name", "?"))
        cat = llm.get("category", "")
        lines.append(
            f"### [{rel}/5] `{r['binary']} + {r['offset_hex']}` — `{sname}` ({cat})"
        )
        lines.append(f"- **Ghidra Name / Size:** `{r['ghidra_name']}` ({r['size']} B) | **Prologue (16 B):** `{r['prologue_hex']}`")
        if r.get("matched_strings"):
            s_preview = "; ".join(f"`{s}`" for s in r["matched_strings"][:6])
            lines.append(f"- **Matched Strings/Symbols:** {s_preview}")
        if r.get("callers"):
            lines.append(f"- **Callers:** {', '.join(f'`{c}`' for c in r['callers'][:6])}")
        if r.get("callees"):
            lines.append(f"- **Callees:** {', '.join(f'`{c}`' for c in r['callees'][:8])}")
        lines.append(f"- **Summary:** {llm.get('summary', '')}")
        details = llm.get("key_details") or []
        if details:
            for d in details[:4]:
                lines.append(f"  - {d}")
        hook_idea = llm.get("mod_hook_idea", "")
        if hook_idea and hook_idea.lower() != "none":
            lines.append(f"- **Hook / Call Idea:** {hook_idea}")
        lines.append("")

    # Compact table of lower-relevance functions so nothing is silently lost
    low = [r for r in rows if int(r.get("llm", {}).get("relevance", 0) or 0) < 3]
    if low:
        lines.extend([
            "---",
            "",
            f"## Lower-Relevance Functions ({len(low)} entries, score 0–2)",
            "",
            "| Score | Binary + Offset | Suggested Name | Summary |",
            "|---:|---|---|---|",
        ])
        for r in low[:200]:
            llm = r.get("llm", {})
            summ = str(llm.get("summary", "")).replace("|", "/").replace("\n", " ")[:120]
            lines.append(
                f"| {llm.get('relevance', 0)} | `{r['binary']} + {r['offset_hex']}` | `{llm.get('suggested_name', '')}` | {summ} |"
            )
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path


def annotate_jsonl(
    api_url: str,
    model_name: str,
    profile_name: str,
    prof: dict[str, Any],
    raw_jsonl: Path,
    out_jsonl: Path,
    all_annotated: list[Path],
    limit: int | None,
    max_c_chars: int = 2800,
) -> None:
    from openai import OpenAI

    client = OpenAI(base_url=api_url, api_key="local-none")

    done_offsets: set[str] = set()
    if out_jsonl.exists():
        with out_jsonl.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    done_offsets.add(f"{rec.get('binary')}@{rec.get('offset_hex')}")
                except json.JSONDecodeError:
                    continue

    items: list[dict[str, Any]] = []
    with raw_jsonl.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                items.append(json.loads(line))

    todo = [it for it in items if f"{it['binary']}@{it['offset_hex']}" not in done_offsets]
    if limit is not None:
        todo = todo[:limit]

    print(
        f"[qwen] {raw_jsonl.name}: {len(items)} exported, {len(done_offsets)} already done, "
        f"{len(todo)} to annotate now..."
    )

    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    t_batch = time.monotonic()
    try:
        for idx, it in enumerate(todo, 1):
            c_snippet = it["c_code"]
            if max_c_chars and len(c_snippet) > max_c_chars:
                c_snippet = c_snippet[:max_c_chars] + f"\n/* ... truncated at {max_c_chars} chars for speed ... */\n"
            user_msg = (
                f"Target Mod Goal: {prof['goal']}\n"
                f"Binary: {it['binary']} (ILCE-6600 ref_20200715)\n"
                f"Offset: {it['offset_hex']} | Size: {it['size']} B | Ghidra Name: {it['name']}\n"
                f"Matched Strings/Symbols: {json.dumps(it.get('matched_strings', []))}\n"
                f"Callers: {json.dumps(it.get('callers', []))}\n"
                f"Callees: {json.dumps(it.get('callees', []))}\n\n"
                f"Decompiled C:\n```c\n{c_snippet}\n```"
            )
            t0 = time.monotonic()
            resp = client.chat.completions.create(
                model=model_name,
                temperature=0.1,
                max_tokens=320,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_msg},
                ],
            )
            dt = time.monotonic() - t0
            raw_txt = resp.choices[0].message.content or ""
            parsed = parse_llm_json(raw_txt)

            # Ground-truth wrapper: Ghidra addresses & prologues stay strictly outside LLM rewrite!
            record = {
                "build": "ref_20200715",
                "profile": profile_name,
                "binary": it["binary"],
                "entry_va": it["entry_va"],
                "offset_hex": it["offset_hex"],
                "size": it["size"],
                "prologue_hex": it["prologue_hex"],
                "ghidra_name": it["name"],
                "ghidra_score": it["score"],
                "matched_strings": it.get("matched_strings", []),
                "callers": it.get("callers", []),
                "callees": it.get("callees", []),
                "elapsed_s": round(dt, 2),
                "llm": parsed,
            }
            with out_jsonl.open("a", encoding="utf-8") as af:
                af.write(json.dumps(record, ensure_ascii=False) + "\n")

            rel = parsed.get("relevance", 0)
            sname = parsed.get("suggested_name", "?")
            avg_s = (time.monotonic() - t_batch) / idx
            eta_min = (len(todo) - idx) * avg_s / 60.0
            print(
                f"  [{idx}/{len(todo)}] {it['binary']}+{it['offset_hex']} -> "
                f"rel={rel}/5 `{sname}` ({dt:.1f}s, ETA {eta_min:.1f}m)",
                flush=True,
            )

            if idx % 5 == 0 or idx == len(todo):
                write_summary_md(profile_name, prof, out_jsonl.parent, all_annotated)
    finally:
        md_path = write_summary_md(profile_name, prof, out_jsonl.parent, all_annotated)
        print(f"[qwen] Saved summary -> {md_path}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Overnight Ghidra Headless + Local Qwen RE pipeline for ILCE-6600.")
    ap.add_argument(
        "--profile",
        choices=list(PROFILES.keys()) + ["all_new"],
        default="focus_pull",
        help="Subsystem profile to decompile & summarize",
    )
    ap.add_argument("--stage", choices=["ghidra", "llm", "both"], default="both")
    ap.add_argument("--limit", type=int, default=None, help="Max functions to send to Qwen per binary (for quick smoke tests)")
    ap.add_argument("--max-funcs", type=int, default=None, help="Override Ghidra export cap per binary")
    ap.add_argument("--model", type=Path, default=None, help="Path to .gguf model (default: auto-detect in C:\\Models)")
    ap.add_argument("--api-url", type=str, default=None, help="Use an already-running OpenAI-compatible URL instead of starting llama-server")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--ctx-size", type=int, default=8192)
    ap.add_argument("--max-c-chars", type=int, default=2800, help="Trim C code sent to Qwen (default 2800 chars = ~2x faster overnight throughput)")
    ap.add_argument("--threads", type=int, default=8, help="CPU threads for llama-server (8 recommended on i5-1245U)")
    ap.add_argument("--force-ghidra", action="store_true", help="Re-run Ghidra export even if *_decompiled.jsonl already exists")
    ap.add_argument("--check", action="store_true", help="Dry-run check of tools, binaries, and model only")
    args = ap.parse_args()

    java_bin = find_java_bin()
    ghidra_bat = find_ghidra_headless()
    llama_bin = find_llama_server()
    model_path = args.model or find_default_model()

    selected = list(PROFILES.keys()) if args.profile == "all_new" else [args.profile]
    resolved_targets: list[tuple[str, dict[str, Any], Path]] = []
    missing_bins: list[str] = []
    for pname in selected:
        for t in PROFILES[pname]["targets"]:
            bp = find_firmware_binary(t["binary"])
            if bp is None:
                missing_bins.append(t["binary"])
            else:
                resolved_targets.append((pname, t, bp))

    info = {
        "profiles": selected,
        "java_bin": str(java_bin) if java_bin else None,
        "ghidra_headless": str(ghidra_bat) if ghidra_bat else None,
        "llama_server": str(llama_bin) if llama_bin else None,
        "model_gguf": str(model_path) if model_path else None,
        "model_gb": round(model_path.stat().st_size / 1e9, 2) if (model_path and model_path.exists()) else None,
        "targets": [
            {"profile": p, "binary": t["binary"], "path": str(bp), "max_funcs": args.max_funcs or t["max_funcs"]}
            for p, t, bp in resolved_targets
        ],
        "missing_binaries": missing_bins,
    }
    print(json.dumps(info, indent=2))

    if args.check:
        ok = bool(java_bin and ghidra_bat and not missing_bins)
        if args.stage in ("llm", "both") and not args.api_url:
            ok = ok and bool(llama_bin and model_path)
        print(f"CHECK={'PASS' if ok else 'INCOMPLETE'}")
        return 0 if ok else 1

    if args.stage in ("ghidra", "both"):
        if not java_bin or not ghidra_bat:
            raise SystemExit("Missing Java 21 or Ghidra analyzeHeadless.bat!")
        if missing_bins:
            raise SystemExit(f"Missing unpacked firmware binaries: {missing_bins}")
        for pname, t, bp in resolved_targets:
            out_dir = OUTPUT_ROOT / pname
            raw_jsonl = out_dir / f"{t['binary']}_decompiled.jsonl"
            if raw_jsonl.exists() and raw_jsonl.stat().st_size > 0 and not args.force_ghidra:
                print(f"[ghidra] Reusing existing {raw_jsonl} (use --force-ghidra to re-export)")
                continue
            run_ghidra_export(
                ghidra_bat=ghidra_bat,
                java_bin=java_bin,
                bin_path=bp,
                out_jsonl=raw_jsonl,
                keywords=t["keywords"],
                max_funcs=args.max_funcs or t["max_funcs"],
                hop_depth=t["hop_depth"],
            )

    if args.stage in ("llm", "both"):
        proc: subprocess.Popen[Any] | None = None
        api_url = args.api_url
        model_label = model_path.name if model_path else "local-qwen"
        try:
            if not api_url:
                if not llama_bin or not model_path:
                    raise SystemExit("Missing llama-server.exe or .gguf model in C:\\Models!")
                proc = start_llama_server(
                    llama_bin=llama_bin,
                    model_path=model_path,
                    port=args.port,
                    ctx_size=args.ctx_size,
                    threads=args.threads,
                    log_path=OUTPUT_ROOT / "llama_server.log",
                )
                api_url = f"http://127.0.0.1:{args.port}/v1"

            for pname in selected:
                prof = PROFILES[pname]
                out_dir = OUTPUT_ROOT / pname
                annotated_files = [out_dir / f"{t['binary']}_annotated.jsonl" for t in prof["targets"]]
                for t, out_jsonl in zip(prof["targets"], annotated_files):
                    raw_jsonl = out_dir / f"{t['binary']}_decompiled.jsonl"
                    if not raw_jsonl.exists():
                        print(f"[warn] Skipping missing {raw_jsonl} (run --stage ghidra first)")
                        continue
                    annotate_jsonl(
                        api_url=api_url,
                        model_name=model_label,
                        profile_name=pname,
                        prof=prof,
                        raw_jsonl=raw_jsonl,
                        out_jsonl=out_jsonl,
                        all_annotated=annotated_files,
                        limit=args.limit,
                        max_c_chars=args.max_c_chars,
                    )
        finally:
            if proc is not None:
                print("[llama] Stopping llama-server cleanly...")
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()

    print("ALL REQUESTED OVERNIGHT RE STAGES COMPLETE!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
