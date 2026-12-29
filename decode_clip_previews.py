#!/usr/bin/env python3
"""Decode real frames from MP4 clips using PyAV (FFmpeg libavcodec) and save preview PNGs.

Captures FFmpeg log messages/errors/warnings per clip so we know objectively whether
the bitstream itself is valid and whether the decoded picture is clean or glitched.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import av


def decode_clip(mp4_path: Path, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    log_msgs: list[str] = []
    av.logging.set_level(av.logging.WARNING)

    total_frames = 0
    decode_errors = 0
    saved_pngs: list[str] = []
    stream_info: dict[str, Any] = {}
    targets: set[int] = {0}

    with av.logging.Capture(local=True) as logs, av.open(str(mp4_path)) as container:
        vstream = container.streams.video[0]
        stream_info = {
            "codec": vstream.codec_context.name,
            "profile": vstream.codec_context.profile,
            "pix_fmt": vstream.codec_context.pix_fmt,
            "width": vstream.codec_context.width,
            "height": vstream.codec_context.height,
            "reported_frames": vstream.frames,
        }
        est = vstream.frames or 120
        targets = {0, max(1, est // 2), max(2, int(est * 0.8))}

        for frame_idx, packet in enumerate(container.demux(vstream)):
            if packet.dts is None:
                continue
            try:
                frames = packet.decode()
            except Exception as exc:
                decode_errors += 1
                log_msgs.append(f"[DECODE_EXC] pkt={frame_idx}: {exc}")
                continue
            for frame in frames:
                if total_frames in targets:
                    img = frame.to_image()
                    # Resize cleanly to 1280px wide for fast visual inspection while keeping crisp detail
                    if img.width > 1280:
                        nh = int(round(img.height * 1280 / img.width))
                        img = img.resize((1280, nh))
                    png_path = out_dir / f"{mp4_path.stem}_f{total_frames:04d}.png"
                    img.save(png_path)
                    saved_pngs.append(str(png_path))
                total_frames += 1

    log_msgs.extend(f"[{lvl}] {name}: {msg.strip()}" for lvl, name, msg in logs)
    return {
        "file": mp4_path.name,
        "stream": stream_info,
        "decoded_frames": total_frames,
        "decode_errors": decode_errors,
        "ffmpeg_warnings_errors_count": len(log_msgs),
        "ffmpeg_messages": log_msgs[:40],
        "saved_previews": saved_pngs,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("clips_dir", type=Path)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args()

    results = [decode_clip(p, args.out_dir) for p in sorted(args.clips_dir.glob("*.MP4"))]
    txt = json.dumps(results, indent=2)
    if args.json_out:
        args.json_out.write_text(txt + "\n", encoding="utf-8")
    print(txt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
