#!/usr/bin/env python3
"""Pure-Python bit-exact ISO BMFF / H.264 SPS / GOP / bitrate / XML analyzer for Sony XAVC S MP4s."""
from __future__ import annotations

import argparse
import json
import struct
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

PROFILE_NAMES = {
    66: "Baseline",
    77: "Main",
    88: "Extended",
    100: "High",
    110: "High 10",
    122: "High 4:2:2",
    244: "High 4:4:4 Predictive",
}
CHROMA_NAMES = {0: "4:0:0", 1: "4:2:0", 2: "4:2:2", 3: "4:4:4"}
SLICE_NAMES = {0: "P", 1: "B", 2: "I", 3: "SP", 4: "SI"}


class BitReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.nbits = len(data) * 8

    def u(self, n: int) -> int:
        val = 0
        for _ in range(n):
            if self.pos >= self.nbits:
                raise EOFError("SPS bitstream overrun")
            byte = self.data[self.pos >> 3]
            bit = (byte >> (7 - (self.pos & 7))) & 1
            val = (val << 1) | bit
            self.pos += 1
        return val

    def ue(self) -> int:
        zeros = 0
        while self.u(1) == 0:
            zeros += 1
            if zeros > 32:
                raise ValueError("Invalid Exp-Golomb code")
        if zeros == 0:
            return 0
        return ((1 << zeros) - 1) + self.u(zeros)

    def se(self) -> int:
        k = self.ue()
        return (k + 1) // 2 if (k & 1) else -(k // 2)


def strip_emulation_prevention(nal: bytes) -> bytes:
    out = bytearray()
    zeros = 0
    for b in nal:
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def skip_scaling_list(br: BitReader, size: int) -> None:
    last_scale = 8
    next_scale = 8
    for _ in range(size):
        if next_scale != 0:
            delta = br.se()
            next_scale = (last_scale + delta + 256) % 256
        last_scale = last_scale if next_scale == 0 else next_scale


def parse_sps(sps_nal: bytes) -> dict[str, Any]:
    rbsp = strip_emulation_prevention(sps_nal[1:])
    br = BitReader(rbsp)
    profile_idc = br.u(8)
    constraint_flags = br.u(8)
    level_idc = br.u(8)
    sps_id = br.ue()

    chroma_format_idc = 1
    separate_colour_plane_flag = 0
    bit_depth_luma = 8
    bit_depth_chroma = 8
    if profile_idc in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
        chroma_format_idc = br.ue()
        if chroma_format_idc == 3:
            separate_colour_plane_flag = br.u(1)
        bit_depth_luma = br.ue() + 8
        bit_depth_chroma = br.ue() + 8
        _qpprime_y_zero = br.u(1)
        seq_scaling_matrix_present = br.u(1)
        if seq_scaling_matrix_present:
            cnt = 8 if chroma_format_idc != 3 else 12
            for i in range(cnt):
                if br.u(1):
                    skip_scaling_list(br, 16 if i < 6 else 64)

    log2_max_frame_num = br.ue() + 4
    pic_order_cnt_type = br.ue()
    if pic_order_cnt_type == 0:
        _log2_max_poc = br.ue() + 4
    elif pic_order_cnt_type == 1:
        br.u(1)
        br.se()
        br.se()
        n = br.ue()
        for _ in range(n):
            br.se()
    max_num_ref_frames = br.ue()
    _gaps = br.u(1)
    pic_w_mbs = br.ue() + 1
    pic_h_map_units = br.ue() + 1
    frame_mbs_only = br.u(1)
    if not frame_mbs_only:
        br.u(1)
    _direct_8x8 = br.u(1)
    frame_cropping = br.u(1)
    crop_l = crop_r = crop_t = crop_b = 0
    if frame_cropping:
        crop_l = br.ue()
        crop_r = br.ue()
        crop_t = br.ue()
        crop_b = br.ue()

    coded_w = pic_w_mbs * 16
    coded_h = (2 - frame_mbs_only) * pic_h_map_units * 16
    chroma_array_type = 0 if separate_colour_plane_flag else chroma_format_idc
    sub_w_c = 2 if chroma_array_type in (1, 2) else 1
    sub_h_c = 2 if chroma_array_type == 1 else 1
    crop_unit_x = 1 if chroma_array_type == 0 else sub_w_c
    crop_unit_y = (2 - frame_mbs_only) if chroma_array_type == 0 else sub_h_c * (2 - frame_mbs_only)
    disp_w = coded_w - (crop_l + crop_r) * crop_unit_x
    disp_h = coded_h - (crop_t + crop_b) * crop_unit_y

    vui: dict[str, Any] = {}
    if br.pos < br.nbits and br.u(1):  # vui_parameters_present_flag
        if br.u(1):  # aspect_ratio_info_present_flag
            ar_idc = br.u(8)
            if ar_idc == 255:
                br.u(16); br.u(16)
        if br.u(1):  # overscan_info_present_flag
            br.u(1)
        if br.u(1):  # video_signal_type_present_flag
            vui["video_format"] = br.u(3)
            vui["video_full_range_flag"] = br.u(1)
            if br.u(1):  # colour_description_present_flag
                vui["colour_primaries"] = br.u(8)
                vui["transfer_characteristics"] = br.u(8)
                vui["matrix_coefficients"] = br.u(8)

    return {
        "profile_idc": profile_idc,
        "profile_name": PROFILE_NAMES.get(profile_idc, f"Unknown({profile_idc})"),
        "constraint_flags": hex(constraint_flags),
        "level_idc": level_idc,
        "level": f"{level_idc / 10:.1f}",
        "sps_id": sps_id,
        "chroma_format_idc": chroma_format_idc,
        "chroma": CHROMA_NAMES.get(chroma_format_idc, f"Unknown({chroma_format_idc})"),
        "bit_depth_luma": bit_depth_luma,
        "bit_depth_chroma": bit_depth_chroma,
        "log2_max_frame_num": log2_max_frame_num,
        "max_num_ref_frames": max_num_ref_frames,
        "coded_resolution": f"{coded_w}x{coded_h}",
        "resolution": f"{disp_w}x{disp_h}",
        "vui": vui,
    }


def iter_boxes(f, start: int, end: int):
    pos = start
    while pos + 8 <= end:
        f.seek(pos)
        hdr = f.read(8)
        if len(hdr) < 8:
            break
        size, btype = struct.unpack(">I4s", hdr)
        hdr_len = 8
        if size == 1:
            size = struct.unpack(">Q", f.read(8))[0]
            hdr_len = 16
        elif size == 0:
            size = end - pos
        if size < hdr_len or pos + size > end:
            break
        yield btype.decode("latin1"), pos + hdr_len, pos + size
        pos += size


def find_box(f, start: int, end: int, name: str):
    for btype, dstart, dend in iter_boxes(f, start, end):
        if btype == name:
            return dstart, dend
    return None


def parse_xml_sidecar(xml_path: Path) -> dict[str, Any] | None:
    if not xml_path.exists():
        return None
    tree = ET.parse(xml_path)
    root = tree.getroot()
    info: dict[str, Any] = {}
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag in ("Device", "VideoFrame", "VideoLayout", "AudioFormat", "CreationDate"):
            info[tag] = dict(elem.attrib)
        elif tag == "Item" and elem.attrib.get("name"):
            info[f"item_{elem.attrib['name']}"] = elem.attrib.get("value")
    return info


def analyze_mp4(mp4_path: Path) -> dict[str, Any]:
    fsize = mp4_path.stat().st_size
    with mp4_path.open("rb") as f:
        moov = find_box(f, 0, fsize, "moov")
        if moov is None:
            raise ValueError(f"No moov box in {mp4_path}")
        video_trak = None
        for btype, ts, te in iter_boxes(f, moov[0], moov[1]):
            if btype != "trak":
                continue
            mdia = find_box(f, ts, te, "mdia")
            if not mdia:
                continue
            hdlr = find_box(f, mdia[0], mdia[1], "hdlr")
            if not hdlr:
                continue
            f.seek(hdlr[0] + 8)
            htype = f.read(4)
            if htype == b"vide":
                video_trak = mdia
                break
        if video_trak is None:
            raise ValueError(f"No video track in {mp4_path}")

        mdhd = find_box(f, video_trak[0], video_trak[1], "mdhd")
        f.seek(mdhd[0])
        ver = f.read(1)[0]
        if ver == 1:
            f.read(3 + 16)
            timescale, duration = struct.unpack(">IQ", f.read(12))
        else:
            f.read(3 + 8)
            timescale, duration = struct.unpack(">II", f.read(8))

        minf = find_box(f, video_trak[0], video_trak[1], "minf")
        stbl = find_box(f, minf[0], minf[1], "stbl")

        # stsd -> avc1 -> avcC
        stsd = find_box(f, stbl[0], stbl[1], "stsd")
        f.seek(stsd[0] + 8)
        avc1 = find_box(f, stsd[0] + 8, stsd[1], "avc1")
        if avc1 is None:
            raise ValueError("No avc1 box found")
        avcc = find_box(f, avc1[0] + 78, avc1[1], "avcC")
        if avcc is None:
            raise ValueError("No avcC box found")
        f.seek(avcc[0])
        avcc_raw = f.read(avcc[1] - avcc[0])
        len_size = (avcc_raw[4] & 3) + 1
        num_sps = avcc_raw[5] & 0x1F
        off = 6
        sps_list: list[bytes] = []
        for _ in range(num_sps):
            slen = struct.unpack_from(">H", avcc_raw, off)[0]
            off += 2
            sps_list.append(avcc_raw[off : off + slen])
            off += slen
        sps_info = parse_sps(sps_list[0]) if sps_list else {}

        # stsz
        stsz = find_box(f, stbl[0], stbl[1], "stsz")
        f.seek(stsz[0] + 4)
        sample_size, sample_count = struct.unpack(">II", f.read(8))
        if sample_size == 0:
            sizes = list(struct.unpack(f">{sample_count}I", f.read(sample_count * 4)))
        else:
            sizes = [sample_size] * sample_count

        # stts
        stts = find_box(f, stbl[0], stbl[1], "stts")
        f.seek(stts[0] + 4)
        stts_cnt = struct.unpack(">I", f.read(4))[0]
        deltas: list[tuple[int, int]] = [struct.unpack(">II", f.read(8)) for _ in range(stts_cnt)]
        sample_dur = deltas[0][1] if deltas else 0
        fps = (timescale / sample_dur) if sample_dur else 0.0
        dur_s = (duration / timescale) if timescale else 0.0

        # stss (sync samples; missing = All-Intra)
        stss = find_box(f, stbl[0], stbl[1], "stss")
        if stss is None:
            sync_samples = list(range(1, sample_count + 1))
            stss_present = False
        else:
            f.seek(stss[0] + 4)
            scnt = struct.unpack(">I", f.read(4))[0]
            sync_samples = list(struct.unpack(f">{scnt}I", f.read(scnt * 4)))
            stss_present = True
        idr_intervals = [sync_samples[i + 1] - sync_samples[i] for i in range(len(sync_samples) - 1)]

        # ctts presence
        ctts_present = find_box(f, stbl[0], stbl[1], "ctts") is not None

        # stco / co64
        stco = find_box(f, stbl[0], stbl[1], "stco")
        if stco is not None:
            f.seek(stco[0] + 4)
            ccnt = struct.unpack(">I", f.read(4))[0]
            chunk_offs = list(struct.unpack(f">{ccnt}I", f.read(ccnt * 4)))
        else:
            co64 = find_box(f, stbl[0], stbl[1], "co64")
            f.seek(co64[0] + 4)
            ccnt = struct.unpack(">I", f.read(4))[0]
            chunk_offs = list(struct.unpack(f">{ccnt}Q", f.read(ccnt * 8)))

        # stsc -> sample file offsets for first 30 samples
        stsc = find_box(f, stbl[0], stbl[1], "stsc")
        f.seek(stsc[0] + 4)
        ecnt = struct.unpack(">I", f.read(4))[0]
        stsc_runs = [struct.unpack(">III", f.read(12)) for _ in range(ecnt)]

        sample_offsets: list[int] = []
        si = 0
        for ri, (first_ch, spc, _sd) in enumerate(stsc_runs):
            next_ch = stsc_runs[ri + 1][0] if ri + 1 < len(stsc_runs) else (len(chunk_offs) + 1)
            for ch in range(first_ch, next_ch):
                if si >= min(30, sample_count):
                    break
                cur_off = chunk_offs[ch - 1]
                for _ in range(spc):
                    if si >= min(30, sample_count):
                        break
                    sample_offsets.append(cur_off)
                    cur_off += sizes[si]
                    si += 1
            if si >= min(30, sample_count):
                break

        # First-30-frames slice type sequence
        slice_seq: list[str] = []
        for idx, soff in enumerate(sample_offsets):
            send = soff + sizes[idx]
            pos = soff
            st_lbl = "?"
            while pos + len_size < send:
                f.seek(pos)
                nlen = int.from_bytes(f.read(len_size), "big")
                pos += len_size
                if nlen <= 0 or pos + nlen > send:
                    break
                nal_hdr = f.read(1)[0]
                ntype = nal_hdr & 0x1F
                if ntype in (1, 5):
                    rbsp = strip_emulation_prevention(f.read(min(nlen - 1, 16)))
                    br = BitReader(rbsp)
                    _first_mb = br.ue()
                    stype = br.ue() % 5
                    st_lbl = ("IDR" if ntype == 5 else SLICE_NAMES.get(stype, "?"))
                    break
                pos += nlen
            slice_seq.append(st_lbl)

    total_vbytes = sum(sizes)
    avg_mbps = (total_vbytes * 8.0 / dur_s / 1e6) if dur_s > 0 else 0.0
    win = max(1, int(round(fps)))
    if len(sizes) >= win:
        peak_win = max(sum(sizes[i : i + win]) for i in range(len(sizes) - win + 1))
        peak_mbps = (peak_win * 8.0 / (win / fps)) / 1e6
    else:
        peak_mbps = avg_mbps

    xml_path = mp4_path.with_name(f"{mp4_path.stem}M01.XML")
    return {
        "file": mp4_path.name,
        "file_bytes": fsize,
        "duration_s": round(dur_s, 3),
        "frame_count": sample_count,
        "fps": round(fps, 3),
        "video_avg_mbps": round(avg_mbps, 2),
        "video_1s_peak_mbps": round(peak_mbps, 2),
        "frame_kib_min": round(min(sizes) / 1024, 1) if sizes else 0,
        "frame_kib_avg": round((total_vbytes / len(sizes)) / 1024, 1) if sizes else 0,
        "frame_kib_max": round(max(sizes) / 1024, 1) if sizes else 0,
        "stss_present": stss_present,
        "sync_sample_count": len(sync_samples),
        "idr_interval_frames": sorted(set(idr_intervals)) if idr_intervals else ([1] if len(sync_samples) == sample_count else []),
        "ctts_present": ctts_present,
        "sps": sps_info,
        "first_30_slices": " ".join(slice_seq),
        "xml_sidecar": parse_xml_sidecar(xml_path),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target_dir", type=Path)
    ap.add_argument("--output", type=Path, default=None)
    args = ap.parse_args()

    results = [analyze_mp4(p) for p in sorted(args.target_dir.glob("*.MP4"))]
    out_text = json.dumps(results, indent=2)
    if args.output:
        args.output.write_text(out_text + "\n", encoding="utf-8")
    print(out_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
