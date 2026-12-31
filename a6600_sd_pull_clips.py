#!/usr/bin/env python3
"""Strictly read-only USB Mass Storage (BOT) SD card clip puller for Sony ILCE-6600.

Communicates directly with 054C:0D0E bound to WinUSB via pyusb + libusb_package.
Allowed USB/SCSI commands ONLY:
  - USB class GET_MAX_LUN (0xA1 / 0xFE)
  - TEST UNIT READY (0x00)
  - REQUEST SENSE (0x03)
  - INQUIRY (0x12)
  - READ CAPACITY(10) (0x25)
  - READ(10) (0x28)

NEVER issues WRITE, MODE SELECT, FORMAT, or any vendor command.
Supports MBR / GPT / superfloppy layouts and both exFAT (contiguous & FAT-chained)
and FAT32 (8.3 + LFN) read-only filesystem parsing.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol

SONY_VID = 0x054C
A6600_MSC_PID = 0x0D0E
READ_MAX_SECTORS = 128  # 64 KiB per READ(10) on 512-byte sectors


class BlockReader(Protocol):
    sector_size: int
    total_sectors: int

    def read_sectors(self, lba: int, count: int) -> bytes: ...


class UsbMscReadOnly:
    """Strict read-only USB Mass Storage Bulk-Only Transport client."""

    def __init__(self, vid: int = SONY_VID, pid: int = A6600_MSC_PID) -> None:
        import libusb_package
        import usb.backend.libusb1 as libusb1
        import usb.core
        import usb.util

        self._usb_core = usb.core
        self._usb_util = usb.util
        backend = libusb1.get_backend(find_library=libusb_package.find_library)
        if backend is None:
            raise RuntimeError("libusb1 backend unavailable")
        dev = usb.core.find(idVendor=vid, idProduct=pid, backend=backend)
        if dev is None:
            raise RuntimeError(f"USB MSC device {vid:04x}:{pid:04x} not found")
        self.dev = dev
        self._tag = 1
        self._claimed = False
        try:
            dev.set_configuration()
        except Exception:
            pass
        cfg = dev.get_active_configuration()
        intf = cfg[(0, 0)]
        self.intf_num = intf.bInterfaceNumber
        self.ep_in = None
        self.ep_out = None
        for ep in intf:
            addr = ep.bEndpointAddress
            if (ep.bmAttributes & 0x03) == 2:  # Bulk
                if addr & 0x80:
                    self.ep_in = addr
                else:
                    self.ep_out = addr
        if self.ep_in is None or self.ep_out is None:
            raise RuntimeError("Could not locate Bulk IN/OUT endpoints")
        try:
            usb.util.claim_interface(dev, self.intf_num)
            self._claimed = True
        except Exception:
            pass

    def close(self) -> None:
        if self._claimed:
            try:
                self._usb_util.release_interface(self.dev, self.intf_num)
            except Exception:
                pass
            self._claimed = False
        try:
            self._usb_util.dispose_resources(self.dev)
        except Exception:
            pass

    def get_max_lun(self) -> int:
        try:
            data = self.dev.ctrl_transfer(0xA1, 0xFE, 0, self.intf_num, 1, timeout=2000)
            if data and len(data) == 1:
                return min(int(data[0]), 7)
        except Exception:
            pass
        return 0

    def _bot_xfer(self, lun: int, cdb: bytes, data_in_len: int, timeout_ms: int = 10000) -> tuple[int, bytes]:
        opcode = cdb[0]
        if opcode not in (0x00, 0x03, 0x12, 0x25, 0x28):
            raise RuntimeError(f"SAFETY: refused disallowed SCSI opcode {opcode:#04x}")
        tag = self._tag
        self._tag = (self._tag + 1) & 0xFFFFFFFF
        if self._tag == 0:
            self._tag = 1
        flags = 0x80 if data_in_len > 0 else 0x00
        cbw = struct.pack(
            "<4sIIBBB16s",
            b"USBC",
            tag,
            data_in_len,
            flags,
            lun & 0x0F,
            len(cdb),
            cdb.ljust(16, b"\x00"),
        )
        self.dev.write(self.ep_out, cbw, timeout=timeout_ms)
        buf = bytearray()
        stalled = False
        if data_in_len > 0:
            while len(buf) < data_in_len:
                try:
                    chunk = self.dev.read(self.ep_in, data_in_len - len(buf), timeout=timeout_ms)
                except self._usb_core.USBError:
                    stalled = True
                    try:
                        self.dev.clear_halt(self.ep_in)
                    except Exception:
                        pass
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                if len(chunk) < (data_in_len - len(buf) + len(chunk)) and (len(chunk) % 512) != 0:
                    break
        csw = bytes(self.dev.read(self.ep_in, 13, timeout=timeout_ms))
        if len(csw) != 13:
            raise RuntimeError(f"Short CSW ({len(csw)} B)")
        sig, rtag, _res, status = struct.unpack("<4sIIB", csw)
        if sig != b"USBS" or rtag != tag:
            raise RuntimeError(f"Bad CSW sig={sig!r} rtag={rtag} expected={tag}")
        if stalled and status == 0:
            raise RuntimeError("Bulk IN stall with CSW status=0")
        return status, bytes(buf)

    def request_sense(self, lun: int) -> tuple[int, int, int]:
        st, data = self._bot_xfer(lun, struct.pack(">BBHBB", 0x03, 0, 0, 18, 0), 18)
        if st != 0 or len(data) < 14:
            return (0xFF, 0xFF, 0xFF)
        return (data[2] & 0x0F, data[12], data[13])

    def _exec_with_ua(self, lun: int, cdb: bytes, data_in_len: int) -> bytes:
        for attempt in range(3):
            st, data = self._bot_xfer(lun, cdb, data_in_len)
            if st == 0:
                return data
            sk, asc, ascq = self.request_sense(lun)
            if sk == 0x06 and attempt < 2:  # Unit Attention (e.g. medium changed)
                continue
            if sk == 0x02 and asc == 0x04 and attempt < 2:  # Not Ready, becoming ready
                time.sleep(0.5)
                continue
            raise RuntimeError(
                f"SCSI cmd {cdb[0]:#04x} LUN {lun} failed: status={st} sense=({sk:#x},{asc:#x},{ascq:#x})"
            )
        raise RuntimeError(f"SCSI cmd {cdb[0]:#04x} LUN {lun} failed after retries")

    def inquiry(self, lun: int) -> str:
        data = self._exec_with_ua(lun, struct.pack(">BBBBBB", 0x12, 0, 0, 0, 36, 0), 36)
        vendor = data[8:16].decode("ascii", "replace").strip()
        product = data[16:32].decode("ascii", "replace").strip()
        return f"{vendor} {product}".strip()

    def test_unit_ready(self, lun: int) -> tuple[bool, tuple[int, int, int]]:
        for _ in range(3):
            st, _ = self._bot_xfer(lun, bytes(6), 0)
            if st == 0:
                return True, (0, 0, 0)
            sense = self.request_sense(lun)
            if sense[0] == 0x06:
                continue
            return False, sense
        return False, (0x06, 0, 0)

    def read_capacity(self, lun: int) -> tuple[int, int]:
        data = self._exec_with_ua(lun, struct.pack(">B9x", 0x25), 8)
        last_lba, blk_sz = struct.unpack(">II", data)
        return last_lba + 1, blk_sz

    def read_blocks(self, lun: int, lba: int, count: int, blk_sz: int) -> bytes:
        out = bytearray()
        cur = lba
        rem = count
        while rem > 0:
            n = min(rem, READ_MAX_SECTORS)
            cdb = struct.pack(">BBIBHB", 0x28, 0, cur, 0, n, 0)
            chunk = self._exec_with_ua(lun, cdb, n * blk_sz)
            if len(chunk) != n * blk_sz:
                raise RuntimeError(f"Short READ(10): got {len(chunk)} B expected {n * blk_sz} B")
            out.extend(chunk)
            cur += n
            rem -= n
        return bytes(out)


class LunReader:
    def __init__(self, msc: UsbMscReadOnly, lun: int, total_sectors: int, sector_size: int) -> None:
        self.msc = msc
        self.lun = lun
        self.total_sectors = total_sectors
        self.sector_size = sector_size

    def read_sectors(self, lba: int, count: int) -> bytes:
        return self.msc.read_blocks(self.lun, lba, count, self.sector_size)


class MemoryBlockReader:
    def __init__(self, data: bytes, sector_size: int = 512) -> None:
        self.data = data
        self.sector_size = sector_size
        self.total_sectors = len(data) // sector_size

    def read_sectors(self, lba: int, count: int) -> bytes:
        s = lba * self.sector_size
        e = s + count * self.sector_size
        if e > len(self.data):
            raise RuntimeError(f"Out of bounds read lba={lba} count={count}")
        return self.data[s:e]


@dataclass
class FsEntry:
    name: str
    is_dir: bool
    size: int
    first_cluster: int
    timestamp: int
    no_fat_chain: bool = False


class ExFatFS:
    def __init__(self, dev: BlockReader, part_lba: int) -> None:
        self.dev = dev
        self.part_lba = part_lba
        vbr = dev.read_sectors(part_lba, 1)
        if vbr[3:11] != b"EXFAT   ":
            raise ValueError("Not an exFAT volume")
        self.bps_shift = vbr[108]
        self.spc_shift = vbr[109]
        self.sector_size = 1 << self.bps_shift
        if self.sector_size != dev.sector_size:
            raise ValueError(f"exFAT sector size {self.sector_size} != device {dev.sector_size}")
        self.spc = 1 << self.spc_shift
        self.cluster_size = self.sector_size * self.spc
        self.fat_offset = struct.unpack_from("<I", vbr, 80)[0]
        self.fat_length = struct.unpack_from("<I", vbr, 84)[0]
        self.heap_offset = struct.unpack_from("<I", vbr, 88)[0]
        self.cluster_count = struct.unpack_from("<I", vbr, 92)[0]
        self.root_cluster = struct.unpack_from("<I", vbr, 96)[0]
        self._fat_cache: dict[int, bytes] = {}
        self.fs_type = "exFAT"

    def _cluster_lba(self, cluster: int) -> int:
        return self.part_lba + self.heap_offset + (cluster - 2) * self.spc

    def _next_cluster(self, cluster: int) -> int:
        byte_off = cluster * 4
        sec_idx = byte_off // self.sector_size
        in_sec = byte_off % self.sector_size
        if sec_idx not in self._fat_cache:
            # Read 16 FAT sectors at a time for speed
            chunk_sec = min(16, max(1, self.fat_length - sec_idx))
            raw = self.dev.read_sectors(self.part_lba + self.fat_offset + sec_idx, chunk_sec)
            for i in range(chunk_sec):
                self._fat_cache[sec_idx + i] = raw[i * self.sector_size : (i + 1) * self.sector_size]
        return struct.unpack_from("<I", self._fat_cache[sec_idx], in_sec)[0]

    def _cluster_chain(self, first: int, max_clusters: int, no_fat_chain: bool) -> list[int]:
        if no_fat_chain:
            return list(range(first, first + max_clusters))
        chain: list[int] = []
        cur = first
        seen: set[int] = set()
        while 2 <= cur < 0xFFFFFFF7 and len(chain) < max_clusters:
            if cur in seen:
                break
            seen.add(cur)
            chain.append(cur)
            cur = self._next_cluster(cur)
        return chain

    def read_stream_to_bytes(self, entry: FsEntry) -> bytes:
        if entry.size == 0:
            return b""
        n_clus = (entry.size + self.cluster_size - 1) // self.cluster_size
        chain = self._cluster_chain(entry.first_cluster, n_clus, entry.no_fat_chain)
        out = bytearray()
        for cl in chain:
            out.extend(self.dev.read_sectors(self._cluster_lba(cl), self.spc))
        return bytes(out[: entry.size])

    def download_entry(self, entry: FsEntry, out_path: Path, progress_cb: Callable[[int, int], None] | None = None) -> str:
        n_clus = (entry.size + self.cluster_size - 1) // self.cluster_size
        chain = self._cluster_chain(entry.first_cluster, n_clus, entry.no_fat_chain)
        h = hashlib.sha256()
        written = 0
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("wb") as f:
            i = 0
            while i < len(chain) and written < entry.size:
                # Coalesce contiguous clusters into one bounded read
                start_cl = chain[i]
                run = 1
                while (
                    i + run < len(chain)
                    and chain[i + run] == start_cl + run
                    and (run * self.spc) < READ_MAX_SECTORS
                ):
                    run += 1
                raw = self.dev.read_sectors(self._cluster_lba(start_cl), run * self.spc)
                take = min(len(raw), entry.size - written)
                chunk = raw[:take]
                f.write(chunk)
                h.update(chunk)
                written += take
                i += run
                if progress_cb:
                    progress_cb(written, entry.size)
        return h.hexdigest()

    def list_dir(self, first_cluster: int, no_fat_chain: bool = False) -> list[FsEntry]:
        entries: list[FsEntry] = []
        raw_parts: list[bytes] = []
        # Walk up to 256 clusters for a directory
        cur = first_cluster
        seen: set[int] = set()
        for _ in range(256):
            if cur < 2 or cur >= 0xFFFFFFF7 or cur in seen:
                break
            seen.add(cur)
            raw_parts.append(self.dev.read_sectors(self._cluster_lba(cur), self.spc))
            if no_fat_chain:
                break
            nxt = self._next_cluster(cur)
            if nxt >= 0xFFFFFFF7:
                break
            cur = nxt
        raw = b"".join(raw_parts)
        pos = 0
        while pos + 32 <= len(raw):
            etype = raw[pos]
            if etype == 0x00:
                break
            if etype == 0x85:
                sec_cnt = raw[pos + 1]
                attr = struct.unpack_from("<H", raw, pos + 4)[0]
                mtime = struct.unpack_from("<I", raw, pos + 12)[0]
                if pos + (1 + sec_cnt) * 32 > len(raw):
                    break
                stream = raw[pos + 32 : pos + 64]
                if stream[0] == 0xC0:
                    gflags = stream[1]
                    name_len = stream[3]
                    first_cl = struct.unpack_from("<I", stream, 20)[0]
                    data_len = struct.unpack_from("<Q", stream, 24)[0]
                    name_bytes = bytearray()
                    for k in range(2, 1 + sec_cnt):
                        ne = raw[pos + k * 32 : pos + (k + 1) * 32]
                        if ne[0] == 0xC1:
                            name_bytes.extend(ne[2:32])
                    name = name_bytes[: name_len * 2].decode("utf-16le", "replace")
                    entries.append(
                        FsEntry(
                            name=name,
                            is_dir=bool(attr & 0x10),
                            size=data_len,
                            first_cluster=first_cl,
                            timestamp=mtime,
                            no_fat_chain=bool(gflags & 0x02),
                        )
                    )
                pos += (1 + sec_cnt) * 32
            else:
                pos += 32
        return entries

    def find_dir(self, path_parts: list[str]) -> FsEntry | None:
        cur_cl = self.root_cluster
        cur_nfc = False
        cur_entry: FsEntry | None = None
        for part in path_parts:
            target = part.upper()
            hit = next((e for e in self.list_dir(cur_cl, cur_nfc) if e.is_dir and e.name.upper() == target), None)
            if hit is None:
                return None
            cur_cl = hit.first_cluster
            cur_nfc = hit.no_fat_chain
            cur_entry = hit
        return cur_entry


class Fat32FS:
    def __init__(self, dev: BlockReader, part_lba: int) -> None:
        self.dev = dev
        self.part_lba = part_lba
        bpb = dev.read_sectors(part_lba, 1)
        if bpb[82:90] != b"FAT32   ":
            raise ValueError("Not a FAT32 volume")
        self.sector_size = struct.unpack_from("<H", bpb, 11)[0]
        self.spc = bpb[13]
        self.rsvd = struct.unpack_from("<H", bpb, 14)[0]
        self.num_fats = bpb[16]
        self.fat_sz = struct.unpack_from("<I", bpb, 36)[0]
        self.root_cluster = struct.unpack_from("<I", bpb, 44)[0]
        self.cluster_size = self.sector_size * self.spc
        self.fat_lba = self.part_lba + self.rsvd
        self.data_lba = self.fat_lba + self.num_fats * self.fat_sz
        self._fat_cache: dict[int, bytes] = {}
        self.fs_type = "FAT32"

    def _cluster_lba(self, cluster: int) -> int:
        return self.data_lba + (cluster - 2) * self.spc

    def _next_cluster(self, cluster: int) -> int:
        byte_off = cluster * 4
        sec_idx = byte_off // self.sector_size
        in_sec = byte_off % self.sector_size
        if sec_idx not in self._fat_cache:
            chunk_sec = min(16, max(1, self.fat_sz - sec_idx))
            raw = self.dev.read_sectors(self.fat_lba + sec_idx, chunk_sec)
            for i in range(chunk_sec):
                self._fat_cache[sec_idx + i] = raw[i * self.sector_size : (i + 1) * self.sector_size]
        return struct.unpack_from("<I", self._fat_cache[sec_idx], in_sec)[0] & 0x0FFFFFFF

    def _cluster_chain(self, first: int, max_clusters: int = 1000000) -> list[int]:
        chain: list[int] = []
        cur = first & 0x0FFFFFFF
        seen: set[int] = set()
        while 2 <= cur < 0x0FFFFFF8 and len(chain) < max_clusters:
            if cur in seen:
                break
            seen.add(cur)
            chain.append(cur)
            cur = self._next_cluster(cur)
        return chain

    def list_dir(self, first_cluster: int, _no_fat_chain: bool = False) -> list[FsEntry]:
        entries: list[FsEntry] = []
        chain = self._cluster_chain(first_cluster, max_clusters=256)
        raw = b"".join(self.dev.read_sectors(self._cluster_lba(c), self.spc) for c in chain)
        lfn_parts: list[tuple[int, bytes]] = []
        for pos in range(0, len(raw), 32):
            e = raw[pos : pos + 32]
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfn_parts.clear()
                continue
            attr = e[11]
            if attr == 0x0F:  # LFN entry
                seq = e[0] & 0x1F
                txt = e[1:11] + e[14:26] + e[28:32]
                lfn_parts.append((seq, txt))
                continue
            if attr & 0x08:  # volume label
                lfn_parts.clear()
                continue
            if lfn_parts:
                lfn_parts.sort(key=lambda x: x[0])
                name_b = b"".join(x[1] for x in lfn_parts)
                name = name_b.decode("utf-16le", "replace").split("\x00", 1)[0]
                lfn_parts.clear()
            else:
                base = e[0:8].decode("ascii", "replace").rstrip(" ")
                ext = e[8:11].decode("ascii", "replace").rstrip(" ")
                name = f"{base}.{ext}" if ext else base
            cl_hi = struct.unpack_from("<H", e, 20)[0]
            cl_lo = struct.unpack_from("<H", e, 26)[0]
            size = struct.unpack_from("<I", e, 28)[0]
            wtime = struct.unpack_from("<H", e, 22)[0]
            wdate = struct.unpack_from("<H", e, 24)[0]
            ts = (wdate << 16) | wtime
            entries.append(FsEntry(name=name, is_dir=bool(attr & 0x10), size=size, first_cluster=(cl_hi << 16) | cl_lo, timestamp=ts))
        return entries

    def find_dir(self, path_parts: list[str]) -> FsEntry | None:
        cur_cl = self.root_cluster
        cur_entry: FsEntry | None = None
        for part in path_parts:
            target = part.upper()
            hit = next((e for e in self.list_dir(cur_cl) if e.is_dir and e.name.upper() == target), None)
            if hit is None:
                return None
            cur_cl = hit.first_cluster
            cur_entry = hit
        return cur_entry

    def download_entry(self, entry: FsEntry, out_path: Path, progress_cb: Callable[[int, int], None] | None = None) -> str:
        n_clus = (entry.size + self.cluster_size - 1) // self.cluster_size if entry.size else 0
        chain = self._cluster_chain(entry.first_cluster, max_clusters=n_clus)
        h = hashlib.sha256()
        written = 0
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("wb") as f:
            i = 0
            while i < len(chain) and written < entry.size:
                start_cl = chain[i]
                run = 1
                while (
                    i + run < len(chain)
                    and chain[i + run] == start_cl + run
                    and (run * self.spc) < READ_MAX_SECTORS
                ):
                    run += 1
                raw = self.dev.read_sectors(self._cluster_lba(start_cl), run * self.spc)
                take = min(len(raw), entry.size - written)
                chunk = raw[:take]
                f.write(chunk)
                h.update(chunk)
                written += take
                i += run
                if progress_cb:
                    progress_cb(written, entry.size)
        return h.hexdigest()


def mount_fs(dev: BlockReader) -> ExFatFS | Fat32FS:
    sec0 = dev.read_sectors(0, 1)
    # Try superfloppy at LBA 0 first
    if sec0[3:11] == b"EXFAT   ":
        return ExFatFS(dev, 0)
    if sec0[82:90] == b"FAT32   ":
        return Fat32FS(dev, 0)
    if sec0[510:512] == b"\x55\xaa":
        candidates: list[int] = []
        for i in range(4):
            off = 446 + i * 16
            ptype = sec0[off + 4]
            lba = struct.unpack_from("<I", sec0, off + 8)[0]
            nsec = struct.unpack_from("<I", sec0, off + 12)[0]
            if ptype == 0xEE and lba == 1:  # GPT protective MBR
                hdr = dev.read_sectors(1, 1)
                if hdr[0:8] == b"EFI PART":
                    part_lba = struct.unpack_from("<Q", hdr, 72)[0]
                    num_parts = struct.unpack_from("<I", hdr, 80)[0]
                    ent_sz = struct.unpack_from("<I", hdr, 84)[0]
                    pt_sec = (num_parts * ent_sz + dev.sector_size - 1) // dev.sector_size
                    pt = dev.read_sectors(part_lba, min(pt_sec, 32))
                    for p in range(min(num_parts, (len(pt) // ent_sz))):
                        po = p * ent_sz
                        first = struct.unpack_from("<Q", pt, po + 32)[0]
                        if first > 0:
                            candidates.append(first)
            elif ptype != 0 and nsec > 0 and lba > 0:
                candidates.append(lba)
        for lba in candidates:
            vbr = dev.read_sectors(lba, 1)
            if vbr[3:11] == b"EXFAT   ":
                return ExFatFS(dev, lba)
            if vbr[82:90] == b"FAT32   ":
                return Fat32FS(dev, lba)
    raise RuntimeError("No supported exFAT/FAT32 volume found on device")


def run_self_test() -> None:
    """Build synthetic in-memory exFAT (contiguous + FAT-chained) and FAT32 images & verify."""
    # --- Synthetic exFAT ---
    bps = 512
    spc = 1
    fat_off = 24
    fat_len = 4
    heap_off = 28
    img = bytearray(64 * bps)
    # VBR
    img[3:11] = b"EXFAT   "
    struct.pack_into("<I", img, 80, fat_off)
    struct.pack_into("<I", img, 84, fat_len)
    struct.pack_into("<I", img, 88, heap_off)
    struct.pack_into("<I", img, 92, 32)
    struct.pack_into("<I", img, 96, 2)  # root cluster = 2
    img[108] = 9  # 512 B
    img[109] = 0  # 1 sec/cluster

    def fat_set(cl: int, nxt: int) -> None:
        struct.pack_into("<I", img, fat_off * bps + cl * 4, nxt)

    def cl_off(cl: int) -> int:
        return (heap_off + (cl - 2) * spc) * bps

    def put_exfat_dir(base: int, idx: int, name: str, is_dir: bool, first_cl: int, size: int, nfc: bool) -> None:
        o = base + idx * 3 * 32
        img[o] = 0x85
        img[o + 1] = 2
        struct.pack_into("<H", img, o + 4, 0x10 if is_dir else 0x20)
        struct.pack_into("<I", img, o + 12, 0x59001234)
        img[o + 32] = 0xC0
        img[o + 33] = 0x03 if nfc else 0x01
        img[o + 35] = len(name)
        struct.pack_into("<I", img, o + 52, first_cl)
        struct.pack_into("<Q", img, o + 56, size)
        img[o + 64] = 0xC1
        nb = name.encode("utf-16le")
        img[o + 66 : o + 66 + len(nb)] = nb

    # / -> PRIVATE (cl 3) -> M4ROOT (cl 4) -> CLIP (cl 5)
    fat_set(2, 0xFFFFFFFF); fat_set(3, 0xFFFFFFFF); fat_set(4, 0xFFFFFFFF); fat_set(5, 0xFFFFFFFF)
    put_exfat_dir(cl_off(2), 0, "PRIVATE", True, 3, 512, True)
    put_exfat_dir(cl_off(3), 0, "M4ROOT", True, 4, 512, True)
    put_exfat_dir(cl_off(4), 0, "CLIP", True, 5, 512, True)
    # Contiguous file C0001.MP4 across cl 6, 7 (NoFatChain=1)
    payload1 = b"CONTIG_MP4_" * 70
    put_exfat_dir(cl_off(5), 0, "C0001.MP4", False, 6, len(payload1), True)
    img[cl_off(6) : cl_off(6) + len(payload1)] = payload1
    # Fragmented file C0002.MP4 across cl 9 -> cl 8 (NoFatChain=0)
    payload2 = b"FRAG_MP4___" * 70
    put_exfat_dir(cl_off(5), 1, "C0002.MP4", False, 9, len(payload2), False)
    fat_set(9, 8); fat_set(8, 0xFFFFFFFF)
    img[cl_off(9) : cl_off(9) + 512] = payload2[:512]
    img[cl_off(8) : cl_off(8) + len(payload2) - 512] = payload2[512:]

    fs = mount_fs(MemoryBlockReader(bytes(img)))
    assert fs.fs_type == "exFAT"
    clip_dir = fs.find_dir(["PRIVATE", "M4ROOT", "CLIP"])
    assert clip_dir is not None
    ents = {e.name: e for e in fs.list_dir(clip_dir.first_cluster, clip_dir.no_fat_chain)}
    assert fs.read_stream_to_bytes(ents["C0001.MP4"]) == payload1
    assert fs.read_stream_to_bytes(ents["C0002.MP4"]) == payload2
    print("PASS exFAT self-test (contiguous NoFatChain=1 + fragmented FAT-chained)")

    # --- Synthetic FAT32 ---
    img32 = bytearray(64 * bps)
    struct.pack_into("<H", img32, 11, bps)
    img32[13] = 1  # spc
    struct.pack_into("<H", img32, 14, 4)  # rsvd
    img32[16] = 1  # num_fats
    struct.pack_into("<I", img32, 36, 4)  # fat_sz
    struct.pack_into("<I", img32, 44, 2)  # root_cl
    img32[82:90] = b"FAT32   "
    fat32_off = 4 * bps
    data32_off = 8 * bps

    def f32_set(cl: int, nxt: int) -> None:
        struct.pack_into("<I", img32, fat32_off + cl * 4, nxt)

    def c32_off(cl: int) -> int:
        return data32_off + (cl - 2) * bps

    def put_fat32_ent(base: int, idx: int, name83: bytes, attr: int, cl: int, size: int) -> None:
        o = base + idx * 32
        img32[o : o + 11] = name83
        img32[o + 11] = attr
        struct.pack_into("<H", img32, o + 20, (cl >> 16) & 0xFFFF)
        struct.pack_into("<H", img32, o + 26, cl & 0xFFFF)
        struct.pack_into("<I", img32, o + 28, size)

    f32_set(2, 0x0FFFFFFF); f32_set(3, 0x0FFFFFFF); f32_set(4, 0x0FFFFFFF); f32_set(5, 0x0FFFFFFF)
    put_fat32_ent(c32_off(2), 0, b"PRIVATE    ", 0x10, 3, 0)
    put_fat32_ent(c32_off(3), 0, b"M4ROOT     ", 0x10, 4, 0)
    put_fat32_ent(c32_off(4), 0, b"CLIP       ", 0x10, 5, 0)
    p3 = b"FAT32_TEST_" * 60
    put_fat32_ent(c32_off(5), 0, b"C0003   MP4", 0x20, 7, len(p3))
    f32_set(7, 6); f32_set(6, 0x0FFFFFFF)
    img32[c32_off(7) : c32_off(7) + 512] = p3[:512]
    img32[c32_off(6) : c32_off(6) + len(p3) - 512] = p3[512:]

    fs32 = mount_fs(MemoryBlockReader(bytes(img32)))
    assert fs32.fs_type == "FAT32"
    cd32 = fs32.find_dir(["PRIVATE", "M4ROOT", "CLIP"])
    assert cd32 is not None
    e32 = fs32.list_dir(cd32.first_cluster)[0]
    assert e32.name == "C0003.MP4" and e32.size == len(p3)
    chain = fs32._cluster_chain(e32.first_cluster)
    raw32 = b"".join(fs32.dev.read_sectors(fs32._cluster_lba(c), 1) for c in chain)[: e32.size]
    assert raw32 == p3
    print("PASS FAT32 self-test (chained clusters)")


def open_sd_fs() -> tuple[UsbMscReadOnly, int, ExFatFS | Fat32FS]:
    msc = UsbMscReadOnly()
    max_lun = msc.get_max_lun()
    for lun in range(max_lun + 1):
        try:
            inq = msc.inquiry(lun)
        except Exception:
            continue
        ready = False
        for _ in range(25):
            ready, sense = msc.test_unit_ready(lun)
            if ready:
                break
            # Clear transient SCSI UNIT ATTENTION (0x06) or NOT READY becoming ready (0x02) on fresh USB plug-in
            if sense is None or sense[0] not in (0x02, 0x06):
                break
            time.sleep(0.2)
        if not ready:
            continue
        try:
            total, blk_sz = msc.read_capacity(lun)
        except Exception:
            continue
        if total == 0 or blk_sz not in (512, 1024, 2048, 4096):
            continue
        reader = LunReader(msc, lun, total, blk_sz)
        try:
            fs = mount_fs(reader)
            print(f"[sd] LUN {lun}: {inq} | {total * blk_sz / (1024**3):.2f} GiB | {fs.fs_type} @ LBA {fs.part_lba}", file=sys.stderr)
            return msc, lun, fs
        except Exception as exc:
            print(f"[sd] LUN {lun} ({inq}) skipped: {exc}", file=sys.stderr)
    msc.close()
    raise RuntimeError("No readable exFAT/FAT32 SD card LUN found on 054C:0D0E")


def main() -> int:
    ap = argparse.ArgumentParser(description="Strictly read-only USB MSC SD clip puller for Sony ILCE-6600.")
    ap.add_argument("--self-test", action="store_true", help="Offline exFAT/FAT32 parser test (zero USB contact)")
    ap.add_argument("--list", action="store_true", help="List clips in /PRIVATE/M4ROOT/CLIP (read-only)")
    ap.add_argument("--pull-latest", type=int, default=0, metavar="N", help="Download N newest .MP4 clips + XML sidecars")
    ap.add_argument("--pull-gyrolog", action="store_true", help="Also list/download all files in /GYROLOG (read-only)")
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--max-total-mb", type=float, default=1200.0)
    args = ap.parse_args()

    if args.self_test:
        run_self_test()
        return 0

    msc, _lun, fs = open_sd_fs()
    try:
        if args.pull_gyrolog:
            gdir = fs.find_dir(["GYROLOG"])
            if gdir is None:
                print("GYROLOG_DIR_NOT_FOUND")
            else:
                gentries = sorted(
                    [e for e in fs.list_dir(gdir.first_cluster, gdir.no_fat_chain) if not e.is_dir],
                    key=lambda e: e.name.upper(),
                )
                print(f"GYROLOG count: {len(gentries)}")
                if args.out_dir is not None:
                    args.out_dir.mkdir(parents=True, exist_ok=True)
                for ge in gentries:
                    if args.out_dir is not None:
                        gsha = fs.download_entry(ge, args.out_dir / ge.name)
                        print(f"PULL_GYROLOG_OK {ge.name} {ge.size} B sha256={gsha}")
                    else:
                        print(f"  /GYROLOG/{ge.name:16s}  {ge.size:8d} B  ts={ge.timestamp:#010x}")

        clip_dir = fs.find_dir(["PRIVATE", "M4ROOT", "CLIP"])
        if clip_dir is None:
            raise RuntimeError("/PRIVATE/M4ROOT/CLIP not found on SD card")
        entries = fs.list_dir(clip_dir.first_cluster, clip_dir.no_fat_chain)
        mp4s = sorted([e for e in entries if not e.is_dir and e.name.upper().endswith(".MP4")],
                      key=lambda e: (e.timestamp, e.name.upper()))
        xmls = {e.name.upper(): e for e in entries if not e.is_dir and e.name.upper().endswith(".XML")}

        if args.list or args.pull_latest <= 0:
            print(f"Filesystem: {fs.fs_type} | MP4 count: {len(mp4s)} | XML count: {len(xmls)}")
            for e in mp4s:
                stem = e.name.rsplit(".", 1)[0].upper()
                has_xml = f"{stem}M01.XML" in xmls
                print(f"  {e.name:16s}  {e.size / (1024**2):8.2f} MiB  ts={e.timestamp:#010x}  nfc={int(e.no_fat_chain)}  xml={has_xml}")
            return 0

        if args.out_dir is None:
            raise ValueError("--out-dir is required with --pull-latest")
        selected = mp4s[-args.pull_latest :]
        total_bytes = sum(e.size for e in selected)
        if total_bytes > args.max_total_mb * 1024 * 1024:
            raise RuntimeError(
                f"Selected {len(selected)} clips total {total_bytes / (1024**2):.2f} MiB > cap {args.max_total_mb:.1f} MiB"
            )
        args.out_dir.mkdir(parents=True, exist_ok=True)
        for e in selected:
            dst = args.out_dir / e.name
            t0 = time.monotonic()
            last_pct = [-1]

            def prog(done: int, tot: int) -> None:
                pct = int(done * 100 // max(tot, 1))
                if pct >= last_pct[0] + 25 or done == tot:
                    last_pct[0] = pct
                    print(f"  [{e.name}] {pct:3d}% ({done / (1024**2):.1f}/{tot / (1024**2):.1f} MiB)", flush=True)

            sha = fs.download_entry(e, dst, progress_cb=prog)
            dt = max(time.monotonic() - t0, 1e-3)
            print(f"PULL_OK {e.name} {e.size} B {dt:.2f}s ({(e.size / (1024**2)) / dt:.1f} MiB/s) sha256={sha}")
            stem = e.name.rsplit(".", 1)[0].upper()
            xent = xmls.get(f"{stem}M01.XML")
            if xent is not None:
                xsha = fs.download_entry(xent, args.out_dir / xent.name)
                print(f"PULL_OK {xent.name} {xent.size} B sha256={xsha}")
        return 0
    finally:
        msc.close()


if __name__ == "__main__":
    raise SystemExit(main())
