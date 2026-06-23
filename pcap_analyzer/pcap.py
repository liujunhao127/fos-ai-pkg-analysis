from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterator

from .models import ParsedPacket
from .protocols import parse_frame

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}

PCAPNG_SECTION = b"\x0a\x0d\x0d\x0a"


class PcapError(ValueError):
    pass


def read_capture(path: str | Path, start_index: int = 1) -> list[ParsedPacket]:
    data = Path(path).read_bytes()
    if len(data) < 4:
        raise PcapError(f"{path}: file is too small")
    if data[:4] in PCAP_MAGIC:
        return list(_read_pcap(data, start_index))
    if data[:4] == PCAPNG_SECTION:
        return list(_read_pcapng(data, start_index))
    raise PcapError(f"{path}: unsupported capture format")


def _read_pcap(data: bytes, start_index: int) -> Iterator[ParsedPacket]:
    endian, divisor = PCAP_MAGIC[data[:4]]
    if len(data) < 24:
        raise PcapError("truncated pcap global header")
    link_type = struct.unpack_from(endian + "I", data, 20)[0]
    offset = 24
    index = start_index
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        frame = data[offset : offset + incl_len]
        if len(frame) < incl_len:
            raise PcapError(f"truncated packet record at packet {index}")
        yield parse_frame(index, ts_sec + ts_frac / divisor, link_type, frame, orig_len)
        offset += incl_len
        index += 1


def _read_pcapng(data: bytes, start_index: int) -> Iterator[ParsedPacket]:
    if len(data) < 28:
        raise PcapError("truncated pcapng section header")
    bom = data[8:12]
    if bom == b"\x4d\x3c\x2b\x1a":
        endian = "<"
    elif bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    else:
        raise PcapError("invalid pcapng byte-order magic")

    interfaces: dict[int, int] = {}
    offset = 0
    index = start_index
    while offset + 12 <= len(data):
        block_type, block_len = struct.unpack_from(endian + "II", data, offset)
        if block_len < 12 or offset + block_len > len(data):
            raise PcapError(f"invalid pcapng block at byte {offset}")
        body = data[offset + 8 : offset + block_len - 4]
        if block_type == 1 and len(body) >= 8:
            link_type = struct.unpack_from(endian + "H", body, 0)[0]
            interfaces[len(interfaces)] = link_type
        elif block_type == 6 and len(body) >= 20:
            iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from(endian + "IIIII", body, 0)
            link_type = interfaces.get(iface_id, 1)
            timestamp = ((ts_hi << 32) | ts_lo) / 1_000_000
            frame = body[20 : 20 + cap_len]
            yield parse_frame(index, timestamp, link_type, frame, orig_len)
            index += 1
        offset += block_len
