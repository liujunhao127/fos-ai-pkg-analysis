from __future__ import annotations

import struct
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def main() -> None:
    ROOT.mkdir(exist_ok=True)
    write_pcap(
        ROOT / "bgp_notification.pcap",
        [
            (1.0, tcp_packet("10.0.0.1", "10.0.0.2", 179, 50000, 1, 1, 0x18, bgp_message(3, b"\x04\x00"))),
        ],
    )
    write_pcap(
        ROOT / "bgp_hold_timer_gap.pcap",
        [
            (1.0, tcp_packet("10.0.0.1", "10.0.0.2", 179, 50000, 1, 1, 0x18, bgp_message(1, b"\x04\xfd\xe8\x00\x09\x01\x01\x01\x01\x00"))),
            (20.0, tcp_packet("10.0.0.1", "10.0.0.2", 179, 50000, 30, 1, 0x18, bgp_message(4, b""))),
        ],
    )
    write_pcap(
        ROOT / "tcp_rst.pcap",
        [
            (1.0, tcp_packet("192.0.2.1", "192.0.2.2", 12345, 80, 10, 0, 0x04, b"")),
        ],
    )
    print(f"sample pcaps written to {ROOT}")


def write_pcap(path: Path, records: list[tuple[float, bytes]]) -> None:
    data = bytearray()
    data.extend(b"\xd4\xc3\xb2\xa1")
    data.extend(struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
    for timestamp, frame in records:
        seconds = int(timestamp)
        micros = int((timestamp - seconds) * 1_000_000)
        data.extend(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
        data.extend(frame)
    path.write_bytes(bytes(data))


def tcp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    src = bytes(int(part) for part in src_ip.split("."))
    dst = bytes(int(part) for part in dst_ip.split("."))
    ip_total_len = 20 + 20 + len(payload)
    ipv4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total_len, 1, 0, 64, 6, 0, src, dst)
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 8192, 0, 0)
    return ethernet + ipv4 + tcp + payload


def bgp_message(message_type: int, body: bytes) -> bytes:
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), message_type) + body


if __name__ == "__main__":
    main()
