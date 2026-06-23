from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from pcap_analyzer.analyzer import analyze_files


class AnalyzerTests(unittest.TestCase):
    def test_detects_bgp_notification(self) -> None:
        bgp_notification = bgp_message(3, b"\x04\x00")
        capture = pcap_bytes(
            [
                (1.0, tcp_packet("10.0.0.1", "10.0.0.2", 179, 50000, 1, 1, 0x18, bgp_notification)),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bgp-notification.pcap"
            path.write_bytes(capture)
            report = analyze_files([str(path)], "bgp")

        titles = {finding.title for finding in report.findings}
        self.assertIn("BGP NOTIFICATION 断开会话", titles)
        self.assertEqual(report.protocol_counts["bgp"], 1)

    def test_detects_bgp_hold_timer_gap(self) -> None:
        bgp_open = bgp_message(1, b"\x04\xfd\xe8\x00\x09\x01\x01\x01\x01\x00")
        keepalive = bgp_message(4, b"")
        capture = pcap_bytes(
            [
                (1.0, tcp_packet("10.0.0.1", "10.0.0.2", 179, 50000, 1, 1, 0x18, bgp_open)),
                (20.0, tcp_packet("10.0.0.1", "10.0.0.2", 179, 50000, 30, 1, 0x18, keepalive)),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bgp-gap.pcap"
            path.write_bytes(capture)
            report = analyze_files([str(path)], "bgp")

        titles = {finding.title for finding in report.findings}
        self.assertIn("BGP Hold Timer 可能超时", titles)
        self.assertIn("BGP 抓包只看到单向流量", titles)

    def test_detects_tcp_rst(self) -> None:
        capture = pcap_bytes(
            [
                (1.0, tcp_packet("192.0.2.1", "192.0.2.2", 12345, 80, 10, 0, 0x04, b"")),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rst.pcap"
            path.write_bytes(capture)
            report = analyze_files([str(path)], None)

        self.assertTrue(any(finding.title == "TCP RST 复位连接" for finding in report.findings))


def pcap_bytes(records: list[tuple[float, bytes]]) -> bytes:
    data = bytearray()
    data.extend(b"\xd4\xc3\xb2\xa1")
    data.extend(struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
    for timestamp, frame in records:
        seconds = int(timestamp)
        micros = int((timestamp - seconds) * 1_000_000)
        data.extend(struct.pack("<IIII", seconds, micros, len(frame), len(frame)))
        data.extend(frame)
    return bytes(data)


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
    unittest.main()
