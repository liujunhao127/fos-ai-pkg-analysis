from __future__ import annotations

import ipaddress
import struct
from typing import Any

from .models import ParsedPacket

ETHERNET = 1
RAW_IP = 101

IP_PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}
TCP_FLAGS = {
    0x01: "FIN",
    0x02: "SYN",
    0x04: "RST",
    0x08: "PSH",
    0x10: "ACK",
    0x20: "URG",
    0x40: "ECE",
    0x80: "CWR",
}
BGP_TYPES = {1: "open", 2: "update", 3: "notification", 4: "keepalive", 5: "route-refresh"}
NOTIFICATION_CODES = {
    1: "Message Header Error",
    2: "OPEN Message Error",
    3: "UPDATE Message Error",
    4: "Hold Timer Expired",
    5: "Finite State Machine Error",
    6: "Cease",
    7: "Route Refresh Message Error",
}


def parse_frame(index: int, timestamp: float, link_type: int, frame: bytes, original_len: int) -> ParsedPacket:
    packet = ParsedPacket(index, timestamp, len(frame), original_len, link_type)
    try:
        if link_type == ETHERNET:
            _parse_ethernet(packet, frame)
        elif link_type == RAW_IP:
            _parse_ip(packet, frame)
        else:
            packet.malformed.append(f"unsupported link type {link_type}")
    except (IndexError, struct.error, ValueError) as exc:
        packet.malformed.append(f"parse error: {exc}")
    return packet


def _parse_ethernet(packet: ParsedPacket, frame: bytes) -> None:
    if len(frame) < 14:
        packet.malformed.append("truncated ethernet header")
        return
    eth_type = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    while eth_type in (0x8100, 0x88A8) and len(frame) >= offset + 4:
        eth_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
    packet.layers["ethernet"] = {
        "src": _mac(frame[6:12]),
        "dst": _mac(frame[0:6]),
        "type": eth_type,
    }
    if eth_type == 0x0800:
        _parse_ipv4(packet, frame[offset:])
    elif eth_type == 0x86DD:
        _parse_ipv6(packet, frame[offset:])


def _parse_ip(packet: ParsedPacket, payload: bytes) -> None:
    version = payload[0] >> 4 if payload else 0
    if version == 4:
        _parse_ipv4(packet, payload)
    elif version == 6:
        _parse_ipv6(packet, payload)
    else:
        packet.malformed.append("unknown raw IP version")


def _parse_ipv4(packet: ParsedPacket, data: bytes) -> None:
    if len(data) < 20:
        packet.malformed.append("truncated ipv4 header")
        return
    ihl = (data[0] & 0x0F) * 4
    total_len = struct.unpack_from("!H", data, 2)[0]
    flags_frag = struct.unpack_from("!H", data, 6)[0]
    proto = data[9]
    src = str(ipaddress.IPv4Address(data[12:16]))
    dst = str(ipaddress.IPv4Address(data[16:20]))
    if ihl < 20 or len(data) < ihl:
        packet.malformed.append("invalid ipv4 header length")
        return
    packet.layers["ip"] = {
        "version": 4,
        "src": src,
        "dst": dst,
        "protocol": IP_PROTOCOLS.get(proto, str(proto)),
        "ttl": data[8],
        "total_len": total_len,
        "fragment_offset": flags_frag & 0x1FFF,
        "more_fragments": bool(flags_frag & 0x2000),
    }
    transport = data[ihl:total_len] if total_len <= len(data) else data[ihl:]
    _parse_transport(packet, proto, transport)


def _parse_ipv6(packet: ParsedPacket, data: bytes) -> None:
    if len(data) < 40:
        packet.malformed.append("truncated ipv6 header")
        return
    next_header = data[6]
    packet.layers["ip"] = {
        "version": 6,
        "src": str(ipaddress.IPv6Address(data[8:24])),
        "dst": str(ipaddress.IPv6Address(data[24:40])),
        "protocol": IP_PROTOCOLS.get(next_header, str(next_header)),
        "ttl": data[7],
        "total_len": struct.unpack_from("!H", data, 4)[0] + 40,
        "fragment_offset": 0,
        "more_fragments": False,
    }
    _parse_transport(packet, next_header, data[40:])


def _parse_transport(packet: ParsedPacket, proto: int, data: bytes) -> None:
    if proto == 6:
        _parse_tcp(packet, data)
    elif proto == 17:
        if len(data) < 8:
            packet.malformed.append("truncated udp header")
            return
        packet.layers["udp"] = {
            "src_port": struct.unpack_from("!H", data, 0)[0],
            "dst_port": struct.unpack_from("!H", data, 2)[0],
            "length": struct.unpack_from("!H", data, 4)[0],
        }
    elif proto == 1:
        if len(data) < 4:
            packet.malformed.append("truncated icmp header")
            return
        packet.layers["icmp"] = {"type": data[0], "code": data[1]}


def _parse_tcp(packet: ParsedPacket, data: bytes) -> None:
    if len(data) < 20:
        packet.malformed.append("truncated tcp header")
        return
    src_port, dst_port, seq, ack = struct.unpack_from("!HHII", data, 0)
    data_offset = (data[12] >> 4) * 4
    if data_offset < 20 or len(data) < data_offset:
        packet.malformed.append("invalid tcp header length")
        return
    flags_value = data[13]
    payload = data[data_offset:]
    packet.layers["tcp"] = {
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags_value": flags_value,
        "flags": [name for bit, name in TCP_FLAGS.items() if flags_value & bit],
        "window": struct.unpack_from("!H", data, 14)[0],
        "payload_len": len(payload),
    }
    if src_port == 179 or dst_port == 179:
        packet.layers["bgp"] = _parse_bgp(payload)


def _parse_bgp(payload: bytes) -> dict[str, Any]:
    messages = []
    offset = 0
    while offset + 19 <= len(payload):
        marker = payload[offset : offset + 16]
        length = struct.unpack_from("!H", payload, offset + 16)[0]
        msg_type = payload[offset + 18]
        if marker != b"\xff" * 16 or length < 19:
            return {"messages": messages, "malformed": "invalid BGP marker or length"}
        if offset + length > len(payload):
            return {"messages": messages, "partial": True}
        body = payload[offset + 19 : offset + length]
        message: dict[str, Any] = {
            "type": BGP_TYPES.get(msg_type, f"unknown-{msg_type}"),
            "length": length,
        }
        if msg_type == 1 and len(body) >= 10:
            message.update(
                {
                    "version": body[0],
                    "asn": struct.unpack_from("!H", body, 1)[0],
                    "hold_time": struct.unpack_from("!H", body, 3)[0],
                    "bgp_id": str(ipaddress.IPv4Address(body[5:9])),
                }
            )
        elif msg_type == 3 and len(body) >= 2:
            message.update(
                {
                    "code": body[0],
                    "subcode": body[1],
                    "code_name": NOTIFICATION_CODES.get(body[0], "Unknown"),
                }
            )
        messages.append(message)
        offset += length
    if offset < len(payload):
        return {"messages": messages, "partial": True}
    return {"messages": messages}


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)
