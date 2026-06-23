from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

from .models import AnalysisReport, Finding, ParsedPacket
from .pcap import read_capture

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def analyze_files(paths: list[str], protocol: str | None = None) -> AnalysisReport:
    packets: list[ParsedPacket] = []
    next_index = 1
    for path in paths:
        parsed = read_capture(path, next_index)
        packets.extend(parsed)
        next_index += len(parsed)

    protocol_filter = protocol.lower() if protocol else None
    selected = [packet for packet in packets if _matches_filter(packet, protocol_filter)]
    findings = _find_malformed(selected)
    findings.extend(_find_tcp_anomalies(selected))
    if protocol_filter in (None, "bgp"):
        findings.extend(_find_bgp_anomalies(selected))

    findings.sort(key=lambda item: (SEVERITY_ORDER.get(item.severity, 9), item.protocol, item.title))
    return AnalysisReport(
        files=[str(Path(path)) for path in paths],
        protocol_filter=protocol_filter,
        packet_count=len(selected),
        protocol_counts=_protocol_counts(selected),
        findings=findings,
    )


def _matches_filter(packet: ParsedPacket, protocol: str | None) -> bool:
    if protocol is None:
        return True
    if protocol in packet.layers:
        return True
    ip = packet.layers.get("ip", {})
    if ip.get("protocol") == protocol:
        return True
    if protocol == "bgp":
        tcp = packet.layers.get("tcp", {})
        return tcp.get("src_port") == 179 or tcp.get("dst_port") == 179
    return False


def _protocol_counts(packets: list[ParsedPacket]) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for packet in packets:
        for name in packet.layers:
            counts[name] += 1
    return dict(sorted(counts.items()))


def _find_malformed(packets: list[ParsedPacket]) -> list[Finding]:
    findings = []
    for packet in packets:
        for issue in packet.malformed:
            findings.append(
                Finding(
                    severity="medium",
                    protocol="frame",
                    title="报文解析异常",
                    evidence=f"packet #{packet.index}: {issue}",
                    reason="报文长度、链路类型或协议头字段不符合当前解析规则，可能是截断抓包、链路层类型不匹配或异常构造报文。",
                    recommendation="确认抓包未被截断；如果是非以太网链路类型，请补充链路类型适配；对重复出现的异常源进行设备侧抓包复核。",
                    packets=[packet.index],
                )
            )
    return findings


def _find_tcp_anomalies(packets: list[ParsedPacket]) -> list[Finding]:
    findings: list[Finding] = []
    flows: dict[tuple, list[ParsedPacket]] = defaultdict(list)
    for packet in packets:
        ip = packet.layers.get("ip")
        tcp = packet.layers.get("tcp")
        if not ip or not tcp:
            continue
        key = _tcp_flow_key(ip, tcp)
        flows[key].append(packet)

        flags = set(tcp["flags"])
        if "RST" in flags:
            findings.append(
                Finding(
                    severity="high",
                    protocol="tcp",
                    title="TCP RST 复位连接",
                    evidence=f"packet #{packet.index}: {ip['src']}:{tcp['src_port']} -> {ip['dst']}:{tcp['dst_port']} flags={','.join(tcp['flags'])}",
                    reason="一端发送 RST 表示连接被异常复位，常见原因包括应用主动拒绝、会话状态丢失、防火墙/ACL 注入复位或端口不可达。",
                    recommendation="核对发送 RST 的设备日志、ACL/安全策略和应用进程状态；若 RST 出现在 BGP 会话中，重点检查邻居配置、TCP MD5/AO、TTL 安全和控制平面限速。",
                    packets=[packet.index],
                )
            )
        if "FIN" in flags:
            findings.append(
                Finding(
                    severity="medium",
                    protocol="tcp",
                    title="TCP FIN 主动关闭连接",
                    evidence=f"packet #{packet.index}: {ip['src']}:{tcp['src_port']} -> {ip['dst']}:{tcp['dst_port']} flags={','.join(tcp['flags'])}",
                    reason="一端发送 FIN 表示应用层主动关闭连接；若业务期望长连接保持，这通常意味着上层协议状态机、超时或维护动作触发断开。",
                    recommendation="结合发送 FIN 的时间点检查应用/BGP 邻居日志；确认 hold timer、keepalive、重启维护、路由策略变更是否发生。",
                    packets=[packet.index],
                )
            )
        if tcp["window"] == 0:
            findings.append(
                Finding(
                    severity="medium",
                    protocol="tcp",
                    title="TCP 零窗口",
                    evidence=f"packet #{packet.index}: receiver advertised window=0",
                    reason="接收端缓存耗尽，发送端会暂停发送；持续零窗口可能导致上层协议保活或业务数据超时。",
                    recommendation="检查接收端 CPU/内存/进程调度和控制平面拥塞；关注零窗口持续时间是否超过业务保活周期。",
                    packets=[packet.index],
                )
            )

    for flow_packets in flows.values():
        findings.extend(_flow_sequence_findings(flow_packets))
        findings.extend(_flow_handshake_findings(flow_packets))
    return findings


def _find_bgp_anomalies(packets: list[ParsedPacket]) -> list[Finding]:
    findings: list[Finding] = []
    sessions: dict[tuple[str, str], list[ParsedPacket]] = defaultdict(list)
    for packet in packets:
        if "bgp" not in packet.layers:
            continue
        ip = packet.layers.get("ip")
        if not ip:
            continue
        sessions[tuple(sorted((ip["src"], ip["dst"])))].append(packet)
        bgp = packet.layers["bgp"]
        if bgp.get("malformed"):
            findings.append(
                Finding(
                    severity="high",
                    protocol="bgp",
                    title="BGP 报文格式异常",
                    evidence=f"packet #{packet.index}: {bgp['malformed']}",
                    reason="BGP marker、长度或消息边界异常，可能是抓包截断、TCP 分段未重组，或对端发送了非法 BGP 报文。",
                    recommendation="用同一时刻双向抓包确认是否为分段导致；若完整报文仍异常，检查对端实现、攻击流量和中间设备改写。",
                    packets=[packet.index],
                )
            )
        for message in bgp.get("messages", []):
            if message["type"] == "notification":
                findings.append(
                    Finding(
                        severity="critical",
                        protocol="bgp",
                        title="BGP NOTIFICATION 断开会话",
                        evidence=f"packet #{packet.index}: code={message.get('code')}({message.get('code_name')}), subcode={message.get('subcode')}",
                        reason="BGP NOTIFICATION 是协议层明确错误通知，发送后会话通常立即关闭；错误码能直接指向 OPEN/UPDATE/Hold Timer/FSM/Cease 等原因。",
                        recommendation="按 notification code/subcode 对照设备日志定位配置不匹配、路由更新非法、hold timer 超时或管理性关闭；优先查看发送 NOTIFICATION 的设备。",
                        packets=[packet.index],
                    )
                )

    for session, session_packets in sessions.items():
        findings.extend(_bgp_keepalive_findings(session, session_packets))
    return findings


def _flow_sequence_findings(flow_packets: list[ParsedPacket]) -> list[Finding]:
    findings = []
    seen: dict[tuple[str, int, int], ParsedPacket] = {}
    for packet in flow_packets:
        ip = packet.layers["ip"]
        tcp = packet.layers["tcp"]
        payload_len = tcp["payload_len"]
        if payload_len <= 0:
            continue
        key = (ip["src"], tcp["src_port"], tcp["seq"])
        if key in seen:
            first = seen[key]
            findings.append(
                Finding(
                    severity="low",
                    protocol="tcp",
                    title="疑似 TCP 重传",
                    evidence=f"packet #{first.index} and #{packet.index}: same src/port/seq with payload",
                    reason="相同方向出现相同序列号的负载报文，通常表示丢包、乱序确认或抓包点重复采集。",
                    recommendation="检查链路丢包、接口错误计数和拥塞；同时确认抓包位置是否会看到镜像重复流量。",
                    packets=[first.index, packet.index],
                )
            )
        else:
            seen[key] = packet
    return findings


def _flow_handshake_findings(flow_packets: list[ParsedPacket]) -> list[Finding]:
    syn_packets = [packet for packet in flow_packets if set(packet.layers["tcp"]["flags"]) == {"SYN"}]
    if not syn_packets:
        return []
    has_syn_ack = any({"SYN", "ACK"}.issubset(set(packet.layers["tcp"]["flags"])) for packet in flow_packets)
    has_ack = any(
        "ACK" in packet.layers["tcp"]["flags"] and "SYN" not in packet.layers["tcp"]["flags"]
        for packet in flow_packets
    )
    if has_syn_ack and has_ack:
        return []
    first = syn_packets[0]
    return [
        Finding(
            severity="medium",
            protocol="tcp",
            title="TCP 三次握手不完整",
            evidence=f"flow starting packet #{first.index}: SYN seen, syn_ack={has_syn_ack}, final_ack={has_ack}",
            reason="抓包范围内只看到部分建连过程，可能是对端无响应、回包被过滤、路由不对称，或抓包开始时间晚于真实建连。",
            recommendation="在双方方向同时抓包；检查安全策略、路由回程和目标端口监听状态。",
            packets=[first.index],
        )
    ]


def _bgp_keepalive_findings(session: tuple[str, str], packets: list[ParsedPacket]) -> list[Finding]:
    findings = []
    hold_times = [
        message["hold_time"]
        for packet in packets
        for message in packet.layers["bgp"].get("messages", [])
        if message.get("type") == "open" and message.get("hold_time")
    ]
    hold_time = min(hold_times) if hold_times else 180
    expected_keepalive = max(1, hold_time / 3)
    per_direction: dict[tuple[str, str], list[ParsedPacket]] = defaultdict(list)
    for packet in packets:
        ip = packet.layers.get("ip", {})
        per_direction[(ip.get("src", "?"), ip.get("dst", "?"))].append(packet)

    for direction, direction_packets in per_direction.items():
        bgp_control = [
            packet
            for packet in direction_packets
            if any(
                message.get("type") in {"keepalive", "update", "open", "notification"}
                for message in packet.layers["bgp"].get("messages", [])
            )
        ]
        for previous, current in zip(bgp_control, bgp_control[1:]):
            gap = current.timestamp - previous.timestamp
            if gap > hold_time:
                findings.append(
                    Finding(
                        severity="critical",
                        protocol="bgp",
                        title="BGP Hold Timer 可能超时",
                        evidence=f"{direction[0]} -> {direction[1]} gap={gap:.3f}s exceeds hold_time={hold_time}s between packet #{previous.index} and #{current.index}",
                        reason="BGP 在 hold time 内没有收到对端 KEEPALIVE/UPDATE/OPEN 等有效消息时会断开邻居。",
                        recommendation="检查发送方向设备 CPU、控制平面限速、链路丢包和 keepalive 配置；两端 hold/keepalive timer 应保持合理匹配。",
                        packets=[previous.index, current.index],
                    )
                )
            elif gap > expected_keepalive * 1.5:
                findings.append(
                    Finding(
                        severity="medium",
                        protocol="bgp",
                        title="BGP Keepalive 间隔偏大",
                        evidence=f"{direction[0]} -> {direction[1]} gap={gap:.3f}s, expected around {expected_keepalive:.3f}s",
                        reason="KEEPALIVE/UPDATE 间隔明显大于常规 keepalive 周期，可能在接近 hold timer 前产生邻居抖动风险。",
                        recommendation="检查设备负载、控制平面队列、链路质量和 BGP timer 配置；必要时适当放宽 hold time 或修复丢包。",
                        packets=[previous.index, current.index],
                    )
                )
    if len(per_direction) == 1 and packets:
        first = packets[0]
        findings.append(
            Finding(
                severity="medium",
                protocol="bgp",
                title="BGP 抓包只看到单向流量",
                evidence=f"session {session[0]} <-> {session[1]} only has packets from one direction",
                reason="单向抓包会隐藏对端 KEEPALIVE、NOTIFICATION 或 TCP 关闭动作，容易误判邻居断开根因。",
                recommendation="在交换机镜像口确认双向流量都被采集，或在两端设备分别抓包后合并分析。",
                packets=[first.index],
            )
        )
    return findings


def _tcp_flow_key(ip: dict, tcp: dict) -> tuple:
    left = (ip["src"], tcp["src_port"])
    right = (ip["dst"], tcp["dst_port"])
    return tuple(sorted((left, right)))
