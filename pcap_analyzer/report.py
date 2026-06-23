from __future__ import annotations

import json

from .models import AnalysisReport


def render_json(report: AnalysisReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


def render_text(report: AnalysisReport) -> str:
    lines = [
        "PCAP 异常分析报告",
        f"文件: {', '.join(report.files)}",
        f"协议过滤: {report.protocol_filter or '全部'}",
        f"分析报文数: {report.packet_count}",
        f"协议统计: {_format_counts(report.protocol_counts)}",
        "",
    ]
    if not report.findings:
        lines.append("未发现当前规则可识别的明显异常。")
        lines.append("建议: 若故障已确认发生，可扩大抓包时间窗，并指定协议过滤进行更聚焦分析。")
        return "\n".join(lines)

    for number, finding in enumerate(report.findings, 1):
        packets = ", ".join(f"#{packet}" for packet in finding.packets) or "-"
        lines.extend(
            [
                f"{number}. [{finding.severity.upper()}] {finding.protocol.upper()} - {finding.title}",
                f"   关联报文: {packets}",
                f"   证据: {finding.evidence}",
                f"   可能原因: {finding.reason}",
                f"   改进建议: {finding.recommendation}",
                "",
            ]
        )
    return "\n".join(lines).rstrip()


def _format_counts(counts: dict[str, int]) -> str:
    if not counts:
        return "无"
    return ", ".join(f"{key}={value}" for key, value in counts.items())
