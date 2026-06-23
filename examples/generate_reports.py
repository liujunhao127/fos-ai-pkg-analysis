from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pcap_analyzer.analyzer import analyze_files

REPORT_DIR = ROOT / "reports"
SAMPLES = [
    ("bgp_notification", ROOT / "examples" / "bgp_notification.pcap", "bgp"),
    ("bgp_hold_timer_gap", ROOT / "examples" / "bgp_hold_timer_gap.pcap", "bgp"),
    ("tcp_rst", ROOT / "examples" / "tcp_rst.pcap", None),
]


def main() -> None:
    REPORT_DIR.mkdir(exist_ok=True)
    for name, pcap_path, protocol in SAMPLES:
        if not pcap_path.exists():
            raise SystemExit(f"sample pcap not found: {pcap_path}. Run examples/generate_sample_pcaps.py first.")
        report = analyze_files([str(pcap_path)], protocol)
        output_path = REPORT_DIR / f"{name}_analysis.md"
        output_path.write_text(render_markdown(report), encoding="utf-8")
        print(f"written {output_path}")


def render_markdown(report) -> str:
    lines = [
        "# PCAP 异常分析报告",
        "",
        f"- 文件: {', '.join(report.files)}",
        f"- 协议过滤: {report.protocol_filter or '全部'}",
        f"- 分析报文数: {report.packet_count}",
        f"- 协议统计: {_format_counts(report.protocol_counts)}",
        "",
    ]
    if not report.findings:
        lines.extend(
            [
                "## 分析结论",
                "",
                "未发现当前规则可识别的明显异常。",
                "",
                "## 建议",
                "",
                "若故障已确认发生，可扩大抓包时间窗，并指定协议过滤进行更聚焦分析。",
                "",
            ]
        )
        return "\n".join(lines)

    for index, finding in enumerate(report.findings, 1):
        packets = ", ".join(f"#{packet}" for packet in finding.packets) or "-"
        lines.extend(
            [
                f"## {index}. [{finding.severity.upper()}] {finding.protocol.upper()} - {finding.title}",
                "",
                f"- 关联报文: {packets}",
                f"- 证据: {finding.evidence}",
                f"- 可能原因: {finding.reason}",
                f"- 改进建议: {finding.recommendation}",
                "",
            ]
        )
    return "\n".join(lines)


def _format_counts(counts: dict[str, int]) -> str:
    if not counts:
        return "无"
    return ", ".join(f"{key}={value}" for key, value in counts.items())


if __name__ == "__main__":
    main()
