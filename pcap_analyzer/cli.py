from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer import analyze_files
from .pcap import PcapError
from .report import render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fos-pcap-analyzer",
        description="分析 pcap/pcapng 中的异常报文交互，支持 BGP 重点诊断。",
    )
    parser.add_argument("pcap", nargs="+", help="一个或多个 .pcap/.pcapng 文件")
    parser.add_argument("-p", "--protocol", help="协议过滤，例如 bgp/tcp/udp/icmp/ip")
    parser.add_argument("-f", "--format", choices=("text", "json"), default="text", help="输出格式")
    parser.add_argument("-o", "--output", help="报告输出文件；不指定则输出到终端")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    missing = [path for path in args.pcap if not Path(path).is_file()]
    if missing:
        print(f"文件不存在: {', '.join(missing)}", file=sys.stderr)
        return 2

    try:
        report = analyze_files(args.pcap, args.protocol)
    except PcapError as exc:
        print(f"解析失败: {exc}", file=sys.stderr)
        return 1

    rendered = render_json(report) if args.format == "json" else render_text(report)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
