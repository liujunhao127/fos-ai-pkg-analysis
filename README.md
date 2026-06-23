# FOS PCAP Analyzer

离线 PCAP/PCAPNG 异常报文分析工具。它可以读取一个或多个抓包文件，按协议过滤分析，并输出异常原因和改进建议。第一版重点覆盖 BGP 邻居断开类问题，同时提供通用 TCP 异常检测。

## 能力范围

- 输入：classic `.pcap` 和常见 `.pcapng`
- 链路/协议解析：Ethernet、IPv4、IPv6、TCP、UDP、ICMP、BGP
- 协议过滤：例如 `bgp`、`tcp`、`udp`、`icmp`
- 报告格式：中文文本或 JSON
- BGP 诊断：
  - `NOTIFICATION` 断开会话
  - BGP marker/length 异常
  - Keepalive/Update/Open 超过 hold timer 或间隔偏大
  - 抓包只看到单向 BGP 流量
- TCP 诊断：
  - `RST` 异常复位
  - `FIN` 主动关闭
  - 零窗口
  - 疑似重传
  - 三次握手不完整

## 运行方式

不安装也可以直接运行：

```bash
python3 -m pcap_analyzer.cli capture.pcap --protocol bgp
```

分析多个文件：

```bash
python3 -m pcap_analyzer.cli before.pcap after.pcap -p bgp
```

全文件分析，不指定协议：

```bash
python3 -m pcap_analyzer.cli capture.pcap
```

输出 JSON：

```bash
python3 -m pcap_analyzer.cli capture.pcap -p bgp --format json
```

写入报告文件：

```bash
python3 -m pcap_analyzer.cli capture.pcap -p bgp -o report.txt
```

## 安装为命令

```bash
python3 -m pip install -e .
fos-pcap-analyzer capture.pcap -p bgp
```

## 测试

```bash
python3 -m unittest
```

## 没有真实 PCAP 时如何验证

项目内置了样例抓包生成脚本，可以生成 3 个带明确异常的 `.pcap`：

```bash
python3 examples/generate_sample_pcaps.py
```

然后运行：

```bash
python3 -m pcap_analyzer.cli examples/bgp_notification.pcap -p bgp
python3 -m pcap_analyzer.cli examples/bgp_hold_timer_gap.pcap -p bgp
python3 -m pcap_analyzer.cli examples/tcp_rst.pcap
```

也可以把分析原因和建议保存为 Markdown 文档到项目指定目录 `reports/`：

```bash
python3 examples/generate_reports.py
```

生成文件示例：

```text
reports/bgp_notification_analysis.md
reports/bgp_hold_timer_gap_analysis.md
reports/tcp_rst_analysis.md
```

预期分别能看到：

- `BGP NOTIFICATION 断开会话`
- `BGP Hold Timer 可能超时`
- `TCP RST 复位连接`

## 设计说明

当前版本不依赖 Scapy、tshark 或 Wireshark，因此在没有网络和系统依赖的环境里也能运行。代价是协议覆盖面先聚焦在常见故障定位路径上；后续可以继续扩展 OSPF、ISIS、ARP、DHCP、DNS、TLS、TCP SACK/RTT 分析，以及更完整的 TCP 流重组。
