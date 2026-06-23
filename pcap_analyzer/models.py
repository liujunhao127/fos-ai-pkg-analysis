from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Finding:
    severity: str
    protocol: str
    title: str
    evidence: str
    reason: str
    recommendation: str
    packets: list[int] = field(default_factory=list)


@dataclass
class ParsedPacket:
    index: int
    timestamp: float
    captured_len: int
    original_len: int
    link_type: int
    layers: dict[str, Any] = field(default_factory=dict)
    malformed: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    files: list[str]
    protocol_filter: str | None
    packet_count: int
    protocol_counts: dict[str, int]
    findings: list[Finding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "files": self.files,
            "protocol_filter": self.protocol_filter,
            "packet_count": self.packet_count,
            "protocol_counts": self.protocol_counts,
            "findings": [finding.__dict__ for finding in self.findings],
        }
