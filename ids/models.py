from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(slots=True)
class PacketInfo:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    packet_length: int
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[int] = None
    icmp_type: Optional[int] = None


@dataclass(slots=True)
class AlertEvent:
    timestamp: float
    attack_type: str
    severity: str
    src_ip: str
    dst_ip: str
    protocol: str
    details: str
    auto_block: bool = True
    model_score: Optional[float] = None


@dataclass(slots=True)
class BlockResult:
    success: bool
    message: str
    rule_names: list[str]
    already_blocked: bool = False

