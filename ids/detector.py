from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Deque

from ids.config import Settings
from ids.models import AlertEvent, PacketInfo


class RuleBasedDetector:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.packet_times: dict[str, Deque[float]] = defaultdict(deque)
        self.syn_times: dict[str, Deque[float]] = defaultdict(deque)
        self.icmp_times: dict[str, Deque[float]] = defaultdict(deque)
        self.port_scan_data: dict[str, Deque[tuple[float, int]]] = defaultdict(deque)
        self.last_alert_at: dict[tuple[str, str], float] = {}

    @staticmethod
    def _trim_times(values: Deque[float], now: float, window_sec: int) -> None:
        while values and (now - values[0]) > window_sec:
            values.popleft()

    @staticmethod
    def _trim_port_entries(
        values: Deque[tuple[float, int]], now: float, window_sec: int
    ) -> None:
        while values and (now - values[0][0]) > window_sec:
            values.popleft()

    def _can_emit(self, src_ip: str, attack_type: str, now: float) -> bool:
        key = (src_ip, attack_type)
        last_at = self.last_alert_at.get(key)
        if last_at is not None and (now - last_at) < self.settings.alert_cooldown_sec:
            return False
        self.last_alert_at[key] = now
        return True

    @staticmethod
    def _is_syn(packet: PacketInfo) -> bool:
        if packet.protocol != "TCP" or packet.tcp_flags is None:
            return False
        syn_set = bool(packet.tcp_flags & 0x02)
        ack_set = bool(packet.tcp_flags & 0x10)
        return syn_set and not ack_set

    @staticmethod
    def _is_icmp_echo(packet: PacketInfo) -> bool:
        return packet.protocol == "ICMP" and packet.icmp_type == 8

    def analyze(self, packet: PacketInfo) -> list[AlertEvent]:
        now = packet.timestamp or time.time()
        src_ip = packet.src_ip
        alerts: list[AlertEvent] = []

        src_packet_times = self.packet_times[src_ip]
        src_packet_times.append(now)
        self._trim_times(
            src_packet_times,
            now,
            self.settings.packet_flood_window_sec,
        )
        if (
            len(src_packet_times) >= self.settings.packet_flood_threshold
            and self._can_emit(src_ip, "PACKET_FLOOD", now)
        ):
            alerts.append(
                AlertEvent(
                    timestamp=now,
                    attack_type="PACKET_FLOOD",
                    severity="high",
                    src_ip=src_ip,
                    dst_ip=packet.dst_ip,
                    protocol=packet.protocol,
                    details=(
                        f"Observed {len(src_packet_times)} packets in "
                        f"{self.settings.packet_flood_window_sec}s."
                    ),
                )
            )

        if self._is_syn(packet):
            src_syn_times = self.syn_times[src_ip]
            src_syn_times.append(now)
            self._trim_times(
                src_syn_times,
                now,
                self.settings.syn_flood_window_sec,
            )
            if (
                len(src_syn_times) >= self.settings.syn_flood_threshold
                and self._can_emit(src_ip, "SYN_FLOOD", now)
            ):
                alerts.append(
                    AlertEvent(
                        timestamp=now,
                        attack_type="SYN_FLOOD",
                        severity="critical",
                        src_ip=src_ip,
                        dst_ip=packet.dst_ip,
                        protocol=packet.protocol,
                        details=(
                            f"Observed {len(src_syn_times)} SYN packets in "
                            f"{self.settings.syn_flood_window_sec}s."
                        ),
                    )
                )

        if self._is_icmp_echo(packet):
            src_icmp_times = self.icmp_times[src_ip]
            src_icmp_times.append(now)
            self._trim_times(
                src_icmp_times,
                now,
                self.settings.icmp_flood_window_sec,
            )
            if (
                len(src_icmp_times) >= self.settings.icmp_flood_threshold
                and self._can_emit(src_ip, "ICMP_FLOOD", now)
            ):
                alerts.append(
                    AlertEvent(
                        timestamp=now,
                        attack_type="ICMP_FLOOD",
                        severity="critical",
                        src_ip=src_ip,
                        dst_ip=packet.dst_ip,
                        protocol=packet.protocol,
                        details=(
                            f"Observed {len(src_icmp_times)} ICMP echo requests in "
                            f"{self.settings.icmp_flood_window_sec}s."
                        ),
                    )
                )

        if packet.dst_port is not None:
            scan_entries = self.port_scan_data[src_ip]
            scan_entries.append((now, packet.dst_port))
            self._trim_port_entries(
                scan_entries,
                now,
                self.settings.port_scan_window_sec,
            )
            unique_ports = {entry[1] for entry in scan_entries}
            if (
                len(unique_ports) >= self.settings.port_scan_unique_ports
                and self._can_emit(src_ip, "PORT_SCAN", now)
            ):
                alerts.append(
                    AlertEvent(
                        timestamp=now,
                        attack_type="PORT_SCAN",
                        severity="high",
                        src_ip=src_ip,
                        dst_ip=packet.dst_ip,
                        protocol=packet.protocol,
                        details=(
                            f"Targeted {len(unique_ports)} unique destination ports in "
                            f"{self.settings.port_scan_window_sec}s."
                        ),
                    )
                )

        return alerts

