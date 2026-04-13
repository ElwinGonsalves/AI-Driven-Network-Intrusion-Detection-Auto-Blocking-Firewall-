from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

from scapy.all import ICMP, IP, TCP, UDP, sniff  # type: ignore

from ids.models import PacketInfo

logger = logging.getLogger(__name__)


class PacketSniffer:
    def __init__(self, interface: Optional[str] = None) -> None:
        self.interface = interface
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._callback: Optional[Callable[[PacketInfo], None]] = None
        self._packets_seen = 0

    @property
    def packets_seen(self) -> int:
        return self._packets_seen

    def _parse_packet(self, packet: object) -> Optional[PacketInfo]:
        if IP not in packet:
            return None

        ip_layer = packet[IP]
        src_port = None
        dst_port = None
        tcp_flags = None
        icmp_type = None
        protocol = "OTHER"

        if TCP in packet:
            protocol = "TCP"
            tcp_layer = packet[TCP]
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            tcp_flags = int(tcp_layer.flags)
        elif UDP in packet:
            protocol = "UDP"
            udp_layer = packet[UDP]
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
        elif ICMP in packet:
            protocol = "ICMP"
            icmp_layer = packet[ICMP]
            icmp_type = int(getattr(icmp_layer, "type", -1))

        return PacketInfo(
            timestamp=time.time(),
            src_ip=str(ip_layer.src),
            dst_ip=str(ip_layer.dst),
            protocol=protocol,
            packet_length=int(len(packet)),
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            icmp_type=icmp_type,
        )

    def _run(self) -> None:
        logger.info("Packet sniffer started (interface=%s)", self.interface or "default")
        while not self._stop_event.is_set():
            try:
                sniff(
                    prn=self._on_packet,
                    store=False,
                    iface=self.interface,
                    timeout=1,
                )
            except OSError as exc:
                logger.error(
                    "Packet capture failed. Ensure Npcap is installed and app is running with privileges. %s",
                    exc,
                )
                time.sleep(2)
            except Exception as exc:  # pragma: no cover - defensive path
                logger.exception("Unexpected sniffing error: %s", exc)
                time.sleep(1)
        logger.info("Packet sniffer stopped")

    def _on_packet(self, packet: object) -> None:
        if self._callback is None:
            return
        parsed = self._parse_packet(packet)
        if parsed is None:
            return
        self._packets_seen += 1
        self._callback(parsed)

    def start(self, callback: Callable[[PacketInfo], None]) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._callback = callback
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="packet-sniffer")
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)
