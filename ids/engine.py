from __future__ import annotations

import logging
import threading
import time
from collections import Counter, deque
from typing import Any, Deque

from ids.anomaly import AnomalyDetector
from ids.config import Settings
from ids.database import Database
from ids.detector import RuleBasedDetector
from ids.firewall import FirewallManager
from ids.models import AlertEvent, PacketInfo
from ids.sniffer import PacketSniffer

logger = logging.getLogger(__name__)


class DetectionEngine:
    def __init__(
        self,
        settings: Settings,
        database: Database,
        firewall: FirewallManager,
        sniffer: PacketSniffer,
        detector: RuleBasedDetector,
    ) -> None:
        self.settings = settings
        self.database = database
        self.firewall = firewall
        self.sniffer = sniffer
        self.detector = detector
        self.anomaly = AnomalyDetector(
            enabled=settings.ml_enabled,
            min_samples=settings.ml_min_samples,
            retrain_every=settings.ml_retrain_every,
        )

        self._running = False
        self._lock = threading.Lock()
        self._snapshot_thread: threading.Thread | None = None
        self._snapshot_stop = threading.Event()
        self._started_at = 0.0

        self._total_packets = 0
        self._protocol_counts = Counter({"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0})
        self._source_totals = Counter()
        self._unique_sources: set[str] = set()
        self._alerts_total = 0
        self._blocked_total = 0
        self._recent_timestamps: Deque[float] = deque(maxlen=10000)
        self._last_packet_at: float | None = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return

        initial_counts = self.database.counts()
        self._alerts_total = initial_counts["alerts"]
        self._blocked_total = initial_counts["blocked"]
        self.firewall.set_existing_blocks(self.database.all_blocked_ips())

        self._running = True
        self._started_at = time.time()
        self._snapshot_stop.clear()
        self.sniffer.start(self._handle_packet)
        self._snapshot_thread = threading.Thread(
            target=self._snapshot_loop,
            daemon=True,
            name="stats-snapshot",
        )
        self._snapshot_thread.start()
        logger.info("Detection engine started")

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        self._snapshot_stop.set()
        self.sniffer.stop()
        if self._snapshot_thread and self._snapshot_thread.is_alive():
            self._snapshot_thread.join(timeout=3)
        logger.info("Detection engine stopped")

    def _snapshot_loop(self) -> None:
        while not self._snapshot_stop.is_set():
            self._snapshot_stop.wait(self.settings.stats_interval_sec)
            if self._snapshot_stop.is_set():
                break
            snapshot = self.runtime_metrics()
            self.database.insert_stats_snapshot(snapshot)

    def _handle_packet(self, packet: PacketInfo) -> None:
        with self._lock:
            self._total_packets += 1
            self._protocol_counts[packet.protocol] += 1
            self._source_totals[packet.src_ip] += 1
            self._unique_sources.add(packet.src_ip)
            self._recent_timestamps.append(packet.timestamp)
            self._last_packet_at = packet.timestamp

        if self.settings.packet_logging:
            self.database.log_packet(packet)

        alerts = self.detector.analyze(packet)

        ml_score = self.anomaly.score(packet)
        if ml_score is not None and self.anomaly.is_anomalous(ml_score):
            alerts.append(
                AlertEvent(
                    timestamp=packet.timestamp,
                    attack_type="ANOMALOUS_TRAFFIC",
                    severity="medium",
                    src_ip=packet.src_ip,
                    dst_ip=packet.dst_ip,
                    protocol=packet.protocol,
                    details="IsolationForest scored packet flow as anomalous.",
                    auto_block=False,
                    model_score=ml_score,
                )
            )

        for alert in alerts:
            self._persist_alert(alert)

    def _persist_alert(self, alert: AlertEvent) -> None:
        blocked = False

        if self.settings.auto_block and alert.auto_block:
            block_result = self.firewall.block_ip(
                alert.src_ip,
                allow_private=self.settings.block_private_ips,
            )
            if block_result.success:
                blocked = True
                if not block_result.already_blocked:
                    self.database.upsert_blocked_ip(
                        alert.src_ip,
                        reason=f"{alert.attack_type}: {alert.details}",
                        rule_names=block_result.rule_names,
                    )
                    with self._lock:
                        self._blocked_total += 1
            else:
                logger.warning("Auto-block skipped for %s: %s", alert.src_ip, block_result.message)

        self.database.log_alert(alert, blocked=blocked)
        with self._lock:
            self._alerts_total += 1

    def unblock_ip(self, ip: str) -> tuple[bool, str]:
        result = self.firewall.unblock_ip(ip)
        if result.success:
            self.database.mark_ip_unblocked(ip)
            with self._lock:
                self._blocked_total = max(0, self._blocked_total - 1)
        return result.success, result.message

    def runtime_metrics(self) -> dict[str, Any]:
        with self._lock:
            now = time.time()
            while self._recent_timestamps and (now - self._recent_timestamps[0]) > 1:
                self._recent_timestamps.popleft()

            top_sources = [
                {"ip": ip, "packets": count}
                for ip, count in self._source_totals.most_common(8)
            ]

            return {
                "started_at": self._started_at,
                "uptime_seconds": max(0, int(now - self._started_at)),
                "last_packet_at": self._last_packet_at,
                "total_packets": self._total_packets,
                "tcp_packets": self._protocol_counts["TCP"],
                "udp_packets": self._protocol_counts["UDP"],
                "icmp_packets": self._protocol_counts["ICMP"],
                "other_packets": self._protocol_counts["OTHER"],
                "unique_sources": len(self._unique_sources),
                "alerts_total": self._alerts_total,
                "blocked_total": self._blocked_total,
                "packets_per_second": float(len(self._recent_timestamps)),
                "top_sources": top_sources,
            }
