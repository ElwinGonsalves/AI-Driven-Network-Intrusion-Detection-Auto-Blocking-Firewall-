from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from ids.models import AlertEvent, PacketInfo


class Database:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._lock = threading.Lock()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL;")
        connection.execute("PRAGMA foreign_keys=ON;")
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def init(self) -> None:
        with self._lock, self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT,
                    protocol TEXT NOT NULL,
                    details TEXT NOT NULL,
                    blocked INTEGER NOT NULL DEFAULT 0,
                    model_score REAL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_created_at
                ON alerts(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_src_ip
                ON alerts(src_ip);

                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    blocked_at TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    rule_names TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    unblocked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS packet_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    seen_at TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    packet_length INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_packet_events_seen_at
                ON packet_events(seen_at DESC);
                CREATE INDEX IF NOT EXISTS idx_packet_events_src_ip
                ON packet_events(src_ip);

                CREATE TABLE IF NOT EXISTS stats_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    captured_at TEXT NOT NULL,
                    total_packets INTEGER NOT NULL,
                    tcp_packets INTEGER NOT NULL,
                    udp_packets INTEGER NOT NULL,
                    icmp_packets INTEGER NOT NULL,
                    other_packets INTEGER NOT NULL,
                    unique_sources INTEGER NOT NULL,
                    alerts_total INTEGER NOT NULL,
                    blocked_total INTEGER NOT NULL,
                    packets_per_second REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_stats_snapshots_captured_at
                ON stats_snapshots(captured_at DESC);
                """
            )

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def log_packet(self, packet: PacketInfo) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO packet_events (
                    seen_at, src_ip, dst_ip, protocol, src_port, dst_port, packet_length
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.fromtimestamp(packet.timestamp, tz=timezone.utc).isoformat(),
                    packet.src_ip,
                    packet.dst_ip,
                    packet.protocol,
                    packet.src_port,
                    packet.dst_port,
                    packet.packet_length,
                ),
            )

    def log_alert(self, alert: AlertEvent, blocked: bool) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO alerts (
                    created_at, attack_type, severity, src_ip, dst_ip, protocol, details, blocked, model_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.fromtimestamp(alert.timestamp, tz=timezone.utc).isoformat(),
                    alert.attack_type,
                    alert.severity,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.protocol,
                    alert.details,
                    1 if blocked else 0,
                    alert.model_score,
                ),
            )

    def upsert_blocked_ip(self, ip: str, reason: str, rule_names: list[str]) -> None:
        now = self._utc_now()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO blocked_ips (ip, blocked_at, reason, rule_names, active, unblocked_at)
                VALUES (?, ?, ?, ?, 1, NULL)
                ON CONFLICT(ip) DO UPDATE SET
                    blocked_at=excluded.blocked_at,
                    reason=excluded.reason,
                    rule_names=excluded.rule_names,
                    active=1,
                    unblocked_at=NULL
                """,
                (ip, now, reason, ",".join(rule_names)),
            )

    def mark_ip_unblocked(self, ip: str) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                UPDATE blocked_ips
                SET active=0, unblocked_at=?
                WHERE ip=?
                """,
                (self._utc_now(), ip),
            )

    def insert_stats_snapshot(self, snapshot: dict[str, Any]) -> None:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO stats_snapshots (
                    captured_at, total_packets, tcp_packets, udp_packets, icmp_packets, other_packets,
                    unique_sources, alerts_total, blocked_total, packets_per_second
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self._utc_now(),
                    snapshot["total_packets"],
                    snapshot["tcp_packets"],
                    snapshot["udp_packets"],
                    snapshot["icmp_packets"],
                    snapshot["other_packets"],
                    snapshot["unique_sources"],
                    snapshot["alerts_total"],
                    snapshot["blocked_total"],
                    snapshot["packets_per_second"],
                ),
            )

    def recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, created_at, attack_type, severity, src_ip, dst_ip, protocol, details, blocked, model_score
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def active_blocked_ips(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT ip, blocked_at, reason, rule_names, active
                FROM blocked_ips
                WHERE active=1
                ORDER BY blocked_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def all_blocked_ips(self) -> list[str]:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                "SELECT ip FROM blocked_ips WHERE active=1"
            ).fetchall()
        return [row["ip"] for row in rows]

    def counts(self) -> dict[str, int]:
        with self._lock, self._connect() as connection:
            alert_count = connection.execute(
                "SELECT COUNT(1) AS count FROM alerts"
            ).fetchone()["count"]
            blocked_count = connection.execute(
                "SELECT COUNT(1) AS count FROM blocked_ips WHERE active=1"
            ).fetchone()["count"]
        return {"alerts": int(alert_count), "blocked": int(blocked_count)}
