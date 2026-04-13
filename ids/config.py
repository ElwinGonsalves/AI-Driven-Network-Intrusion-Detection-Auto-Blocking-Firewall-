from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


def _read_bool(name: str, default: bool) -> bool:
    raw_value = os.getenv(name)
    if raw_value is None:
        return default
    return raw_value.strip().lower() in {"1", "true", "yes", "on"}


def _read_int(name: str, default: int) -> int:
    raw_value = os.getenv(name)
    if raw_value is None:
        return default
    try:
        return int(raw_value)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    base_dir: Path
    data_dir: Path
    logs_dir: Path
    db_path: Path
    log_path: Path
    host: str
    port: int
    interface: Optional[str]
    auto_block: bool
    block_private_ips: bool
    packet_logging: bool
    stats_interval_sec: int
    alert_cooldown_sec: int
    port_scan_window_sec: int
    port_scan_unique_ports: int
    syn_flood_window_sec: int
    syn_flood_threshold: int
    icmp_flood_window_sec: int
    icmp_flood_threshold: int
    packet_flood_window_sec: int
    packet_flood_threshold: int
    ml_enabled: bool
    ml_min_samples: int
    ml_retrain_every: int


def load_settings() -> Settings:
    base_dir = Path(__file__).resolve().parent.parent
    data_dir = Path(os.getenv("NIDS_DATA_DIR", base_dir / "data"))
    logs_dir = Path(os.getenv("NIDS_LOG_DIR", base_dir / "logs"))
    db_path = Path(os.getenv("NIDS_DB_PATH", data_dir / "nids.db"))
    log_path = Path(os.getenv("NIDS_APP_LOG_PATH", logs_dir / "nids.log"))

    data_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    interface_value = os.getenv("NIDS_INTERFACE")
    interface = interface_value.strip() if interface_value else None

    return Settings(
        base_dir=base_dir,
        data_dir=data_dir,
        logs_dir=logs_dir,
        db_path=db_path,
        log_path=log_path,
        host=os.getenv("NIDS_HOST", "127.0.0.1"),
        port=_read_int("NIDS_PORT", 5000),
        interface=interface,
        auto_block=_read_bool("NIDS_AUTO_BLOCK", True),
        block_private_ips=_read_bool("NIDS_BLOCK_PRIVATE_IPS", False),
        packet_logging=_read_bool("NIDS_PACKET_LOGGING", False),
        stats_interval_sec=_read_int("NIDS_STATS_INTERVAL_SEC", 5),
        alert_cooldown_sec=_read_int("NIDS_ALERT_COOLDOWN_SEC", 30),
        port_scan_window_sec=_read_int("NIDS_PORT_SCAN_WINDOW_SEC", 12),
        port_scan_unique_ports=_read_int("NIDS_PORT_SCAN_UNIQUE_PORTS", 20),
        syn_flood_window_sec=_read_int("NIDS_SYN_FLOOD_WINDOW_SEC", 5),
        syn_flood_threshold=_read_int("NIDS_SYN_FLOOD_THRESHOLD", 80),
        icmp_flood_window_sec=_read_int("NIDS_ICMP_FLOOD_WINDOW_SEC", 4),
        icmp_flood_threshold=_read_int("NIDS_ICMP_FLOOD_THRESHOLD", 70),
        packet_flood_window_sec=_read_int("NIDS_PACKET_FLOOD_WINDOW_SEC", 3),
        packet_flood_threshold=_read_int("NIDS_PACKET_FLOOD_THRESHOLD", 150),
        ml_enabled=_read_bool("NIDS_ML_ENABLED", True),
        ml_min_samples=_read_int("NIDS_ML_MIN_SAMPLES", 250),
        ml_retrain_every=_read_int("NIDS_ML_RETRAIN_EVERY", 250),
    )
