from pathlib import Path

from ids.config import Settings
from ids.detector import RuleBasedDetector
from ids.models import PacketInfo


def build_settings() -> Settings:
    base = Path(".")
    return Settings(
        base_dir=base,
        data_dir=base / "data",
        logs_dir=base / "logs",
        db_path=base / "data" / "test.db",
        log_path=base / "logs" / "test.log",
        host="127.0.0.1",
        port=5000,
        interface=None,
        auto_block=True,
        block_private_ips=False,
        packet_logging=False,
        stats_interval_sec=5,
        alert_cooldown_sec=10,
        port_scan_window_sec=10,
        port_scan_unique_ports=5,
        syn_flood_window_sec=5,
        syn_flood_threshold=5,
        icmp_flood_window_sec=5,
        icmp_flood_threshold=5,
        packet_flood_window_sec=3,
        packet_flood_threshold=20,
        ml_enabled=False,
        ml_min_samples=200,
        ml_retrain_every=200,
    )


def test_port_scan_alert_triggers() -> None:
    detector = RuleBasedDetector(build_settings())
    base_ts = 1000.0
    alerts = []
    for offset, port in enumerate([20, 21, 22, 23, 80], start=1):
        packet = PacketInfo(
            timestamp=base_ts + offset,
            src_ip="8.8.8.8",
            dst_ip="10.0.0.5",
            protocol="TCP",
            packet_length=60,
            src_port=40400 + offset,
            dst_port=port,
            tcp_flags=0x02,
        )
        alerts.extend(detector.analyze(packet))

    assert any(alert.attack_type == "PORT_SCAN" for alert in alerts)


def test_syn_flood_alert_triggers_once_within_cooldown() -> None:
    detector = RuleBasedDetector(build_settings())
    base_ts = 2000.0

    first_round = []
    for i in range(5):
        packet = PacketInfo(
            timestamp=base_ts + (i * 0.2),
            src_ip="1.2.3.4",
            dst_ip="10.0.0.8",
            protocol="TCP",
            packet_length=74,
            src_port=50000 + i,
            dst_port=443,
            tcp_flags=0x02,
        )
        first_round.extend(detector.analyze(packet))

    second_round = []
    for i in range(5):
        packet = PacketInfo(
            timestamp=base_ts + 2 + (i * 0.2),
            src_ip="1.2.3.4",
            dst_ip="10.0.0.8",
            protocol="TCP",
            packet_length=74,
            src_port=51000 + i,
            dst_port=443,
            tcp_flags=0x02,
        )
        second_round.extend(detector.analyze(packet))

    assert sum(a.attack_type == "SYN_FLOOD" for a in first_round) == 1
    assert sum(a.attack_type == "SYN_FLOOD" for a in second_round) == 0
