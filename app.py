from __future__ import annotations

import atexit
import logging
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, render_template, request

from ids.config import load_settings
from ids.database import Database
from ids.detector import RuleBasedDetector
from ids.engine import DetectionEngine
from ids.firewall import FirewallManager, is_admin
from ids.logging_utils import configure_logging
from ids.sniffer import PacketSniffer

load_dotenv()
settings = load_settings()
configure_logging(settings.log_path)
logger = logging.getLogger(__name__)

database = Database(settings.db_path)
database.init()

firewall = FirewallManager()
detector = RuleBasedDetector(settings)
sniffer = PacketSniffer(interface=settings.interface)
engine = DetectionEngine(
    settings=settings,
    database=database,
    firewall=firewall,
    sniffer=sniffer,
    detector=detector,
)

app = Flask(__name__, template_folder="templates", static_folder="static")


def _iso_from_ts(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


@app.route("/")
def index() -> str:
    return render_template(
        "index.html",
        auto_block=settings.auto_block,
        packet_logging=settings.packet_logging,
        interface=settings.interface or "default",
        db_path=str(Path(settings.db_path).resolve()),
    )


@app.route("/api/health")
def health() -> tuple[dict[str, str], int]:
    return {"status": "ok"}, 200


@app.route("/api/status")
def status() -> tuple[dict, int]:
    metrics = engine.runtime_metrics()
    payload = {
        "running": engine.is_running,
        "admin": is_admin(),
        "auto_block": settings.auto_block,
        "block_private_ips": settings.block_private_ips,
        "packet_logging": settings.packet_logging,
        "interface": settings.interface or "default",
        "last_packet_at": _iso_from_ts(metrics.get("last_packet_at")),
        "metrics": metrics,
    }
    return payload, 200


@app.route("/api/alerts")
def alerts() -> tuple[dict, int]:
    limit = request.args.get("limit", default=50, type=int)
    data = database.recent_alerts(limit=max(1, min(limit, 500)))
    return {"alerts": data}, 200


@app.route("/api/blocked")
def blocked() -> tuple[dict, int]:
    limit = request.args.get("limit", default=200, type=int)
    data = database.active_blocked_ips(limit=max(1, min(limit, 1000)))
    return {"blocked_ips": data}, 200


@app.route("/api/unblock", methods=["POST"])
def unblock() -> tuple[dict, int]:
    payload = request.get_json(silent=True) or {}
    ip = str(payload.get("ip", "")).strip()
    if not ip:
        return {"success": False, "message": "IP is required."}, 400
    success, message = engine.unblock_ip(ip)
    return {"success": success, "message": message}, 200 if success else 400


def _shutdown_engine() -> None:
    if engine.is_running:
        engine.stop()


atexit.register(_shutdown_engine)


def run() -> None:
    logger.info("Starting Flask dashboard at http://%s:%s", settings.host, settings.port)
    logger.info("Windows admin privileges: %s", "yes" if is_admin() else "no")
    if not engine.is_running:
        engine.start()
    app.run(host=settings.host, port=settings.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    run()
