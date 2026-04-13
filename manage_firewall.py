from __future__ import annotations

import argparse

from ids.config import load_settings
from ids.database import Database
from ids.firewall import FirewallManager


def main() -> int:
    parser = argparse.ArgumentParser(description="Manage IDS firewall blocklist")
    parser.add_argument("action", choices=["list", "unblock"], help="Action to perform")
    parser.add_argument("--ip", help="IP address for unblock action")
    args = parser.parse_args()

    settings = load_settings()
    database = Database(settings.db_path)
    database.init()
    firewall = FirewallManager()

    if args.action == "list":
        blocked = database.active_blocked_ips(limit=1000)
        if not blocked:
            print("No active blocked IPs.")
            return 0
        for item in blocked:
            print(f"{item['ip']}\t{item['blocked_at']}\t{item['reason']}")
        return 0

    if args.action == "unblock":
        if not args.ip:
            print("--ip is required for unblock action")
            return 2
        success = firewall.unblock_ip(args.ip)
        if success.success:
            database.mark_ip_unblocked(args.ip)
            print(success.message)
            return 0
        print(success.message)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
