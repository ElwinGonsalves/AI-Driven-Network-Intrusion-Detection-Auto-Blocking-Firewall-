from __future__ import annotations

import ctypes
import ipaddress
import logging
import subprocess
from dataclasses import dataclass

from ids.models import BlockResult

logger = logging.getLogger(__name__)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _is_public_ip(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (
        address.is_private
        or address.is_loopback
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or address.is_link_local
    )


@dataclass(slots=True)
class FirewallRuleNames:
    inbound: str
    outbound: str


class FirewallManager:
    def __init__(self) -> None:
        self._blocked_cache: set[str] = set()

    def set_existing_blocks(self, blocked_ips: list[str]) -> None:
        self._blocked_cache = set(blocked_ips)

    @staticmethod
    def _rule_names_for_ip(ip: str) -> FirewallRuleNames:
        ip_slug = ip.replace(":", "_").replace(".", "_")
        return FirewallRuleNames(
            inbound=f"AI_NIDS_BLOCK_IN_{ip_slug}",
            outbound=f"AI_NIDS_BLOCK_OUT_{ip_slug}",
        )

    @staticmethod
    def _run_netsh(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["netsh", "advfirewall", "firewall", *args],
            text=True,
            capture_output=True,
            check=False,
            timeout=20,
        )

    def block_ip(self, ip: str, allow_private: bool = False) -> BlockResult:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return BlockResult(False, f"Invalid IP: {ip}", [])

        if not allow_private and not _is_public_ip(ip):
            return BlockResult(
                False,
                f"Skipping non-public IP: {ip}",
                [],
                already_blocked=False,
            )

        if ip in self._blocked_cache:
            names = self._rule_names_for_ip(ip)
            return BlockResult(
                True,
                f"{ip} already blocked",
                [names.inbound, names.outbound],
                already_blocked=True,
            )

        if not is_admin():
            return BlockResult(
                False,
                "Admin privileges are required to add firewall rules.",
                [],
            )

        names = self._rule_names_for_ip(ip)
        in_result = self._run_netsh(
            [
                "add",
                "rule",
                f"name={names.inbound}",
                "dir=in",
                "action=block",
                f"remoteip={ip}",
                "enable=yes",
            ]
        )
        out_result = self._run_netsh(
            [
                "add",
                "rule",
                f"name={names.outbound}",
                "dir=out",
                "action=block",
                f"remoteip={ip}",
                "enable=yes",
            ]
        )

        if in_result.returncode == 0 and out_result.returncode == 0:
            self._blocked_cache.add(ip)
            logger.warning("Blocked attacker IP %s via Windows Firewall", ip)
            return BlockResult(
                True,
                f"Blocked {ip} in Windows Firewall",
                [names.inbound, names.outbound],
            )

        error_text = " | ".join(
            part.strip()
            for part in [
                in_result.stdout,
                in_result.stderr,
                out_result.stdout,
                out_result.stderr,
            ]
            if part and part.strip()
        )
        return BlockResult(False, f"Failed to block {ip}: {error_text}", [])

    def unblock_ip(self, ip: str) -> BlockResult:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return BlockResult(False, f"Invalid IP: {ip}", [])

        if not is_admin():
            return BlockResult(
                False,
                "Admin privileges are required to remove firewall rules.",
                [],
            )

        names = self._rule_names_for_ip(ip)
        in_result = self._run_netsh(
            [
                "delete",
                "rule",
                f"name={names.inbound}",
            ]
        )
        out_result = self._run_netsh(
            [
                "delete",
                "rule",
                f"name={names.outbound}",
            ]
        )

        success_codes = {0, 1}
        if in_result.returncode in success_codes and out_result.returncode in success_codes:
            self._blocked_cache.discard(ip)
            return BlockResult(
                True,
                f"Unblocked {ip}",
                [names.inbound, names.outbound],
            )

        error_text = " | ".join(
            part.strip()
            for part in [
                in_result.stdout,
                in_result.stderr,
                out_result.stdout,
                out_result.stderr,
            ]
            if part and part.strip()
        )
        return BlockResult(False, f"Failed to unblock {ip}: {error_text}", [])
