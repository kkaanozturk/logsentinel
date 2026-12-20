from __future__ import annotations

from logsentinel.models import Alert


def export_ufw_commands(alerts: list[Alert]) -> str:
    ips = sorted({a.ip for a in alerts})
    return "\n".join(f"sudo ufw deny from {ip} to any" for ip in ips) + ("\n" if ips else "")


def export_windows_netsh(alerts: list[Alert]) -> str:
    ips = sorted({a.ip for a in alerts})
    lines = [
        f'netsh advfirewall firewall add rule name="LogSentinel Block {ip}" dir=in action=block remoteip={ip}'
        for ip in ips
    ]
    return "\n".join(lines) + ("\n" if lines else "")
