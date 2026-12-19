from __future__ import annotations

import re
from logsentinel.models import LogEvent

ACCESS_RE = re.compile(
    r'^(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?P<method>[A-Z]+)\s+(?P<path>[^"\s]+)\s+[^"]+"\s+(?P<status>\d{3})'
)
SUSPICIOUS_PATHS = ("/.env", "/wp-login.php", "/phpmyadmin", "/.git/config", "/admin", "/cgi-bin/")


def parse_web_lines(lines: list[str]) -> list[LogEvent]:
    events: list[LogEvent] = []
    for line in lines:
        m = ACCESS_RE.match(line.strip())
        if not m:
            continue
        ip = m.group("ip")
        path = m.group("path").lower()
        status = int(m.group("status"))
        if any(s in path for s in SUSPICIOUS_PATHS):
            events.append(LogEvent("web", "suspicious_probe", ip, path, line.strip()))
        elif status in (401, 403, 404):
            events.append(LogEvent("web", f"http_{status}", ip, path, line.strip()))
    return events
