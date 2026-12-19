from __future__ import annotations

import re
from logsentinel.models import LogEvent

WIN_4625_RE = re.compile(
    r"EventID=4625.*?Account=(?P<user>\S+).*?SourceIP=(?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)


def parse_windows_events(lines: list[str]) -> list[LogEvent]:
    events: list[LogEvent] = []
    for line in lines:
        m = WIN_4625_RE.search(line)
        if m:
            events.append(LogEvent("windows", "failed_logon_4625", m.group("ip"), m.group("user"), line.strip()))
    return events
