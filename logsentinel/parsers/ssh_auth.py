from __future__ import annotations

import re
from logsentinel.models import LogEvent

FAILED_PW_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)


def parse_auth_lines(lines: list[str]) -> list[LogEvent]:
    events: list[LogEvent] = []
    for line in lines:
        m = FAILED_PW_RE.search(line)
        if m:
            events.append(LogEvent("ssh", "failed_password", m.group("ip"), m.group("user"), line.strip()))
            continue
        m2 = INVALID_USER_RE.search(line)
        if m2:
            events.append(LogEvent("ssh", "invalid_user", m2.group("ip"), m2.group("user"), line.strip()))
    return events
