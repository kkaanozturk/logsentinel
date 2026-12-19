from __future__ import annotations

from collections import Counter, defaultdict
from logsentinel.models import Alert, LogEvent


def detect_anomalies(
    events: list[LogEvent],
    ssh_threshold: int = 5,
    web_threshold: int = 10,
    win_threshold: int = 5,
) -> list[Alert]:
    alerts: list[Alert] = []
    by_source_ip: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for ev in events:
        by_source_ip[(ev.source, ev.ip)].append(ev)

    for (source, ip), evs in sorted(by_source_ip.items()):
        count = len(evs)
        if source == "ssh" and count >= ssh_threshold:
            users = sorted({e.user for e in evs})
            alerts.append(Alert(
                "LS-SSH-BRUTE", "HIGH", ip, count,
                f"{count} failed SSH auth attempts targeting users: {', '.join(users[:5])}"
            ))
        elif source == "windows" and count >= win_threshold:
            users = sorted({e.user for e in evs})
            alerts.append(Alert(
                "LS-WIN-4625", "HIGH", ip, count,
                f"{count} Windows 4625 failed logons targeting: {', '.join(users[:5])}"
            ))
        elif source == "web":
            probes = [e for e in evs if e.event_type == "suspicious_probe"]
            if len(probes) >= 3:
                alerts.append(Alert(
                    "LS-WEB-SCAN", "MEDIUM", ip, len(probes),
                    f"{len(probes)} suspicious path probes detected"
                ))
            elif count >= web_threshold:
                alerts.append(Alert(
                    "LS-WEB-4XX", "MEDIUM", ip, count,
                    f"{count} HTTP 4xx errors from {ip}"
                ))

    return alerts


def top_offenders(events: list[LogEvent], limit: int = 10) -> list[tuple[str, int]]:
    return Counter(e.ip for e in events).most_common(limit)
