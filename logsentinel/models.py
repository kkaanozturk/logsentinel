from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(slots=True)
class LogEvent:
    source: str
    event_type: str
    ip: str
    user: str
    raw_line: str


@dataclass(slots=True)
class Alert:
    rule: str
    severity: str
    ip: str
    count: int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
