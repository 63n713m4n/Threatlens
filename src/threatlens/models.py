from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class Event:
    timestamp: str
    src_ip: str
    method: str
    path: str
    status: int
    user_agent: str
    username: str | None = None
    raw: dict = field(default_factory=dict)


@dataclass(slots=True)
class Finding:
    timestamp: str
    src_ip: str
    severity: str
    rule: str
    reason: str
    path: str
    username: str | None = None

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "src_ip": self.src_ip,
            "severity": self.severity,
            "rule": self.rule,
            "reason": self.reason,
            "path": self.path,
            "username": self.username,
        }
