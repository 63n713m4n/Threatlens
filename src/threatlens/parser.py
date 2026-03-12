from __future__ import annotations

import json
from pathlib import Path

from .models import Event


def load_events(log_path: str | Path) -> list[Event]:
    path = Path(log_path)
    events: list[Event] = []

    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue

        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_number} in {path}") from exc

        events.append(
            Event(
                timestamp=data["timestamp"],
                src_ip=data["src_ip"],
                method=data["method"],
                path=data["path"],
                status=int(data["status"]),
                user_agent=data.get("user_agent", ""),
                username=data.get("username"),
                raw=data,
            )
        )

    return events
