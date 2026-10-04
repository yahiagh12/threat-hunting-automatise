from __future__ import annotations

import json
from typing import Any

REQUIRED_LABELS = ("host", "source", "system", "event_id")


def parse_json_log_line(line: str) -> dict[str, Any]:
    """Parse one complete Loki JSON line and validate the frozen labels."""
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError("log line is not valid JSON") from exc

    if not isinstance(payload, dict):
        raise TypeError("log line must contain a JSON object")

    for label in REQUIRED_LABELS:
        value = payload.get(label)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"required label {label!r} must be a non-empty string")
    return payload
