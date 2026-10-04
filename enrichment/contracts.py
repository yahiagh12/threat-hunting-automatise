from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

ObservableKind = Literal["ip", "domain", "hash", "url"]
AlertStatus = Literal["new", "in_progress", "false_positive", "closed"]


@dataclass(frozen=True)
class Observable:
    kind: ObservableKind
    value: str


@dataclass
class Alert:
    alert_id: str
    event_fingerprint: str
    observed_at: datetime
    host: str
    source: str
    system: str
    event_id: str
    rule_id: str
    title: str
    severity: str
    technique_ids: list[str] = field(default_factory=list)
    observables: list[Observable] = field(default_factory=list)
    status: AlertStatus = "new"
    score: float | None = None
    level: str | None = None
    enrichment: dict[str, object] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.observed_at.tzinfo is None:
            raise ValueError("observed_at must include a timezone")
        self.observed_at = self.observed_at.astimezone(UTC)
        if self.status not in {"new", "in_progress", "false_positive", "closed"}:
            raise ValueError(f"invalid alert status: {self.status}")
