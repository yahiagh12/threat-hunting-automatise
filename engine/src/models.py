"""Objet Alerte — voir docs/contracts/alert-schema.md (contrat 2).

C'est la frontière entre la couche 3/5 (Yahia) et la couche 4/6 (Youssef).
Toute modification ici doit être validée par les deux.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any, Literal

Severity = Literal["low", "medium", "high", "critical"]
RuleType = Literal["hunt", "sigma", "ioc", "anomaly"]
Status = Literal["new", "in_progress", "false_positive", "closed"]

# Facteur S du scoring (§9.3)
SEVERITY_WEIGHT: dict[str, float] = {"low": 0.3, "medium": 0.5, "high": 0.8, "critical": 1.0}


@dataclass
class Observable:
    """Donnée technique enrichissable. `is_public` est décidé ICI, à
    l'extraction — BNF-07 : aucune IP privée ni nom interne ne doit
    atteindre VirusTotal, AbuseIPDB ou OTX."""

    type: Literal["ip", "domain", "hash", "url"]
    value: str
    is_public: bool = False

    def __post_init__(self) -> None:
        if self.type == "ip":
            try:
                addr = ip_address(self.value)
                self.is_public = addr.is_global
            except ValueError:
                self.is_public = False
        elif self.type == "domain":
            # un nom sans point ou en .local/.lan est interne
            self.is_public = "." in self.value and not self.value.endswith(
                (".local", ".lan", ".internal", ".corp")
            )
        elif self.type == "url":
            # Les trois API gratuites ne prennent pas d'URL dans ce projet.
            self.is_public = False
        else:  # hash — jamais identifiant interne
            self.is_public = True


@dataclass
class Alert:
    rule_id: str
    rule_type: RuleType
    title: str
    severity: Severity
    host: str
    attck: list[str] = field(default_factory=list)
    observables: list[Observable] = field(default_factory=list)
    raw_events: list[dict[str, Any]] = field(default_factory=list)

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    # Remplis par la couche 4 (Youssef)
    score: int = 0
    level: Severity = "low"
    enrichment: dict[str, Any] = field(default_factory=dict)

    status: Status = "new"

    @property
    def dedup_key(self) -> str:
        """BF-15 — déduplication. Même règle + même hôte + même signature
        d'événement = une seule alerte."""
        signature = json.dumps(
            [
                {k: e.get(k) for k in ("Image", "CommandLine", "TargetImage", "DestinationIp")}
                for e in self.raw_events
            ],
            sort_keys=True,
        )
        return hashlib.sha256(f"{self.rule_id}|{self.host}|{signature}".encode()).hexdigest()

    @property
    def public_observables(self) -> list[Observable]:
        """Les seuls observables que la couche enrichissement a le droit
        d'envoyer à une API externe (BNF-07)."""
        return [o for o in self.observables if o.is_public]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["dedup_key"] = self.dedup_key
        return d


@dataclass
class HuntRun:
    """BF-07 — historisation de chaque exécution."""

    rule_id: str
    started_at: str
    duration_ms: int
    hits: int
    alerts_created: int
    error: str | None = None
