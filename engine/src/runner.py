"""Exécution d'une détection : requête Loki -> alertes en base.

Extraction des observables : c'est ici que BNF-07 est appliqué. Un
observable interne (IP privée, nom d'hôte du laboratoire) est marqué
is_public=False par Observable.__post_init__ et ne sera jamais envoyé
à une API externe par la couche 4.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

from .db import Database
from .loki import LokiClient
from .models import Alert, HuntRun, Observable
from .rules import Detection

try:
    from enrichment.scoring import calculate_score  # single source of the scoring formula
except Exception:
    calculate_score = None

# Asset criticality (the "criticite" factor of the 0-100 score).
HOST_CRITICALITY = {"vm1-win": 1.0, "vm2-linux": 0.6, "vm3-platform": 0.3}

# Champs d'où extraire les observables (schéma Sysmon — contrat 1)
IP_FIELDS = ("DestinationIp", "SourceIp")
DOMAIN_FIELDS = ("DestinationHostname", "QueryName")
HASH_FIELDS = ("Hashes", "Hash", "md5", "sha256")


def extract_observables(event: dict[str, Any]) -> list[Observable]:
    observables: list[Observable] = []
    for field in IP_FIELDS:
        if value := event.get(field):
            observables.append(Observable(type="ip", value=str(value)))
    for field in DOMAIN_FIELDS:
        if value := event.get(field):
            observables.append(Observable(type="domain", value=str(value)))
    for field in HASH_FIELDS:
        if value := event.get(field):
            for part in str(value).split(","):
                digest = part.split("=")[-1].strip()
                if len(digest) in (32, 40, 64):
                    observables.append(Observable(type="hash", value=digest))
    # déduplication
    seen: set[tuple[str, str]] = set()
    unique: list[Observable] = []
    for o in observables:
        if (o.type, o.value) not in seen:
            seen.add((o.type, o.value))
            unique.append(o)
    return unique


def run_detection(
    detection: Detection,
    window_seconds: int,
    threshold: int,
    loki: LokiClient,
    db: Database,
) -> HuntRun:
    """Exécute une détection et écrit les alertes. Ne lève jamais (BNF-09)."""
    started = datetime.now(UTC)
    t0 = time.perf_counter()

    result = loki.query_range(detection.query, window_seconds)
    elapsed_ms = int((time.perf_counter() - t0) * 1000)

    if not result.ok:
        run = HuntRun(detection.rule_id, started.isoformat(), elapsed_ms, 0, 0, result.error)
        db.record_run(run)
        return run

    hits = len(result.entries)
    created = 0

    if hits >= threshold:
        # une alerte par hôte — évite une alerte par ligne de journal
        by_host: dict[str, list[dict[str, Any]]] = {}
        for entry in result.entries:
            host = entry.get("_labels", {}).get("host", "inconnu")
            by_host.setdefault(host, []).append(entry)

        for host, events in by_host.items():
            observables: list[Observable] = []
            for event in events[:50]:  # borne : pas 1000 observables
                observables.extend(extract_observables(event))

            alert = Alert(
                rule_id=detection.rule_id,
                rule_type=detection.rule_type,
                title=detection.title,
                severity=detection.severity,  # type: ignore[arg-type]
                host=host,
                attck=detection.attck,
                observables=observables,
                raw_events=events[:10],  # échantillon pour l'analyste
            )
            if calculate_score is not None:
                # severity + criticality + rarity from what the engine knows now;
                # threat-intel and corroboration stay 0 (raised later by enrichment
                # / cross-rule correlation).
                rarity = 1.0 if hits <= 2 else 0.6 if hits <= 10 else 0.3
                try:
                    alert.score, alert.level = calculate_score(
                        severity=detection.severity,
                        threat_intel=0.0,
                        criticality=HOST_CRITICALITY.get(host, 0.4),
                        rarity=rarity,
                        corroboration=0.0,
                    )
                    alert.score = int(round(alert.score))
                except Exception:
                    pass  # scoring must never block persistence

            if db.insert_alert(alert):
                created += 1

    run = HuntRun(detection.rule_id, started.isoformat(), elapsed_ms, hits, created)
    db.record_run(run)
    db.audit("detection_run", f"{detection.rule_id} · {hits} hits · {created} alertes")
    return run
