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

from datetime import timedelta

# --- Threat-intel factor (layer 4) for scoring --------------------------------
# Built once and reused. Enriches only PUBLIC observables (BNF-07), best-effort and
# cached; returns 0.0 when the enrichment layer, keys, or public observables are absent.
_TI_PROVIDERS = None
_TI_READY = False


def _ti_providers():
    global _TI_PROVIDERS, _TI_READY
    if _TI_READY:
        return _TI_PROVIDERS
    _TI_READY = True
    try:
        import requests
        from enrichment.config import Settings
        from enrichment.providers import (ProviderSet, VirusTotalClient,
                                           AbuseIPDBClient, OTXClient)
        s = Settings.from_environment()
        if not (s.virustotal_api_key or s.abuseipdb_api_key or s.otx_api_key):
            _TI_PROVIDERS = None
        else:
            sess = requests.Session()
            _TI_PROVIDERS = ProviderSet(
                VirusTotalClient(s.virustotal_api_key, sess),
                AbuseIPDBClient(s.abuseipdb_api_key, sess),
                OTXClient(s.otx_api_key, sess),
            )
    except Exception:
        _TI_PROVIDERS = None
    return _TI_PROVIDERS


_TI_CACHE = None


def _ti_cache():
    """A dedicated sqlite cache with the enrichment layer's own schema (not the engine
    DB, whose enrichment_cache columns may differ)."""
    global _TI_CACHE
    if _TI_CACHE is None:
        try:
            import os
            from enrichment.storage import connect
            _TI_CACHE = connect(os.path.expanduser("~/evidence/ti-cache.db"))
        except Exception:
            _TI_CACHE = False
    return _TI_CACHE or None


def _threat_intel_factor(observables, db) -> float:
    """Max reputation (0-1) across this host's PUBLIC observables, cached. Best-effort:
    returns 0.0 when there are no public observables, no providers, or on any error."""
    providers = _ti_providers()
    if providers is None:
        return 0.0
    public = [o for o in observables if getattr(o, "is_public", False)]
    if not public:
        return 0.0
    conn = _ti_cache()
    try:
        from enrichment.storage import get_cached, put_cached
        from datetime import datetime, UTC
        best = 0.0
        now = datetime.now(UTC)
        for obs in public[:10]:
            for provider in providers.for_observable(obs):
                rep = None
                if conn is not None:
                    try:
                        rep = get_cached(conn, provider.provider, obs.type, obs.value, now=now)
                    except Exception:
                        rep = None
                if rep is None:
                    try:
                        r = provider.lookup(obs)
                        rep = {"score": r.score}
                        if conn is not None:
                            put_cached(conn, provider.provider, obs.type, obs.value, rep, fetched_at=now)
                    except Exception:
                        continue
                if isinstance(rep.get("score"), (int, float)):
                    best = max(best, float(rep["score"]))
        return min(1.0, best)
    except Exception:
        return 0.0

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
                rarity = 1.0 if hits <= 2 else 0.6 if hits <= 10 else 0.3
                # corroboration: other distinct rules that alerted on this host in the last
                # hour. 0 -> 0.0, 1 other -> 0.5, 2 -> 0.8, 3+ -> 1.0.
                try:
                    since = (started - timedelta(hours=1)).isoformat()
                    others = db.distinct_rules_on_host(host, since, exclude_rule=detection.rule_id)
                    corroboration = {0: 0.0, 1: 0.5, 2: 0.8}.get(others, 1.0)
                except Exception:
                    corroboration = 0.0
                # threat-intel: reputation of this host's public observables (best-effort)
                threat_intel = _threat_intel_factor(observables, db)
                try:
                    alert.score, alert.level = calculate_score(
                        severity=detection.severity,
                        threat_intel=threat_intel,
                        criticality=HOST_CRITICALITY.get(host, 0.4),
                        rarity=rarity,
                        corroboration=corroboration,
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
