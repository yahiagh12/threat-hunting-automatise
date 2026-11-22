"""Détection d'anomalies — Isolation Forest (BF-16, couche 3 « Should »).

Complément non supervisé aux règles de signature : au lieu de chercher une TTP
connue, on apprend le profil *normal* d'activité du laboratoire (le mélange de
sources par tranche de temps) et on signale les tranches statistiquement
inhabituelles — une rafale PowerShell + Security simultanée, un pic d'échecs SSH,
un silence anormal, etc.

Chaque tranche est un vecteur = nombre d'événements par source sur la fenêtre.
Isolation Forest est entraîné sur l'historique récent (toutes les tranches sauf
la dernière) puis note la ou les tranches les plus récentes. Une tranche jugée
aberrante crée une alerte `rule_type="anomaly"`, scorée et dédupliquée comme les
autres.

BNF-09 : ne lève jamais. Historique insuffisant ou scikit-learn absent => on
journalise et on renvoie 0 alerte.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from .models import Alert

if TYPE_CHECKING:
    from .db import Database
    from .loki import LokiClient

log = logging.getLogger(__name__)

# Sources suivies — l'ordre fixe les colonnes du vecteur de caractéristiques.
# `ir_response` est exclu : c'est notre propre moteur qui l'écrit, le compter
# créerait une boucle de rétroaction.
FEATURE_SOURCES = ["sysmon", "winsecurity", "powershell", "auditd", "authlog", "syslog", "nginx", "suricata"]

BUCKET_S = 120          # granularité d'une tranche
LOOKBACK_S = 6 * 3600   # historique d'entraînement
MIN_SAMPLES = 15        # en dessous, pas assez d'historique pour un modèle crédible
CONTAMINATION = 0.08    # part attendue d'aberrations (réglable)
SCORE_RECENT_N = 2      # nombre de tranches récentes notées


def _aligned_matrix(loki: "LokiClient") -> tuple[list[int], list[list[float]]]:
    """Interroge Loki et renvoie (horodatages triés, lignes de vecteurs alignés
    sur FEATURE_SOURCES). Une tranche manquante pour une source compte 0."""
    per_source: dict[str, dict[int, float]] = {}
    for source in FEATURE_SOURCES:
        q = f'sum(count_over_time({{source="{source}"}}[{BUCKET_S}s]))'
        result = loki.metric_range(q, LOOKBACK_S, BUCKET_S)
        if not result.ok:
            log.warning("anomaly: requête Loki en échec pour source=%s : %s", source, result.error)
            per_source[source] = {}
            continue
        # une seule série (pas de `by`), ou vide
        per_source[source] = result.series[0]["points"] if result.series else {}

    timestamps = sorted({ts for pts in per_source.values() for ts in pts})
    rows = [[per_source[s].get(ts, 0.0) for s in FEATURE_SOURCES] for ts in timestamps]
    return timestamps, rows


def detect_anomalies(loki: "LokiClient", db: "Database") -> int:
    """Entraîne Isolation Forest sur l'historique et note les tranches récentes.
    Renvoie le nombre d'alertes créées. Ne lève jamais."""
    try:
        from sklearn.ensemble import IsolationForest
    except Exception as exc:  # noqa: BLE001
        log.warning("anomaly: scikit-learn indisponible (%s) — étape ignorée", exc)
        return 0

    try:
        timestamps, rows = _aligned_matrix(loki)
    except Exception as exc:  # noqa: BLE001
        log.warning("anomaly: construction de la matrice en échec (%s)", exc)
        return 0

    if len(rows) < MIN_SAMPLES:
        log.info("anomaly: historique insuffisant (%d tranches < %d) — ignoré", len(rows), MIN_SAMPLES)
        return 0

    # entraîne sur tout sauf les tranches récentes, note les récentes
    n_recent = min(SCORE_RECENT_N, len(rows) - MIN_SAMPLES + 1)
    train, recent = rows[:-n_recent], rows[-n_recent:]
    recent_ts = timestamps[-n_recent:]

    try:
        model = IsolationForest(
            n_estimators=100, contamination=CONTAMINATION, random_state=42
        )
        model.fit(train)
        predictions = model.predict(recent)       # -1 = anomalie, 1 = normal
        scores = model.score_samples(recent)      # plus bas = plus anormal
    except Exception as exc:  # noqa: BLE001
        log.warning("anomaly: entraînement/notation en échec (%s)", exc)
        return 0

    created = 0
    for ts, pred, raw_score, vector in zip(recent_ts, predictions, scores, recent, strict=False):
        if pred != -1:
            continue
        dominant = max(zip(FEATURE_SOURCES, vector, strict=False), key=lambda kv: kv[1])
        total = int(sum(vector))
        when = datetime.fromtimestamp(ts, tz=UTC).isoformat()
        counts = {s: int(v) for s, v in zip(FEATURE_SOURCES, vector, strict=False) if v}
        log.info("anomaly: tranche %s aberrante (score=%.3f, dominante=%s, total=%d)",
                 when, raw_score, dominant[0], total)

        alert = Alert(
            rule_id="anomaly-isoforest",
            rule_type="anomaly",
            title=f"Activité anormale (dominante : {dominant[0]})",
            severity="medium",
            host="lab",   # anomalie multi-hôtes agrégée sur le laboratoire
            attck=[],
            observables=[],
            raw_events=[{
                "detector": "IsolationForest",
                "bucket": when,
                "iforest_score": round(float(raw_score), 4),
                "total_events": total,
                "by_source": counts,
            }],
        )
        # l'anomalie ne porte pas d'IOC externe : score = sévérité + rareté, TI/corrob 0
        try:
            from enrichment.scoring import calculate_score
            alert.score, alert.level = calculate_score(
                severity="medium", threat_intel=0.0, criticality=0.5,
                rarity=1.0, corroboration=0.0,
            )
            alert.score = int(round(alert.score))
        except Exception:  # noqa: BLE001
            pass

        if db.insert_alert(alert):
            created += 1

    if created:
        db.audit("anomaly_run", f"{created} anomalie(s) sur {n_recent} tranche(s) récente(s)")
    return created
