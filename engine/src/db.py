"""État applicatif en SQLite (BF-04, BF-07, BF-15, BNF-16).

Base embarquée, aucun serveur — choix justifié au tableau 8 du cahier
des charges. Schéma partagé avec la couche enrichissement de Youssef :
voir docs/contracts/alert-schema.md.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC
from pathlib import Path
from typing import Any

from .models import Alert, HuntRun

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id            TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    rule_id       TEXT NOT NULL,
    rule_type     TEXT NOT NULL,
    title         TEXT NOT NULL,
    severity      TEXT NOT NULL,
    attck         TEXT NOT NULL,          -- JSON
    host          TEXT NOT NULL,
    observables   TEXT NOT NULL,          -- JSON
    raw_events    TEXT NOT NULL,          -- JSON
    score         INTEGER NOT NULL DEFAULT 0,
    level         TEXT NOT NULL DEFAULT 'low',
    enrichment    TEXT NOT NULL DEFAULT '{}',   -- JSON, écrit par la couche 4
    status        TEXT NOT NULL DEFAULT 'new',
    dedup_key     TEXT NOT NULL UNIQUE     -- BF-15
);
CREATE INDEX IF NOT EXISTS idx_alerts_score  ON alerts(score DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_host   ON alerts(host);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);

-- BF-07 : historisation de chaque exécution
CREATE TABLE IF NOT EXISTS hunt_runs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id        TEXT NOT NULL,
    started_at     TEXT NOT NULL,
    duration_ms    INTEGER NOT NULL,
    hits           INTEGER NOT NULL,
    alerts_created INTEGER NOT NULL,
    error          TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_rule ON hunt_runs(rule_id, started_at DESC);

-- BF-09 : cache de réputation, TTL 24 h (couche 4, Youssef).
-- Clé en trois parties : un même texte peut être une IP pour un fournisseur
-- et un domaine pour un autre.
CREATE TABLE IF NOT EXISTS enrichment_cache (
    provider         TEXT NOT NULL,
    observable_type  TEXT NOT NULL,
    observable_value TEXT NOT NULL,
    fetched_at       TEXT NOT NULL,
    response_json    TEXT NOT NULL,
    PRIMARY KEY (provider, observable_type, observable_value)
);

-- BF-08 : IOC importés depuis AlienVault OTX
CREATE TABLE IF NOT EXISTS iocs (
    type       TEXT NOT NULL,
    value      TEXT NOT NULL,
    source     TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (type, value, source)
);

-- BNF-16 : journal d'audit
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         TEXT NOT NULL,
    action     TEXT NOT NULL,
    detail     TEXT
);
"""


class Database:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def insert_alert(self, alert: Alert) -> bool:
        """Retourne False si l'alerte est un doublon (BF-15)."""
        try:
            self.conn.execute(
                """INSERT INTO alerts
                   (id, created_at, rule_id, rule_type, title, severity, attck, host,
                    observables, raw_events, score, level, enrichment, status, dedup_key)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    alert.id,
                    alert.created_at,
                    alert.rule_id,
                    alert.rule_type,
                    alert.title,
                    alert.severity,
                    json.dumps(alert.attck),
                    alert.host,
                    json.dumps([o.__dict__ for o in alert.observables]),
                    json.dumps(alert.raw_events),
                    alert.score,
                    alert.level,
                    json.dumps(alert.enrichment),
                    alert.status,
                    alert.dedup_key,
                ),
            )
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def record_run(self, run: HuntRun) -> None:
        self.conn.execute(
            """INSERT INTO hunt_runs (rule_id, started_at, duration_ms, hits, alerts_created, error)
               VALUES (?,?,?,?,?,?)""",
            (run.rule_id, run.started_at, run.duration_ms, run.hits, run.alerts_created, run.error),
        )
        self.conn.commit()

    def audit(self, action: str, detail: str | None = None) -> None:
        from datetime import datetime

        self.conn.execute(
            "INSERT INTO audit_log (at, action, detail) VALUES (?,?,?)",
            (datetime.now(UTC).isoformat(), action, detail),
        )
        self.conn.commit()

    def top_alerts(self, limit: int = 10) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM alerts ORDER BY score DESC, created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, int]:
        c = self.conn.execute
        return {
            "alerts": c("SELECT COUNT(*) FROM alerts").fetchone()[0],
            "runs": c("SELECT COUNT(*) FROM hunt_runs").fetchone()[0],
            "failed_runs": c("SELECT COUNT(*) FROM hunt_runs WHERE error IS NOT NULL").fetchone()[
                0
            ],
        }

    def distinct_rules_on_host(self, host: str, since_iso: str, exclude_rule: str | None = None) -> int:
        """Combien de règles DISTINCTES (hors `exclude_rule`) ont déjà alerté sur cet hôte
        depuis `since_iso`. Sert au facteur de corroboration du scoring : plusieurs
        détections indépendantes sur le même hôte renforcent la confiance."""
        q = "SELECT COUNT(DISTINCT rule_id) FROM alerts WHERE host = ? AND created_at >= ?"
        params: list[Any] = [host, since_iso]
        if exclude_rule:
            q += " AND rule_id != ?"
            params.append(exclude_rule)
        return int(self.conn.execute(q, params).fetchone()[0])

    def close(self) -> None:
        self.conn.close()
