from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .contracts import Alert

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    event_fingerprint TEXT NOT NULL UNIQUE,
    observed_at TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT NOT NULL,
    system TEXT NOT NULL,
    event_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    technique_ids_json TEXT NOT NULL,
    observables_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'in_progress', 'false_positive', 'closed')),
    score REAL,
    level TEXT,
    enrichment_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS enrichment_cache (
    provider TEXT NOT NULL,
    observable_type TEXT NOT NULL,
    observable_value TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    response_json TEXT NOT NULL,
    PRIMARY KEY (provider, observable_type, observable_value)
);
CREATE TABLE IF NOT EXISTS iocs (
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (kind, value, source)
);
"""


def connect(database: str | Path = ":memory:") -> sqlite3.Connection:
    connection = sqlite3.connect(database)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    return connection


def get_cached(
    connection: sqlite3.Connection,
    provider: str,
    observable_type: str,
    observable_value: str,
    now: datetime | None = None,
    ttl: timedelta = timedelta(hours=24),
) -> dict[str, Any] | None:
    current = (now or datetime.now(UTC)).astimezone(UTC)
    row = connection.execute(
        "SELECT fetched_at, response_json FROM enrichment_cache "
        "WHERE provider = ? AND observable_type = ? AND observable_value = ?",
        (provider, observable_type, observable_value),
    ).fetchone()
    if row is None:
        return None
    fetched_at = datetime.fromisoformat(row["fetched_at"])
    if fetched_at.tzinfo is None or current - fetched_at.astimezone(UTC) > ttl:
        return None
    return json.loads(row["response_json"])


def put_cached(
    connection: sqlite3.Connection,
    provider: str,
    observable_type: str,
    observable_value: str,
    response: dict[str, Any],
    fetched_at: datetime | None = None,
) -> None:
    timestamp = (fetched_at or datetime.now(UTC)).astimezone(UTC)
    connection.execute(
        "INSERT INTO enrichment_cache "
        "(provider, observable_type, observable_value, fetched_at, response_json) "
        "VALUES (?, ?, ?, ?, ?) ON CONFLICT(provider, observable_type, observable_value) "
        "DO UPDATE SET fetched_at = excluded.fetched_at, response_json = excluded.response_json",
        (provider, observable_type, observable_value, timestamp.isoformat(), json.dumps(response)),
    )
    connection.commit()


def purge_old_alerts(connection: sqlite3.Connection, before: datetime) -> int:
    cursor = connection.execute(
        "DELETE FROM alerts WHERE observed_at < ?", (before.astimezone(UTC).isoformat(),)
    )
    connection.commit()
    return cursor.rowcount


def update_alert_status(connection: sqlite3.Connection, alert_id: str, status: str) -> None:
    if status not in {"new", "in_progress", "false_positive", "closed"}:
        raise ValueError(f"invalid alert status: {status}")
    cursor = connection.execute(
        "UPDATE alerts SET status = ? WHERE alert_id = ?", (status, alert_id)
    )
    if cursor.rowcount != 1:
        raise KeyError(f"unknown alert: {alert_id}")
    connection.commit()


def save_alert(connection: sqlite3.Connection, alert: Alert) -> None:
    connection.execute(
        "INSERT INTO alerts (alert_id, event_fingerprint, "
        "observed_at, host, source, system, event_id, "
        "rule_id, title, severity, technique_ids_json, observables_json, "
        "status, score, level, enrichment_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(event_fingerprint) DO UPDATE SET score=excluded.score, level=excluded.level, "
        "enrichment_json=excluded.enrichment_json, status=excluded.status",
        (
            alert.alert_id,
            alert.event_fingerprint,
            alert.observed_at.isoformat(),
            alert.host,
            alert.source,
            alert.system,
            alert.event_id,
            alert.rule_id,
            alert.title,
            alert.severity,
            json.dumps(alert.technique_ids),
            json.dumps([{"kind": item.kind, "value": item.value} for item in alert.observables]),
            alert.status,
            alert.score,
            alert.level,
            json.dumps(alert.enrichment),
        ),
    )
    connection.commit()


def alert_json(alert: Alert) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "event_fingerprint": alert.event_fingerprint,
        "observed_at": alert.observed_at.isoformat(),
        "host": alert.host,
        "source": alert.source,
        "system": alert.system,
        "event_id": alert.event_id,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "severity": alert.severity,
        "technique_ids": alert.technique_ids,
        "observables": [{"kind": item.kind, "value": item.value} for item in alert.observables],
        "status": alert.status,
        "score": alert.score,
        "level": alert.level,
        "enrichment": alert.enrichment,
    }


def save_iocs(
    connection: sqlite3.Connection,
    source: str,
    observables: list[Any],
    seen_at: datetime | None = None,
) -> int:
    timestamp = (seen_at or datetime.now(UTC)).astimezone(UTC).isoformat()
    for observable in observables:
        connection.execute(
            "INSERT INTO iocs (kind, value, source, first_seen, last_seen) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(kind, value, source) DO UPDATE SET last_seen = excluded.last_seen",
            (observable.kind, observable.value, source, timestamp, timestamp),
        )
    connection.commit()
    return len(observables)
