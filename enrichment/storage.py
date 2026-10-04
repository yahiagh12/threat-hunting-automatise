from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from engine.src.db import SCHEMA  # base unique — couches 3/5 et 4/6

from .contracts import Alert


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
    """BNF-14 / BF-04 — purge au-delà de la rétention."""
    cursor = connection.execute(
        "DELETE FROM alerts WHERE created_at < ?", (before.astimezone(UTC).isoformat(),)
    )
    connection.commit()
    return cursor.rowcount


def update_alert_status(connection: sqlite3.Connection, alert_id: str, status: str) -> None:
    """BF-15 — cycle de vie de l'alerte."""
    if status not in {"new", "in_progress", "false_positive", "closed"}:
        raise ValueError(f"invalid alert status: {status}")
    cursor = connection.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
    if cursor.rowcount != 1:
        raise KeyError(f"unknown alert: {alert_id}")
    connection.commit()


def save_alert(connection: sqlite3.Connection, alert: Alert) -> None:
    """Écrit dans la table `alerts` du moteur (engine/src/db.py) — base unique.
    Le conflit se résout sur dedup_key : réenrichir une alerte connue met à jour
    son score et son contexte au lieu de créer un doublon (BF-15)."""
    connection.execute(
        "INSERT INTO alerts (id, created_at, rule_id, rule_type, title, severity, attck, "
        "host, observables, raw_events, score, level, enrichment, status, dedup_key) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(dedup_key) DO UPDATE SET score=excluded.score, level=excluded.level, "
        "enrichment=excluded.enrichment, status=excluded.status",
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
    connection.commit()


def alert_json(alert: Alert) -> dict[str, Any]:
    """BNF-12 — export JSON de l'alerte."""
    return alert.to_dict()


def save_iocs(
    connection: sqlite3.Connection,
    source: str,
    observables: list[Any],
    seen_at: datetime | None = None,
) -> int:
    timestamp = (seen_at or datetime.now(UTC)).astimezone(UTC).isoformat()
    for observable in observables:
        connection.execute(
            "INSERT INTO iocs (type, value, source, first_seen, last_seen) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(type, value, source) DO UPDATE SET last_seen = excluded.last_seen",
            (observable.type, observable.value, source, timestamp, timestamp),
        )
    connection.commit()
    return len(observables)
