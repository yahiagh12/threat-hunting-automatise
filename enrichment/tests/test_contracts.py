import sqlite3
from datetime import UTC, datetime

import pytest

from enrichment.contracts import Alert
from enrichment.loki import parse_json_log_line
from enrichment.scoring import calculate_score
from enrichment.security import is_external_safe_observable
from enrichment.storage import connect


def test_loki_requires_exact_string_labels():
    payload = parse_json_log_line(
        '{"host":"vm1","source":"sysmon","system":"windows","event_id":"1"}'
    )
    assert payload["event_id"] == "1"
    with pytest.raises(ValueError):
        parse_json_log_line('{"host":"vm1","source":"sysmon","system":"windows","event_id":1}')


def test_private_data_is_blocked_at_external_boundary():
    assert not is_external_safe_observable("ip", "192.168.1.10")
    assert not is_external_safe_observable("domain", "server.internal")
    assert not is_external_safe_observable("url", "https://public.example")
    assert is_external_safe_observable("ip", "8.8.8.8")
    assert is_external_safe_observable("domain", "public.example")


def test_alert_schema_enforces_lifecycle_and_deduplication():
    database = connect()
    database.execute(
        "INSERT INTO alerts (alert_id, event_fingerprint, observed_at, host, source, system, event_id, rule_id, title, severity, technique_ids_json, observables_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "a1",
            "event-1",
            "2026-09-23T00:00:00+00:00",
            "vm1",
            "sysmon",
            "windows",
            "1",
            "R1",
            "Test",
            "high",
            "[]",
            "[]",
        ),
    )
    with pytest.raises(sqlite3.IntegrityError):
        database.execute(
            "INSERT INTO alerts (alert_id, event_fingerprint, observed_at, host, source, system, event_id, rule_id, title, severity, technique_ids_json, observables_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "a2",
                "event-1",
                "2026-09-23T00:00:00+00:00",
                "vm1",
                "sysmon",
                "windows",
                "1",
                "R1",
                "Duplicate",
                "high",
                "[]",
                "[]",
            ),
        )
    with pytest.raises(ValueError):
        Alert(
            "a3",
            "event-3",
            datetime.now(UTC),
            "vm1",
            "sysmon",
            "windows",
            "1",
            "R1",
            "Bad",
            "high",
            status="invalid",
        )


def test_documented_score_and_level():
    score, level = calculate_score("critical", 1, 1, 1, 1)
    assert score == 100
    assert level == "critical"
