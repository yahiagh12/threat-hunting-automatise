import sqlite3

import pytest

from enrichment.loki import parse_json_log_line
from enrichment.scoring import calculate_score
from enrichment.security import is_external_safe_observable
from enrichment.storage import connect, update_alert_status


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
        "INSERT INTO alerts (id, created_at, rule_id, rule_type, title, severity, attck, host, observables, raw_events, dedup_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "a1",
            "2026-09-23T00:00:00+00:00",
            "R1",
            "sigma",
            "Test",
            "high",
            "[]",
            "vm1",
            "[]",
            "[]",
            "fingerprint-1",
        ),
    )
    with pytest.raises(sqlite3.IntegrityError):
        database.execute(
            "INSERT INTO alerts (id, created_at, rule_id, rule_type, title, severity, attck, host, observables, raw_events, dedup_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "a2",
                "2026-09-23T00:00:00+00:00",
                "R1",
                "sigma",
                "Duplicate",
                "high",
                "[]",
                "vm1",
                "[]",
                "[]",
                "fingerprint-1",  # même dedup_key que a1 -> doit échouer (BF-15)
            ),
        )
    # Le schéma du moteur type le statut via Literal : la validation se fait
    # à la base (contrainte CHECK) et par update_alert_status(), pas au __init__.
    with pytest.raises(ValueError):
        update_alert_status(connect(), "a3", "invalid")


def test_documented_score_and_level():
    score, level = calculate_score("critical", 1, 1, 1, 1)
    assert score == 100
    assert level == "critical"
