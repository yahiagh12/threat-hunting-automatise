from datetime import UTC, datetime, timedelta

from enrichment.contracts import Alert, Observable
from enrichment.enrichment import EnrichmentService
from enrichment.pipeline import AlertPipeline
from enrichment.providers import AbuseIPDBClient, OTXClient, ProviderSet, VirusTotalClient
from enrichment.rate_limit import RateLimiter
from enrichment.reporting import report_context
from enrichment.retry import with_retries
from enrichment.storage import (
    alert_json,
    connect,
    get_cached,
    purge_old_alerts,
    save_alert,
    update_alert_status,
)


class FakeResponse:
    def __init__(self, payload, status=200):
        self.payload = payload
        self.status = status

    def raise_for_status(self):
        if self.status >= 400:
            raise RuntimeError(f"HTTP {self.status}")

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        response = self.responses.pop(0)
        return response() if callable(response) else response


def test_rate_limiter_and_retry_are_deterministic():
    now = [0.0]
    limiter = RateLimiter(2, 60, clock=lambda: now[0])
    assert limiter.wait() == 0
    assert limiter.wait() == 0
    assert limiter.wait() == 60
    failures = [RuntimeError("temporary"), RuntimeError("temporary"), "ok"]
    sleeps = []

    def operation():
        result = failures.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    assert with_retries(operation, sleep=sleeps.append) == "ok"
    assert sleeps == [0.5, 1.0]


def test_provider_shapes_and_routing():
    vt = VirusTotalClient(
        "vt-key",
        FakeSession(
            [
                FakeResponse(
                    {
                        "data": {
                            "attributes": {"last_analysis_stats": {"malicious": 2, "harmless": 8}}
                        }
                    }
                )
            ]
        ),
        RateLimiter(4, 60),
    )
    abuse = AbuseIPDBClient(
        "abuse-key",
        FakeSession([FakeResponse({"data": {"abuseConfidenceScore": 75}})]),
        RateLimiter(1000, 86400),
    )
    otx = OTXClient(
        "otx-key", FakeSession([FakeResponse({"pulse_info": {"count": 5}})]), RateLimiter(1, 1)
    )
    domain = Observable("domain", "example.com")
    ip = Observable("ip", "8.8.8.8")
    assert vt.lookup(domain).score == 0.2
    assert abuse.lookup(ip).score == 0.75
    assert otx.lookup(domain).score == 0.5


def test_enrichment_uses_cache_and_skips_low_scores():
    database = connect()
    now = datetime(2026, 9, 23, tzinfo=UTC)
    sessions = [
        FakeSession([FakeResponse({"data": {"attributes": {"reputation": 80}}})]),
        FakeSession([FakeResponse({"pulse_info": {"count": 1}})]),
    ]
    providers = ProviderSet(
        VirusTotalClient("vt", sessions[0], RateLimiter(4, 60)),
        AbuseIPDBClient("abuse", FakeSession([]), RateLimiter(1000, 86400)),
        OTXClient("otx", sessions[1], RateLimiter(1, 1)),
    )
    alert = Alert(
        "a1",
        "event-1",
        now,
        "vm1",
        "sysmon",
        "windows",
        "1",
        "R1",
        "Suspicious",
        "high",
        observables=[Observable("domain", "example.com")],
        score=70,
    )
    result = EnrichmentService(database, providers).enrich(alert, now=now)
    assert set(result) == {"example.com"}
    assert len(sessions[0].calls) == 1
    EnrichmentService(database, providers).enrich(alert, now=now + timedelta(hours=1))
    assert len(sessions[0].calls) == 1
    alert.score = 20
    assert EnrichmentService(database, providers).enrich(alert, now=now) == {}


def test_status_update_and_thirty_day_purge():
    database = connect()
    database.execute(
        "INSERT INTO alerts (alert_id,event_fingerprint,observed_at,host,source,system,event_id,rule_id,title,severity,technique_ids_json,observables_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            "a1",
            "e1",
            "2026-08-01T00:00:00+00:00",
            "vm1",
            "sysmon",
            "windows",
            "1",
            "R1",
            "Old",
            "low",
            "[]",
            "[]",
        ),
    )
    database.commit()
    update_alert_status(database, "a1", "closed")
    assert (
        database.execute("SELECT status FROM alerts WHERE alert_id='a1'").fetchone()[0] == "closed"
    )
    assert purge_old_alerts(database, datetime(2026, 9, 1, tzinfo=UTC)) == 1
    assert get_cached(database, "otx", "domain", "example.com") is None


def test_otx_pulse_import_and_alert_json_persistence():
    pulses = {
        "results": [
            {
                "indicators": [
                    {"type": "IPv4", "indicator": "8.8.8.8"},
                    {"type": "IPv4", "indicator": "10.0.0.1"},
                ]
            }
        ]
    }
    assert OTXClient.extract_iocs(pulses) == [Observable("ip", "8.8.8.8")]
    database = connect()
    alert = Alert(
        "a2", "event-2", datetime.now(UTC), "vm1", "sysmon", "windows", "1", "R1", "Test", "high"
    )
    save_alert(database, alert)
    assert alert_json(alert)["event_fingerprint"] == "event-2"


def test_pipeline_scores_persists_and_notifies():
    database = connect()
    notifications = []
    providers = ProviderSet(
        VirusTotalClient("vt", FakeSession([]), RateLimiter(4, 60)),
        AbuseIPDBClient("abuse", FakeSession([]), RateLimiter(1000, 86400)),
        OTXClient("otx", FakeSession([]), RateLimiter(1, 1)),
    )
    alert = Alert(
        "a3",
        "event-3",
        datetime.now(UTC),
        "vm1",
        "sysmon",
        "windows",
        "1",
        "R1",
        "Critical",
        "critical",
    )
    result = AlertPipeline(
        database, EnrichmentService(database, providers), notifier=notifications.append
    ).process(alert, 1, 1, 1, 1)
    assert result.level == "critical"
    assert notifications == [alert]
    assert database.execute("SELECT score FROM alerts WHERE alert_id='a3'").fetchone()[0] == 100


def test_report_context_reads_top_alerts_in_french_pipeline():
    database = connect()
    alert = Alert(
        "a4",
        "event-4",
        datetime.now(UTC),
        "vm1",
        "sysmon",
        "windows",
        "1",
        "R1",
        "Report",
        "high",
        technique_ids=["T1105"],
        score=70,
        level="high",
    )
    save_alert(database, alert)
    context = report_context(database)
    assert context["coverage"] == ["T1105"]
    assert context["alerts"][0]["title"] == "Report"
