from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import requests

from .contracts import Observable
from .rate_limit import RateLimiter
from .retry import with_retries
from .security import is_external_safe_observable


@dataclass(frozen=True)
class Reputation:
    provider: str
    observable: Observable
    score: float
    raw: dict[str, Any]


class HttpProvider:
    def __init__(
        self,
        api_key: str,
        session: requests.Session | None = None,
        limiter: RateLimiter | None = None,
    ):
        self.api_key = api_key
        self.session = session or requests.Session()
        self.limiter = limiter or RateLimiter(1, 1)

    def get_json(self, url: str, **kwargs: Any) -> dict[str, Any]:
        def request() -> dict[str, Any]:
            self.limiter.acquire()
            response = self.session.get(url, timeout=15, **kwargs)
            response.raise_for_status()
            payload = response.json()
            if not isinstance(payload, dict):
                raise TypeError("provider response must be a JSON object")
            return payload

        return with_retries(request)


class VirusTotalClient(HttpProvider):
    provider = "virustotal"
    base_url = "https://www.virustotal.com/api/v3"

    def __init__(
        self,
        api_key: str,
        session: requests.Session | None = None,
        limiter: RateLimiter | None = None,
    ):
        super().__init__(api_key, session, limiter or RateLimiter(4, 60))

    def lookup(self, observable: Observable) -> Reputation:
        if observable.type not in {"domain", "hash"} or not is_external_safe_observable(
            observable.type, observable.value
        ):
            raise ValueError("VirusTotal accepts public domains and file hashes only")
        resource = "domains" if observable.type == "domain" else "files"
        raw = self.get_json(
            f"{self.base_url}/{resource}/{observable.value}", headers={"x-apikey": self.api_key}
        )
        attributes = raw.get("data", {}).get("attributes", {})
        score = float(attributes.get("reputation", 0)) / 100
        if "last_analysis_stats" in attributes:
            stats = attributes["last_analysis_stats"]
            total = sum(int(value) for value in stats.values())
            score = (
                (int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))) / total
                if total
                else 0
            )
        return Reputation(self.provider, observable, min(1.0, max(0.0, score)), raw)


class AbuseIPDBClient(HttpProvider):
    provider = "abuseipdb"
    url = "https://api.abuseipdb.com/api/v2/check"

    def __init__(
        self,
        api_key: str,
        session: requests.Session | None = None,
        limiter: RateLimiter | None = None,
    ):
        super().__init__(api_key, session, limiter or RateLimiter(1000, 86400))

    def lookup(self, observable: Observable) -> Reputation:
        if observable.type != "ip" or not is_external_safe_observable(
            observable.type, observable.value
        ):
            raise ValueError("AbuseIPDB accepts public IP addresses only")
        raw = self.get_json(
            self.url,
            headers={"Key": self.api_key, "Accept": "application/json"},
            params={"ipAddress": observable.value},
        )
        score = float(raw.get("data", {}).get("abuseConfidenceScore", 0)) / 100
        return Reputation(self.provider, observable, min(1.0, max(0.0, score)), raw)


class OTXClient(HttpProvider):
    provider = "otx"
    base_url = "https://otx.alienvault.com/api/v1/indicators"

    def __init__(
        self,
        api_key: str,
        session: requests.Session | None = None,
        limiter: RateLimiter | None = None,
    ):
        super().__init__(api_key, session, limiter or RateLimiter(1, 1))

    def lookup(self, observable: Observable) -> Reputation:
        if observable.type == "url" or not is_external_safe_observable(
            observable.type, observable.value
        ):
            raise ValueError("OTX accepts public IPs, domains, and hashes only")
        indicator_type = {"ip": "IPv4", "domain": "domain", "hash": "file"}[observable.type]
        raw = self.get_json(
            f"{self.base_url}/{indicator_type}/{observable.value}/general",
            headers={"X-OTX-API-KEY": self.api_key},
        )
        pulse_count = int(raw.get("pulse_info", {}).get("count", 0))
        score = min(1.0, pulse_count / 10)
        return Reputation(self.provider, observable, score, raw)

    def subscribed_pulses(self, page: int = 1) -> dict[str, Any]:
        return self.get_json(
            "https://otx.alienvault.com/api/v1/pulses/subscribed",
            headers={"X-OTX-API-KEY": self.api_key},
            params={"page": page},
        )

    @staticmethod
    def extract_iocs(pulses: dict[str, Any]) -> list[Observable]:
        """Convert subscribed-pulse indicators to the shared observable contract."""
        mapping = {
            "IPv4": "ip",
            "IPv6": "ip",
            "domain": "domain",
            "FileHash-MD5": "hash",
            "FileHash-SHA1": "hash",
            "FileHash-SHA256": "hash",
        }
        indicators = []
        for pulse in pulses.get("results", []):
            for indicator in pulse.get("indicators", []):
                kind = mapping.get(indicator.get("type"))
                value = indicator.get("indicator")
                if kind and isinstance(value, str):
                    observable = Observable(type=kind, value=value)
                    if is_external_safe_observable(kind, value) and observable not in indicators:
                        indicators.append(observable)
        return indicators


class ProviderSet:
    def __init__(self, virustotal: VirusTotalClient, abuseipdb: AbuseIPDBClient, otx: OTXClient):
        self.virustotal = virustotal
        self.abuseipdb = abuseipdb
        self.otx = otx

    def for_observable(self, observable: Observable) -> list[HttpProvider]:
        providers: list[HttpProvider] = [self.otx]
        if observable.type in {"domain", "hash"}:
            providers.insert(0, self.virustotal)
        if observable.type == "ip":
            providers.insert(0, self.abuseipdb)
        return providers


def import_otx_pulses(client: OTXClient, connection: Any, page: int = 1) -> int:
    """Import one subscribed-pulse page into SQLite; Yahia searches these IOCs later."""
    from .storage import save_iocs

    return save_iocs(
        connection, "otx-subscribed", client.extract_iocs(client.subscribed_pulses(page))
    )
