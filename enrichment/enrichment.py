from __future__ import annotations

from datetime import datetime
from typing import Any

from .contracts import Alert
from .providers import ProviderSet, Reputation
from .storage import get_cached, put_cached


class EnrichmentService:
    def __init__(self, connection: Any, providers: ProviderSet, minimum_score: float = 40):
        self.connection = connection
        self.providers = providers
        self.minimum_score = minimum_score

    def enrich(
        self, alert: Alert, now: datetime | None = None
    ) -> dict[str, list[dict[str, object]]]:
        if alert.score is None or alert.score < self.minimum_score:
            return {}

        results: dict[str, list[dict[str, object]]] = {}
        for observable in alert.observables:
            for provider in self.providers.for_observable(observable):
                cached = get_cached(
                    self.connection, provider.provider, observable.type, observable.value, now=now
                )
                if cached is not None:
                    result = cached
                else:
                    try:
                        reputation: Reputation = provider.lookup(observable)
                    except (KeyError, TypeError, ValueError, OSError) as exc:
                        result = {"provider": provider.provider, "error": str(exc)}
                    else:
                        result = {
                            "provider": reputation.provider,
                            "score": reputation.score,
                            "raw": reputation.raw,
                        }
                        put_cached(
                            self.connection,
                            provider.provider,
                            observable.type,
                            observable.value,
                            result,
                            fetched_at=now,
                        )
                results.setdefault(observable.value, []).append(result)
        alert.enrichment = results
        return results

    @staticmethod
    def maximum_reputation(enrichment: dict[str, list[dict[str, object]]]) -> float:
        scores = [
            float(item["score"])
            for values in enrichment.values()
            for item in values
            if "score" in item
        ]
        return max(scores, default=0.0)
