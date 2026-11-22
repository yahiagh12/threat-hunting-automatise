"""Client Loki — exécution des requêtes LogQL.

BNF-09 : les erreurs réseau ne doivent jamais interrompre un cycle.
Le mode --dry-run permet de travailler sans laboratoire (avant S4).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import requests


@dataclass
class LokiResult:
    entries: list[dict[str, Any]]
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


@dataclass
class MetricResult:
    series: list[dict[str, Any]]
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


class LokiClient:
    def __init__(self, base_url: str, timeout: int = 30, retries: int = 3) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.retries = retries

    def query_range(self, logql: str, window_seconds: int, limit: int = 1000) -> LokiResult:
        """Exécute une requête sur une fenêtre glissante.

        BNF-09 : nouvelles tentatives avec attente exponentielle; un échec
        renvoie un LokiResult en erreur au lieu de lever.
        """
        end = datetime.now(UTC)
        start = end - timedelta(seconds=window_seconds)
        params = {
            "query": logql,
            "start": str(int(start.timestamp() * 1e9)),
            "end": str(int(end.timestamp() * 1e9)),
            "limit": limit,
        }

        last_error = "aucune tentative"
        for attempt in range(self.retries):
            try:
                response = requests.get(
                    f"{self.base_url}/loki/api/v1/query_range",
                    params=params,
                    timeout=self.timeout,
                )
                response.raise_for_status()
                return LokiResult(entries=self._flatten(response.json()))
            except Exception as exc:  # noqa: BLE001
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < self.retries - 1:
                    time.sleep(2**attempt)
        return LokiResult(entries=[], error=last_error)

    def metric_range(
        self, logql: str, lookback_seconds: int, step_seconds: int
    ) -> "MetricResult":
        """Exécute une requête métrique (count_over_time, sum by ...) et renvoie des
        séries temporelles alignées. Utilisée par la détection d'anomalies (Isolation
        Forest). BNF-09 : ne lève jamais, renvoie une erreur en cas d'échec."""
        end = datetime.now(UTC)
        start = end - timedelta(seconds=lookback_seconds)
        params = {
            "query": logql,
            "start": str(int(start.timestamp() * 1e9)),
            "end": str(int(end.timestamp() * 1e9)),
            "step": f"{step_seconds}s",
        }
        last_error = "aucune tentative"
        for attempt in range(self.retries):
            try:
                response = requests.get(
                    f"{self.base_url}/loki/api/v1/query_range",
                    params=params,
                    timeout=self.timeout,
                )
                response.raise_for_status()
                series = []
                for s in response.json().get("data", {}).get("result", []):
                    points = {int(ts): float(val) for ts, val in s.get("values", [])}
                    series.append({"labels": s.get("metric", {}), "points": points})
                return MetricResult(series=series)
            except Exception as exc:  # noqa: BLE001
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < self.retries - 1:
                    time.sleep(2**attempt)
        return MetricResult(series=[], error=last_error)

    @staticmethod
    def _flatten(payload: dict[str, Any]) -> list[dict[str, Any]]:
        """Aplatit la réponse Loki en une liste d'événements, chaque entrée
        portant ses labels de flux (host, source, event_id…)."""
        entries: list[dict[str, Any]] = []
        for stream in payload.get("data", {}).get("result", []):
            labels = stream.get("stream", {})
            for timestamp_ns, line in stream.get("values", []):
                entry: dict[str, Any] = {"_timestamp_ns": timestamp_ns, "_labels": labels}
                try:
                    import json

                    entry.update(json.loads(line))
                except (ValueError, TypeError):
                    entry["_raw"] = line
                entries.append(entry)
        return entries

    def ping(self) -> bool:
        try:
            return requests.get(f"{self.base_url}/ready", timeout=5).ok
        except Exception:  # noqa: BLE001
            return False
