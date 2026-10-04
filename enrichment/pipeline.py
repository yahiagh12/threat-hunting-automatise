from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .contracts import Alert
from .enrichment import EnrichmentService
from .outputs import send_discord, send_email
from .scoring import calculate_score
from .storage import save_alert


@dataclass(frozen=True)
class NotificationConfig:
    threshold: float = 70
    discord_webhook: str | None = None
    smtp: dict[str, Any] | None = None


class AlertPipeline:
    """Connect detection output to scoring, enrichment, persistence, and notifications."""

    def __init__(
        self,
        connection: Any,
        enrichment: EnrichmentService,
        notifications: NotificationConfig | None = None,
        notifier: Callable[[Alert], None] | None = None,
    ):
        self.connection = connection
        self.enrichment = enrichment
        self.notifications = notifications or NotificationConfig()
        self.notifier = notifier

    def process(
        self,
        alert: Alert,
        threat_intel: float,
        criticality: float,
        rarity: float,
        corroboration: float,
    ) -> Alert:
        alert.score, alert.level = calculate_score(
            alert.severity, threat_intel, criticality, rarity, corroboration
        )
        self.enrichment.enrich(alert)
        save_alert(self.connection, alert)
        if alert.score >= self.notifications.threshold:
            self._notify(alert)
        return alert

    def _notify(self, alert: Alert) -> None:
        if self.notifier is not None:
            self.notifier(alert)
            return
        message = (
            f"Alerte {alert.level}: {alert.title} | score={alert.score:.2f} | hôte={alert.host}"
        )
        if self.notifications.discord_webhook:
            send_discord(self.notifications.discord_webhook, message)
        smtp = self.notifications.smtp
        if smtp:
            send_email(subject=f"Alerte threat hunting: {alert.title}", body=message, **smtp)
