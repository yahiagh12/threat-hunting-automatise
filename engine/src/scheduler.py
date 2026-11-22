"""BF-07 — planification des hunts par APScheduler.

Un seul processus, pas d'Airflow (justification tableau 8). Chaque hunt
tourne à sa propre fréquence (15 min à 24 h, §9.1).
"""

from __future__ import annotations

import logging
import signal

from apscheduler.schedulers.blocking import BlockingScheduler

from .config import Config
from .db import Database
from .hunts import Hunt, load_directory
from .loki import LokiClient
from .rules import convert_directory
from .runner import run_detection

log = logging.getLogger("engine.scheduler")

# Fréquence des règles Sigma : elles n'ont pas de champ `frequence`,
# on les exécute toutes les 15 minutes sur une fenêtre de 1 h.
SIGMA_INTERVAL_S = 900
ANOMALY_INTERVAL_S = 600   # Isolation Forest toutes les 10 min (BF-16)
SIGMA_WINDOW_S = 3600


def build_scheduler(config: Config) -> BlockingScheduler:
    db = Database(config.db_path)
    loki = LokiClient(config.loki_url)
    scheduler = BlockingScheduler(timezone="UTC")

    hunts, hunt_errors = load_directory(config.hunts_dir)
    for filename, error in hunt_errors:
        log.error("hunt invalide %s : %s", filename, error)

    for hunt in hunts:
        _schedule_hunt(scheduler, hunt, loki, db)

    report = convert_directory(config.sigma_dir)
    log.info("règles Sigma : %s", report.summary())
    for detection in report.converted:
        scheduler.add_job(
            run_detection,
            "interval",
            seconds=SIGMA_INTERVAL_S,
            args=[detection, SIGMA_WINDOW_S, 1, loki, db],
            id=f"sigma:{detection.rule_id}",
            max_instances=1,
            coalesce=True,  # pas d'accumulation si une exécution déborde
        )

    from .anomaly import detect_anomalies

    scheduler.add_job(
        detect_anomalies,
        "interval",
        seconds=ANOMALY_INTERVAL_S,
        args=[loki, db],
        id="anomaly:isoforest",
        max_instances=1,
        coalesce=True,
    )

    log.info("%d hunts + %d règles Sigma + 1 détecteur d'anomalies planifiés",
             len(hunts), len(report.converted))
    return scheduler


def _schedule_hunt(
    scheduler: BlockingScheduler, hunt: Hunt, loki: LokiClient, db: Database
) -> None:
    scheduler.add_job(
        run_detection,
        "interval",
        seconds=hunt.frequence_s,
        args=[hunt.to_detection(), hunt.fenetre_s, hunt.seuil, loki, db],
        id=f"hunt:{hunt.id}",
        max_instances=1,
        coalesce=True,
    )


def run_forever(config: Config) -> None:
    scheduler = build_scheduler(config)
    signal.signal(signal.SIGINT, lambda *_: scheduler.shutdown(wait=False))
    log.info("démarrage du planificateur — Ctrl+C pour arrêter")
    scheduler.start()
