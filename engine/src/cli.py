"""Point d'entrée du moteur.

python -m engine.src.cli convert     # BF-05 — voir le LogQL produit
python -m engine.src.cli hunts       # BF-06 — valider les fiches YAML
python -m engine.src.cli run         # exécute tout une fois
python -m engine.src.cli schedule    # BF-07 — planificateur
python -m engine.src.cli anomaly     # BF-16 — Isolation Forest, une passe
python -m engine.src.cli status      # état de la base
"""

from __future__ import annotations

import argparse
import logging
import sys

from .config import Config
from .db import Database
from .hunts import load_directory
from .loki import LokiClient
from .rules import convert_directory
from .runner import run_detection

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s")


def cmd_convert(config: Config) -> int:
    """Affiche le LogQL produit par chaque règle Sigma. Aucun Loki requis."""
    report = convert_directory(config.sigma_dir)

    for detection in report.converted:
        print(f"\n{'=' * 72}")
        print(f"{detection.title}  [{detection.severity}]  {', '.join(detection.attck) or '—'}")
        print(f"{detection.source_file}")
        print("=" * 72)
        print(detection.query)

    if report.unmapped:
        print(f"\n{'!' * 72}\nLOGSOURCE NON COUVERT — ajouter à LOGSOURCE_MAP\n{'!' * 72}")
        for title, logsource in report.unmapped:
            print(f"  {logsource:45s} {title}")

    if report.failed:
        print(f"\n{'!' * 72}\nÉCHECS DE CONVERSION — R-03\n{'!' * 72}")
        for title, error in report.failed:
            print(f"  {title}\n    {error}")

    print(f"\n{report.summary()}")
    return 0 if not report.failed else 1


def cmd_hunts(config: Config) -> int:
    """Valide les fiches de hunt (BF-06)."""
    hunts, errors = load_directory(config.hunts_dir)
    for hunt in hunts:
        print(f"\n{hunt.id}  {hunt.titre}  [{hunt.severite}]")
        print(f"  ATT&CK    : {', '.join(hunt.attck)}")
        print(f"  Fréquence : {hunt.frequence_s}s · fenêtre {hunt.fenetre_s}s · seuil {hunt.seuil}")
        print(f"  Hypothèse : {hunt.hypothese.strip()}")
        print(f"  Requête   : {hunt.requete.strip()}")
    for filename, error in errors:
        print(f"\nINVALIDE  {filename}\n  {error}", file=sys.stderr)
    print(f"\n{len(hunts)} hunts valides · {len(errors)} invalides")
    return 0 if not errors else 1


def cmd_run(config: Config) -> int:
    """Exécute tous les hunts et règles une fois. Nécessite Loki."""
    loki = LokiClient(config.loki_url)
    if not loki.ping():
        print(
            f"Loki injoignable sur {config.loki_url} — le laboratoire tourne-t-il ?",
            file=sys.stderr,
        )
        return 2

    db = Database(config.db_path)
    hunts, _ = load_directory(config.hunts_dir)
    report = convert_directory(config.sigma_dir)

    total_hits = total_alerts = 0
    for hunt in hunts:
        run = run_detection(hunt.to_detection(), hunt.fenetre_s, hunt.seuil, loki, db)
        status = run.error or f"{run.hits} hits · {run.alerts_created} alertes"
        print(f"{hunt.id:12s} {run.duration_ms:5d}ms  {status}")
        total_hits += run.hits
        total_alerts += run.alerts_created

    for detection in report.converted:
        run = run_detection(detection, 3600, 1, loki, db)
        status = run.error or f"{run.hits} hits · {run.alerts_created} alertes"
        print(f"{detection.rule_id[:12]:12s} {run.duration_ms:5d}ms  {status}")
        total_hits += run.hits
        total_alerts += run.alerts_created

    print(f"\nTotal : {total_hits} hits, {total_alerts} alertes créées")
    db.close()
    return 0


def cmd_schedule(config: Config) -> int:
    from .scheduler import run_forever

    run_forever(config)
    return 0


def cmd_anomaly(config: Config) -> int:
    """Détection d'anomalies Isolation Forest, une passe (BF-16). Nécessite Loki."""
    from .anomaly import detect_anomalies

    loki = LokiClient(config.loki_url)
    if not loki.ping():
        print(f"Loki injoignable sur {config.loki_url}", file=sys.stderr)
        return 2
    db = Database(config.db_path)
    created = detect_anomalies(loki, db)
    print(f"{created} anomalie(s) détectée(s)")
    db.close()
    return 0


def cmd_status(config: Config) -> int:
    db = Database(config.db_path)
    stats = db.stats()
    print(f"Alertes : {stats['alerts']}")
    print(f"Exécutions : {stats['runs']} (dont {stats['failed_runs']} en erreur)")
    if top := db.top_alerts(10):
        print("\nTop alertes par score :")
        for row in top:
            print(f"  {row['score']:3d}  {row['level']:8s}  {row['host']:12s}  {row['title']}")
    db.close()
    return 0


COMMANDS = {
    "convert": cmd_convert,
    "hunts": cmd_hunts,
    "run": cmd_run,
    "schedule": cmd_schedule,
    "anomaly": cmd_anomaly,
    "status": cmd_status,
}


def main() -> int:
    parser = argparse.ArgumentParser(prog="engine", description="Moteur de threat hunting")
    parser.add_argument("command", choices=COMMANDS)
    args = parser.parse_args()
    return COMMANDS[args.command](Config.load())


if __name__ == "__main__":
    raise SystemExit(main())
