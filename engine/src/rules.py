"""BF-05 — chargement des règles Sigma et conversion en LogQL.

Les règles viennent de SigmaHQ (licence DRL 1.1, attribution conservée).
Le pipeline de engine/src/pipeline.py fait correspondre leur logsource aux
labels Loki du laboratoire.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sigma.backends.loki import LogQLBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from .pipeline import labels_for, loki_lab_pipeline


@dataclass
class Detection:
    """Une règle convertie, prête à être exécutée."""

    rule_id: str
    title: str
    severity: str
    attck: list[str]
    query: str
    source_file: str
    rule_type: str = "sigma"


@dataclass
class ConversionReport:
    """R-03 — on veut savoir explicitement ce qui n'a PAS pu être converti,
    plutôt que de découvrir des requêtes silencieusement vides."""

    converted: list[Detection]
    unmapped: list[tuple[str, str]]  # (titre, logsource) sans correspondance
    failed: list[tuple[str, str]]  # (titre, erreur)

    def summary(self) -> str:
        return (
            f"{len(self.converted)} converties · "
            f"{len(self.unmapped)} logsource non couvert · "
            f"{len(self.failed)} échecs"
        )


def _attck_tags(rule: SigmaRule) -> list[str]:
    return [
        str(t).upper().replace("ATTACK.", "") for t in rule.tags if str(t).startswith("attack.t")
    ]


def convert_directory(sigma_dir: Path) -> ConversionReport:
    """Convertit toutes les règles d'un répertoire. Ne lève jamais :
    une règle cassée ne doit pas empêcher les autres de tourner."""
    converted: list[Detection] = []
    unmapped: list[tuple[str, str]] = []
    failed: list[tuple[str, str]] = []

    files = sorted(sigma_dir.rglob("*.yml"))
    if not files:
        return ConversionReport([], [], [])

    backend = LogQLBackend(processing_pipeline=loki_lab_pipeline())

    for path in files:
        try:
            collection = SigmaCollection.load_ruleset([path])
        except Exception as exc:  # noqa: BLE001 — on veut le message brut
            failed.append((path.name, f"{type(exc).__name__}: {exc}"))
            continue

        for rule in collection.rules:
            ls = rule.logsource
            if labels_for(ls.category, ls.product, ls.service) is None:
                unmapped.append((rule.title, f"{ls.product}/{ls.category}/{ls.service}"))
                continue
            try:
                for query in backend.convert(SigmaCollection([rule])):
                    converted.append(
                        Detection(
                            rule_id=str(rule.id) if rule.id else path.stem,
                            title=rule.title,
                            severity=str(rule.level).lower() if rule.level else "medium",
                            attck=_attck_tags(rule),
                            query=query,
                            source_file=path.name,
                        )
                    )
            except Exception as exc:  # noqa: BLE001
                failed.append((rule.title, f"{type(exc).__name__}: {exc}"))

    return ConversionReport(converted, unmapped, failed)
