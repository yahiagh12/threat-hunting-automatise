"""BF-06 — fiches de hunt en YAML (format annexe A du cahier des charges).

BNF-05 : ajouter un hunt = déposer un fichier. Aucune modification du moteur.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from .rules import Detection

# frequence / fenetre : "15m", "1h", "24h"
_DURATION = re.compile(r"^(\d+)([smhd])$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

REQUIRED_FIELDS = (
    "id",
    "titre",
    "hypothese",
    "attck",
    "frequence",
    "fenetre",
    "requete",
    "severite",
)


def parse_duration(value: str) -> int:
    """'15m' -> 900. Lève ValueError si le format est invalide."""
    match = _DURATION.match(value.strip())
    if not match:
        raise ValueError(f"durée invalide : {value!r} (attendu : 15m, 1h, 24h…)")
    amount, unit = match.groups()
    return int(amount) * _UNIT_SECONDS[unit]


@dataclass
class Hunt:
    id: str
    titre: str
    hypothese: str
    attck: list[str]
    frequence_s: int
    fenetre_s: int
    requete: str
    seuil: int
    severite: str
    source_file: str

    def to_detection(self) -> Detection:
        return Detection(
            rule_id=self.id,
            title=self.titre,
            severity=self.severite,
            attck=self.attck,
            query=self.requete.strip(),
            source_file=self.source_file,
            rule_type="hunt",
        )


def load_hunt(path: Path) -> Hunt:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    missing = [f for f in REQUIRED_FIELDS if f not in data]
    if missing:
        raise ValueError(f"{path.name} : champs manquants {missing}")
    return Hunt(
        id=str(data["id"]),
        titre=data["titre"],
        hypothese=data["hypothese"],
        attck=list(data["attck"]),
        frequence_s=parse_duration(str(data["frequence"])),
        fenetre_s=parse_duration(str(data["fenetre"])),
        requete=data["requete"],
        seuil=int(data.get("seuil", 1)),
        severite=str(data["severite"]).lower(),
        source_file=path.name,
    )


def load_directory(hunts_dir: Path) -> tuple[list[Hunt], list[tuple[str, str]]]:
    """Retourne (hunts valides, [(fichier, erreur)])."""
    hunts: list[Hunt] = []
    errors: list[tuple[str, str]] = []
    for path in sorted(hunts_dir.rglob("*.yml")):
        try:
            hunts.append(load_hunt(path))
        except Exception as exc:  # noqa: BLE001
            errors.append((path.name, str(exc)))
    return hunts, errors
