"""Correspondance logsource Sigma -> labels de flux Loki.

*** C'EST LE FICHIER LE PLUS IMPORTANT DU MOTEUR. ***

Une règle Sigma dit « product: windows, category: process_access ».
Loki ne connaît que des labels. Ce module fait le pont.

Sans lui, le backend Loki produit par défaut :
    {job=~"eventlog|winlog|windows|fluentbit.*"} | json | ...
ce qui suppose un label `job` et scanne tous les flux Windows.

Avec lui :
    {source="sysmon", event_id="10"} | json | ...
ce qui correspond au contrat docs/contracts/loki-labels.md et laisse Loki
filtrer par index avant de lire le contenu (atténuation R-07).

>>> Quand Tini fige la configuration Fluent Bit, LOGSOURCE_MAP est le seul
>>> endroit à modifier. C'est l'atténuation concrète du risque R-03 et la
>>> raison d'être du contrat de labels.
"""

from __future__ import annotations

from sigma.pipelines.loki import CustomLogSourceTransformation
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

# (conditions logsource Sigma) -> (labels de flux Loki)
# Les event_id Sysmon sont ceux imposés par BF-01 : 1, 3, 7, 8, 10, 11, 13, 22.
LOGSOURCE_MAP: list[tuple[dict[str, str], dict[str, str]]] = [
    # --- Windows / Sysmon (VM1) ---
    ({"product": "windows", "category": "process_creation"}, {"source": "sysmon", "event_id": "1"}),
    (
        {"product": "windows", "category": "network_connection"},
        {"source": "sysmon", "event_id": "3"},
    ),
    ({"product": "windows", "category": "image_load"}, {"source": "sysmon", "event_id": "7"}),
    (
        {"product": "windows", "category": "create_remote_thread"},
        {"source": "sysmon", "event_id": "8"},
    ),
    ({"product": "windows", "category": "process_access"}, {"source": "sysmon", "event_id": "10"}),
    ({"product": "windows", "category": "file_event"}, {"source": "sysmon", "event_id": "11"}),
    ({"product": "windows", "category": "registry_set"}, {"source": "sysmon", "event_id": "13"}),
    ({"product": "windows", "category": "registry_add"}, {"source": "sysmon", "event_id": "13"}),
    ({"product": "windows", "category": "registry_event"}, {"source": "sysmon", "event_id": "13"}),
    ({"product": "windows", "category": "dns_query"}, {"source": "sysmon", "event_id": "22"}),
    # --- Windows journaux natifs (VM1) ---
    ({"product": "windows", "service": "security"}, {"source": "winsecurity"}),
    # NOTE: le canal Windows "System" n'est PAS collecté par Fluent Bit (confirmé
    # par Yassine, 2026-10-04). Correspondance retirée : une règle qui le vise doit
    # apparaître en « logsource non couvert », pas interroger un flux inexistant.
    ({"product": "windows", "service": "powershell"}, {"source": "powershell"}),
    ({"product": "windows", "service": "powershell-classic"}, {"source": "powershell"}),
    # --- Linux (VM2) ---
    ({"product": "linux", "service": "auditd"}, {"source": "auditd"}),
    ({"product": "linux", "service": "sshd"}, {"source": "authlog"}),
    ({"product": "linux", "service": "auth"}, {"source": "authlog"}),
    ({"product": "linux", "service": "cron"}, {"source": "syslog"}),
    ({"product": "linux", "category": "process_creation"}, {"source": "auditd"}),
    # --- Suricata (BF-17, Should) ---
    ({"category": "network_connection", "product": "suricata"}, {"source": "suricata"}),
]


def labels_for(
    category: str | None, product: str | None, service: str | None
) -> dict[str, str] | None:
    """Labels Loki correspondant à un logsource, ou None si non couvert."""
    for conditions, labels in LOGSOURCE_MAP:
        if all(
            {"category": category, "product": product, "service": service}.get(k) == v
            for k, v in conditions.items()
        ):
            return labels
    return None


# Les règles Sigma Linux emploient les noms de champs Windows (Image, CommandLine).
# auditd n'en produit aucun : il écrit exe, comm, proctitle, AUID/UID (confirmé par
# Yassine, 2026-10-04). Sans cette correspondance, toute règle Linux se convertit
# proprement puis ne remonte jamais rien.
#
# !!! EN ATTENTE DE DÉCISION — proctitle est encodé en hexadécimal dans auditd.
# Un filtre `CommandLine|contains: "wget"` ne correspondra JAMAIS à du hexadécimal.
# Soit Fluent Bit le décode à la collecte (demande faite à Yassine), soit les règles
# qui filtrent sur la ligne de commande Linux sont réécrites en hunts.
AUDITD_FIELD_MAP = {
    "Image": "exe",
    "CommandLine": "proctitle",
    "ParentImage": "exe",  # auditd n'expose pas le parent — approximation
    "ProcessName": "comm",
    "User": "User",
}


def loki_lab_pipeline() -> ProcessingPipeline:
    """Pipeline pySigma pour le laboratoire (BNF-05 : aucun code à modifier
    pour ajouter une règle, seulement LOGSOURCE_MAP pour une nouvelle source)."""
    items = [
        ProcessingItem(
            identifier=f"lab_logsource_{i}",
            transformation=CustomLogSourceTransformation(selection=labels),
            rule_conditions=[LogsourceCondition(**conditions)],
        )
        for i, (conditions, labels) in enumerate(LOGSOURCE_MAP)
    ]
    items.append(
        ProcessingItem(
            identifier="auditd_field_names",
            transformation=FieldMappingTransformation(AUDITD_FIELD_MAP),
            rule_conditions=[LogsourceCondition(product="linux")],
        )
    )
    return ProcessingPipeline(name="threat-hunting-lab", priority=10, items=items)
