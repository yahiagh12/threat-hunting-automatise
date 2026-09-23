# Threat Hunting automatisé

Plateforme de threat hunting proactive, **100 % gratuite** et **légère** (≤ 2 Go de RAM).
Tek-Up (Université) — Module Projet — 12 semaines, 6 sprints de 2 semaines.

**Équipe :** Tini Med Yassine · Yahia Gharsallah · Youssef Khemakhem

> Référence : [`docs/cahier_des_charges.pdf`](docs/cahier_des_charges.pdf) (v1.0).
> Identifiants : `OBJ-xx` objectifs · `BF-xx` besoins fonctionnels · `BNF-xx` non fonctionnels ·
> `R-xx` risques · `L-xx` livrables. Priorisation MoSCoW.

## Architecture

| # | Couche | Composants | Responsable | Dossier |
|---|---|---|---|---|
| 1 | Sources | Sysmon + journaux Windows, auditd/Nginx/SSH, Suricata *(Should)* | Yassine | `infra/sysmon/` |
| 2 | Collecte & stockage | Fluent Bit → Grafana Loki, SQLite | Yassine | `infra/` |
| 3 | Détection | Sigma → LogQL (pySigma), hunts YAML, IOC OTX, Isolation Forest *(Should)* | Yahia | `engine/` |
| 4 | Enrichissement | VirusTotal, AbuseIPDB, OTX + cache 24 h | Youssef | `enrichment/` |
| 5 | Automatisation | Moteur Python + APScheduler, scoring 0–100 | Yahia | `engine/` |
| 6 | Restitution | Grafana, rapports Jinja2/WeasyPrint, notifications, ATT&CK Navigator | Youssef | `dashboards/`, `reports/` |

## Démarrage

```bash
git clone <url> && cd threat-hunting-automatise

# Python 3.12 obligatoire (3.14 casse pySigma / scikit-learn / WeasyPrint)
py -3.12 -m venv .venv          # Windows
source .venv/Scripts/activate   # ou .venv/bin/activate sous Linux
pip install -r requirements.txt

cp .env.example .env            # puis remplir — JAMAIS commité (BNF-06, R-11)
pre-commit install              # gitleaks + ruff + checks YAML/JSON
```

## 🔴 À figer en sprint 1 — bloque le travail en parallèle

| Contrat | Décide | Bloque | État |
|---|---|---|---|
| [Schéma de labels Loki](docs/contracts/loki-labels.md) | Yassine | Yahia | 🔴 |
| [Schéma d'alerte / SQLite](docs/contracts/alert-schema.md) | Yahia + Youssef | Youssef | 🔴 |

Tant que ces deux contrats ne sont pas signés, chacun code contre des hypothèses différentes.

## Répartition du matériel

| Membre | RAM | Disque libre | Rôle machine |
|---|---|---|---|
| Yassine | 16 Go | 128 Go | **Hôte du laboratoire de référence** (3 VM, toujours allumé) |
| Yahia | 16 Go | 173 Go (2× NVMe) | Calcul + laboratoire secondaire, campagnes Atomic, sauvegardes |
| Youssef | OK | 17 Go | **Aucune VM** — code local + accès distant à VM3 |

Connexion entre postes : **Tailscale sur VM3 uniquement** (`ssh vm3-lab`, Grafana `:3000`,
Loki `:3100`). VM1 et VM2 restent isolées (R-12). Aucun câble Ethernet nécessaire.
Détails : [`docs/lab-network.md`](docs/lab-network.md).

## Briefings individuels

Chacun a une fiche autonome dans [`docs/briefs/`](docs/briefs/) : rôle, besoins `BF`/`BNF` détenus,
livrables, échéances, risques. À donner à son assistant IA comme contexte.

## Jalons

| ID | Livrable | Semaine | Responsable |
|---|---|---|---|
| L-01/L-02 | Cahier des charges + présentation | S2 | Équipe |
| L-03/L-04 | Laboratoire + chaîne de collecte | S4 | Yassine |
| L-05 | Moteur de hunting (≥ 20 règles, ≥ 10 hunts) | S8 | Yahia |
| L-06 | Enrichissement + scoring | S8 | Youssef |
| L-07/L-08 | Tableaux de bord + rapport automatique | S10 | Youssef |
| L-09 | Recette (détection ≥ 80 %, FP ≤ 25 %) | S11 | Yahia |
| L-10 | Rapport final + soutenance | S12 | Équipe |

**Gel fonctionnel fin S10.** Les éléments *Could* seulement si le noyau *Must* est terminé (R-09).

## Règles

- **Coût : 0 €.** Aucun composant payant, aucune licence d'essai (BNF-15).
- **Secrets** : `.env` dans `.gitignore`, gitleaks en pré-commit, clés partagées dans Bitwarden (R-11).
- **BNF-07** : aucune IP privée ni nom interne envoyé aux API externes — vérifié par test unitaire.
- **Éthique (§8.5)** : attaques uniquement dans le laboratoire isolé, jamais sur le réseau de
  l'établissement. Données fictives uniquement. Un seul compte par service d'API.
- **Revue croisée** obligatoire (§8.4) — voir [`CODEOWNERS`](CODEOWNERS). Pas de commit direct sur `main`.
- **Quotas** (§10.3) : VirusTotal 4/min et 500/jour · AbuseIPDB 1000/jour · cache 24 h ·
  enrichissement réservé aux alertes de score ≥ 40.

## Écarté volontairement

Elastic Stack, Wazuh, Graylog (RAM) · MISP, OpenCTI, TheHive/Cortex, Shuffle (trop lourds) ·
Zeek (redondant avec Suricata) · Active Directory (+2–4 Go) · journaux cloud, EDR commercial ·
blocage automatique sans validation humaine · apprentissage profond / GPU.
