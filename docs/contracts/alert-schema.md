# CONTRACT 2 — Alert object & SQLite schema

**Status: ✅ AGREED — arbitré par Yahia le 2026-10-04. Le schéma du moteur fait foi.**
**Proposed by:** Yahia + Youssef · **Approved by:** all three

This is the seam between layers 3/5 (detection, Yahia) and 4/6 (enrichment, output, Youssef).
Yahia's engine writes it; Youssef's enrichment, scoring, dashboards and reports read it.

## Proposed alert object

```python
{
    "id": "uuid",
    "created_at": "ISO-8601",
    "rule_id": "H-03" | "sigma-<uuid>",
    "rule_type": "hunt" | "sigma" | "ioc" | "anomaly",
    "title": "Accès mémoire au processus LSASS",
    "severity": "low" | "medium" | "high" | "critical",  # -> factor S
    "attck": ["T1003.001"],
    "host": "vm1-win",
    "observables": [  # Youssef enriches these
        {"type": "ip" | "domain" | "hash", "value": "...", "is_public": true}
    ],
    "raw_events": [...],
    "score": 0,  # BF-10, filled by Youssef
    "level": "low" | "medium" | "high" | "critical",
    "enrichment": {...},  # VT / AbuseIPDB / OTX results
    "status": "new" | "in_progress" | "false_positive" | "closed",  # BF-15
    "dedup_key": "sha256(rule_id + host + event signature)",  # BF-15
}
```

## Open questions — answer these in sprint 1

1. **Who filters private IPs?** BNF-07 says internal IPs and hostnames never reach external APIs.
   Proposal: the engine sets `is_public` at extraction time; enrichment refuses anything else.
   A unit test must prove it.
2. **Where does `asset_criticality` (factor C) come from?** A static YAML per host, or a column?
3. **How is `rarity` (factor R, 7 days) computed** — Loki query at scoring time, or a rolling
   counter in SQLite?
4. **Corroboration (factor K)** — who detects "2 techniques on one host within 1 h", engine or scorer?

## Scoring (§9.3 — Youssef owns, Yahia feeds)

```
Score = min(100, 40·S + 25·T + 15·C + 10·R + 10·K)
```
Levels: low < 40 · medium 40–69 · high 70–84 · critical ≥ 85.
Enrichment fires at ≥ 40 (R-04). Notifications fire at ≥ 70 (BF-14).
Weights are calibrated in sprint 6 against Yahia's 48 h baseline.

## Acceptance

- [ ] Schema frozen and committed as a migration in `engine/src/`
- [ ] Yahia's engine writes conforming alerts
- [ ] Youssef's scorer reads them without adapters
- [ ] BNF-07 unit test passes (no private IP ever leaves)

---

# ✅ RÉSOLU — arbitrage de Yahia (chef de projet), 2026-10-04

Ce contrat n'a jamais été signé. Résultat : Yahia et Youssef ont chacun implémenté
le leur, en parallèle, sans le savoir. Les deux sont en bon état ; ils ne se
rencontrent simplement pas.

| Champ | Moteur — `engine/src/models.py` | Enrichissement — `enrichment/contracts.py` |
|---|---|---|
| identifiant | `id` | `alert_id` |
| horodatage | `created_at` *(str ISO)* | `observed_at` *(datetime tz-aware)* |
| déduplication | `dedup_key` | `event_fingerprint` |
| techniques | `attck` | `technique_ids` |
| type d'observable | `Observable.type` | `Observable.kind` |
| types admis | ip, domain, hash | ip, domain, hash, **url** |
| filtre BNF-07 | `Observable.is_public`, calculé à la construction | fonction séparée `security.is_external_safe_observable()` |
| provenance | `rule_type`, `raw_events` | `source`, `system`, `event_id` |
| score | `int` | `float \| None` |

**Conséquence concrète :** le moteur écrit dans la table `alerts` de
`engine/src/db.py`, l'enrichissement lit celle de `enrichment/storage.py`. Deux
bases, deux schémas. Rien ne circule entre les deux couches aujourd'hui.

## À trancher entre Yahia et Youssef, avant tout autre développement

1. **Un seul schéma, un seul stockage.** Lequel ? Proposition : garder les noms du
   moteur (`id`, `created_at`, `dedup_key`, `attck`) parce qu'ils sont déjà écrits
   par le producteur, et reprendre de Youssef ce qui est meilleur :
   `observed_at` en datetime tz-aware, le type `url`, et le score en `float`.
2. **Où vit BNF-07 ?** Les deux implémentations sont correctes. Celle du moteur
   est plus sûre (impossible de l'oublier : l'observable *naît* classé).
   Celle de Youssef est plus complète (gère les URL). À fusionner, pas à choisir.
3. **Une seule base SQLite.** `engine/src/db.py` ou `enrichment/storage.py`,
   pas les deux. Celle du moteur a déjà `hunt_runs` (BF-07) et `audit_log` (BNF-16).
4. **Un seul `Observable`.** Aligner `type`/`kind` et ajouter `url`.

Tant que ce point n'est pas réglé, la couche 3/5 et la couche 4/6 ne peuvent pas
être branchées l'une sur l'autre, et le scénario de bout en bout du §9.2 ne peut
pas fonctionner.


## Arbitrage appliqué

**Le schéma du moteur (`engine/src/models.py`) est la source unique de vérité**, parce que
c'est le moteur qui produit les alertes. Appliqué dans le code, pas seulement écrit ici :

| Décision | Mise en œuvre |
|---|---|
| Un seul `Alert`, un seul `Observable` | `enrichment/contracts.py` ne définit plus rien, il réexporte `engine.src.models` |
| Noms de champs du moteur | `id`, `created_at`, `dedup_key`, `attck`, `Observable.type` |
| Une seule base SQLite | `enrichment/storage.py` importe `SCHEMA` depuis `engine/src/db.py` |
| Repris de Youssef | le type d'observable `url` ; le cache à clé en trois parties (`enrichment_cache`) ; la table `iocs` pour BF-08 |
| BNF-07 | reste porté par `Observable.is_public`, calculé à la construction : impossible de l'oublier. `security.is_external_safe_observable()` est conservé pour les URL |

Tables de la base unique : `alerts`, `hunt_runs` (BF-07), `enrichment_cache` (BF-09),
`iocs` (BF-08), `audit_log` (BNF-16).

Les 44 tests des deux couches passent sur ce schéma commun.
