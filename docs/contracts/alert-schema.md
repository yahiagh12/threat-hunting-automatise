# CONTRACT 2 — Alert object & SQLite schema

**Status: 🔴 NOT AGREED — blocks Youssef. Decide in sprint 1.**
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
  "severity": "low" | "medium" | "high" | "critical",   # -> factor S
  "attck": ["T1003.001"],
  "host": "vm1-win",
  "observables": [                                       # Youssef enriches these
    {"type": "ip" | "domain" | "hash", "value": "...", "is_public": true}
  ],
  "raw_events": [...],
  "score": 0,                                            # BF-10, filled by Youssef
  "level": "low" | "medium" | "high" | "critical",
  "enrichment": {...},                                   # VT / AbuseIPDB / OTX results
  "status": "new" | "in_progress" | "false_positive" | "closed",   # BF-15
  "dedup_key": "sha256(rule_id + host + event signature)"          # BF-15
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
