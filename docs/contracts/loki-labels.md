# CONTRACT 1 — Loki label schema (BF-03)

**Status: 🔴 NOT AGREED — blocks Yahia. Decide in sprint 1.**
**Proposed by:** Yassine · **Approved by:** Yahia, Youssef

Yahia cannot write a single LogQL query or Sigma field mapping until these names are frozen.
Changing a label later means rewriting every hunt and every dashboard.

## Labels (low cardinality only — Loki indexes these)

| Label | Values | Example |
|---|---|---|
| `host` | lab hostname | `vm1-win`, `vm2-linux` |
| `source` | log producer | `sysmon`, `winsecurity`, `powershell`, `auditd`, `authlog`, `syslog`, `nginx`, `suricata` |
| `system` | OS family | `windows`, `linux` |
| `event_id` | numeric event id, Windows only | `1`, `3`, `10`, `13`, `4720`, `1102` |

⚠️ Never label on IP, username, process name or command line — unbounded cardinality will kill Loki
(R-07). Those stay inside the JSON payload and are filtered with `| json | field =~ "..."`.

## Payload

All streams ship as JSON so `| json` works uniformly. Field names to freeze:

| Field | Source | Notes |
|---|---|---|
| `Image` | Sysmon 1 | full process path |
| `CommandLine` | Sysmon 1 | |
| `ParentImage` | Sysmon 1 | |
| `User` | Sysmon, auditd | **pseudonymised in reports** (BNF-14) |
| `SourceImage` / `TargetImage` | Sysmon 10 | LSASS access, hunt H-03 |
| `DestinationIp` / `DestinationHostname` | Sysmon 3, 22 | observables for enrichment |
| `Hashes` | Sysmon 1 | observables for enrichment |

## Reference query (must work before this contract is signed)

```logql
{source="sysmon", event_id="10"} | json
  | TargetImage =~ "(?i).*\\\\lsass\\.exe"
  | SourceImage !~ "(?i).*\\\\(MsMpEng|svchost)\\.exe"
```

## Acceptance

- [ ] Yassine ships a Fluent Bit config producing these labels
- [ ] The reference query above returns results on VM1
- [ ] Yahia confirms the Sigma field mapping covers the 12 target techniques
- [ ] Latency measured ≤ 60 s (BNF-01)
