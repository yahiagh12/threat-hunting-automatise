# CONTRACT 1 — Loki label schema (BF-03)

**Status: ✅ SIGNED — Yassine ships it, Yahia maps it. Remaining boxes need the live lab.**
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
| `User` | Sysmon, auditd | **pseudonymised in reports** (BNF-14) — shipped in clear |
| `SourceImage` / `TargetImage` | Sysmon 10 | LSASS access, hunt H-03 |
| `DestinationIp` / `DestinationHostname` | Sysmon 3, 22 | observables for enrichment |
| `Hashes` | Sysmon 1 | observables for enrichment |

Proposed additions — what the shipped Fluent Bit configs (`infra/fluent-bit/`) actually emit:

| Field | Source | Notes |
|---|---|---|
| *every* `EventData` name | all Windows channels | `winevt.lua` flattens `<Data Name="X">` to field `X` (e.g. `ScriptBlockText` 4104, `SubjectUserName`/`TargetUserName` 4720) |
| `Computer`, `Channel`, `Provider`, `EventRecordID`, `SystemTime` | all Windows | from the event `<System>` block; `SystemTime` = event time (UTC) |
| `ident`, `pid`, `hostname`, `message`, `time` | authlog, syslog | rsyslog line split (`ident` = program, e.g. `sshd`, `sudo`) |
| `ssh_event` | authlog (sshd) | `accepted`, `failed`, `failed_invalid_user`, `invalid_user` |
| `User`, `SourceIp`, `SourcePort`, `auth_method` | authlog (sshd) | brute force / T1110 hunts |
| `audit_type`, `audit_serial`, `key`, `exe`, `comm`, `AUID`, `UID`, `User`… | auditd | every `key=value`; `User` = AUID/UID (interpreted) |
| `proctitle`, `a0`…`aN`, `cmd` | auditd PROCTITLE / EXECVE / USER_CMD | **decoded to clear text** at collection (auditd hex-encodes them); NUL argument separators become spaces |
| `SourceIp`, `method`, `path`, `status`, `bytes`, `user_agent`, `nginx_log` | nginx | `nginx_log` = `access` or `error` |

Usernames (`User`, Sysmon `SourceUser`/`TargetUser`, `SubjectUserName`, `TargetUserName`…) ship to Loki
**in clear** — detections match on them (e.g. Sigma LSASS rules exclude `NT AUTHORITY`). BNF-14
pseudonymisation happens at report time (Youssef), never at collection.

`source` and `event_id` are labels only — removed from the JSON so `| json` never produces
`source_extracted`. Payload field names never reuse a label name (`host`, `source`, `system`).
Loki's automatic `service_name` label is disabled (`discover_service_name: []`).
Entry timestamp = time Fluent Bit read the event (≤ 1 s after it was written); event time is in the payload.

## Reference query (must work before this contract is signed)

```logql
{source="sysmon", event_id="10"} | json
  | TargetImage =~ "(?i).*\\\\lsass\\.exe"
  | SourceImage !~ "(?i).*\\\\(MsMpEng|svchost)\\.exe"
```

## Acceptance

- [x] Yassine ships a Fluent Bit config producing these labels — `infra/fluent-bit/` (labels verified
      against a capturing endpoint; not yet against the real lab)
- [ ] The reference query above returns results on VM1
- [x] Yahia confirms the Sigma field mapping covers the 12 target techniques — `LOGSOURCE_MAP`
      and `AUDITD_FIELD_MAP` in `engine/src/pipeline.py`. Sysmon 1/3/7/8/10/11/13/22,
      winsecurity, powershell, auditd, authlog, syslog, nginx, suricata all map. The Windows
      `System` channel is deliberately **unmapped** (not collected): a rule targeting it
      surfaces as "logsource non couvert" rather than querying a stream that does not exist.
      Linux rules map `Image`→`exe`, `CommandLine`→`proctitle`, `ProcessName`→`comm`.
- [ ] Latency measured ≤ 60 s (BNF-01)
