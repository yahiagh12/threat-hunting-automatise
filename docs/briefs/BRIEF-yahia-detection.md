# PROJECT BRIEFING — Yahia Gharsallah (Detection, Automation & Campaigns)

> Paste this whole file into your AI assistant as context before asking it anything about the project.

## 1. The project

**Threat Hunting automatisé** — Tek-Up (Université), Module Projet.
A proactive threat-hunting platform that is **100% free** (open source or permanently-free tiers, no trial licences) and **light** (detection platform ≤ 2 GB RAM), built by 3 students in **12 weeks / 6 sprints of 2 weeks**.

Core idea: SOC detection today is reactive (signatures, correlation rules). Attackers use living-off-the-land binaries (PowerShell, rundll32, certutil) that evade signatures, and dwell time runs into days or weeks. Threat hunting is the proactive answer: start from an explicit **hypothesis** mapped to a **MITRE ATT&CK** technique, translate it into log queries, automate the repetitive parts, and leave interpretation to the human analyst. Priority goes to **TTPs** over simple IOCs (top of the pyramid of pain).

Reference document: `cahier_des_charges.pdf` v1.0 (LaTeX source is deliverable L-01).
Conventions: `OBJ-xx` objectives, `BF-xx` functional requirements, `BNF-xx` non-functional, `R-xx` risks, `L-xx` deliverables. Priorities are MoSCoW: Must / Should / Could / Won't.

## 2. Architecture (6 layers)

| # | Layer | Components | Owner |
|---|-------|-----------|-------|
| 1 | Sources | Sysmon + Windows logs (VM1), auditd/auth.log/syslog/Nginx/SSH (VM2), Suricata *(Should)* | Yassine (Suricata → **you**) |
| 2 | Collect & store | Fluent Bit agent on each VM → Grafana Loki (VM3), SQLite for app state | Yassine |
| 3 | Detection | Sigma rules → LogQL via pySigma, hunt YAML files, OTX IOC search, Isolation Forest *(Should)* | **You** |
| 4 | Enrichment | VirusTotal, AbuseIPDB, AlienVault OTX + 24 h local cache | Youssef |
| 5 | Automation | Python engine + APScheduler, scoring 0–100, playbooks *(Could)* | **You** (scoring formula → Youssef) |
| 6 | Output | Grafana dashboards, Jinja2/WeasyPrint reports, notifications, ATT&CK Navigator layer | Youssef |

Two feedback loops: APScheduler triggers hunts (every 15 min to 24 h); the analyst's verdicts tune hypotheses and thresholds.

## 3. Team hardware (this drove the task assignment)

| Member | CPU | RAM | Free disk | Machine role |
|---|---|---|---|---|
| Yassine | — | 16 GB | 128 GB | **Primary lab host** (reference 3 VMs, always on) |
| **Yahia (you)** | Ryzen 9 7845HX, 12C/24T, RTX 4060 | 16 GB | 173 GB (104 C: + 69 X:, 2× NVMe) | **Compute + secondary lab** |
| Youssef | — | OK | 17 GB | No VMs — local code + remote to VM3 |

You have the strongest machine on the team by a wide margin. That is why four extra tasks moved to you (§4). The cahier des charges §8.2 assumed "8 GB, Core i5, no GPU" — now wrong on all three counts. **RAM is no longer the binding constraint — disk is.**

## 4. YOUR ROLE — Detection & Automation (+ campaigns and calibration)

You own **layers 3 and 5**: the Python engine that is the heart of the project.

### Requirements you own
- **BF-05** (Must) — Convert Sigma rules to LogQL and run them automatically. *Verify: ≥ 20 rules converted, tested, scheduled.*
- **BF-06** (Must) — Describe hypothesis-driven hunts in YAML files (hypothesis, ATT&CK technique, query, frequency, threshold). *Verify: ≥ 10 hunts; adding one requires no engine code change (BNF-05).*
- **BF-07** (Must) — Schedule hunt execution and log every run (date, duration, result). *Verify: runs visible in history, zero missed runs over 48 h.*
- **BF-08** (Must) — Import AlienVault OTX IOCs (IPs, domains, hashes) and search them in the logs. *Verify: daily import; an injected test IOC is detected.* (Shared boundary with Youssef — he owns the OTX client, you own the search.)
- **BF-16** (Should) — Isolation Forest anomaly detection on aggregated features (rare processes, outbound connections per host per hour). *Verify: anomaly detected on a documented test scenario.*
- **BF-13** (Must) — Validate detections with an Atomic Red Team campaign and produce a coverage matrix (technique / tested / detected).
- **BNF-02** — hunt runtime ≤ 60 s over 24 h of data; full cycle (hunts + enrichment + scoring) ≤ 10 min.
- **BNF-05** — adding a Sigma rule or a hunt is a file drop, never an engine edit.
- **BNF-10** — PEP 8 (ruff), pytest coverage ≥ 60% of the core, complete README.
- **BNF-16** — audit log of the engine: runs, API calls, status changes, all timestamped.

### Four tasks that MOVED TO YOU on hardware grounds
1. **Atomic Red Team campaign execution** (was "everyone") — 24 threads and NVMe snapshots. Each run needs a snapshot before/after (R-05, R-10). On Yassine's machine this would compete with the always-on reference lab.
2. **48 h baseline calibration run** for OBJ-05 / R-06 (≤ 25% false positives on score ≥ 70) — needs 48 h of continuous "normal activity" logging, which would pollute the reference lab.
3. **Suricata (BF-17, Should)** — packet-inspection CPU, and it is a detection source anyway.
4. **BNF-11 validation** — rebuild the lab from Git on a blank VM to prove the ≤ 30 min install. Yassine writes the installer; the person who wrote it cannot test it. This is also the cross-review §8.4 requires.

Plus: **you hold the backups** — OVA exports of the 3 VMs and a Git mirror (R-10).

### Your objectives
- **OBJ-02** — cover ≥ 12 ATT&CK techniques across ≥ 6 tactics by **S10**.
- **OBJ-03** — detection rate ≥ 80% on simulated attacks by **S11**.
- **OBJ-05** — ≤ 25% false positives on score ≥ 70 alerts over 48 h of normal activity, by **S11**.

## 5. Target MITRE ATT&CK coverage

| Tactic | Technique | Description | Source |
|---|---|---|---|
| Execution | T1059.001 | Encoded / suspicious PowerShell | Sysmon 1, PowerShell |
| Persistence | T1547.001 | Run registry keys | Sysmon 13 |
| Persistence | T1053.005 / .003 | Windows scheduled task; Linux cron | Sysmon 1; auditd |
| Persistence | T1136.001 | Local account creation | Security 4720; auditd |
| Priv. escalation | T1548.003 | Abnormal sudo usage | auth.log |
| Defense evasion | T1218.011 | Execution via rundll32 | Sysmon 1 |
| Defense evasion | T1070.001 | Windows log clearing | Security 1102 |
| Credential access | T1003.001 | LSASS memory access | Sysmon 10 |
| Credential access | T1110.001 | SSH brute force | auth.log |
| Discovery | T1087.001 / T1082 | Account and system enumeration | Sysmon 1; auditd |
| C2 | T1105 | Tool transfer (certutil, curl, wget) | Sysmon 1 and 3 |
| C2 | T1071.001 | Traffic to a malicious IP/domain (IOC) | Sysmon 3 and 22 |

## 6. Reference hunt format (annexe A of the spec)

```yaml
id: H-03
titre: Accès mémoire au processus LSASS
hypothese: >
  Un attaquant tente d'extraire des identifiants de la mémoire de LSASS
  (outil de vidage ou rundll32 + comsvcs.dll).
attck: [T1003.001]
frequence: 15m      # APScheduler
fenetre: 1h         # window analysed each run
requete: |
  {source="sysmon", event_id="10"} | json
  | TargetImage =~ "(?i).*\\\\lsass\\.exe"
  | SourceImage !~ "(?i).*\\\\(MsMpEng|svchost)\\.exe"
seuil: 1            # minimum hits to raise an alert
severite: high
```

Simplified Sigma rule:

```yaml
title: Téléchargement de fichier avec certutil
status: experimental
logsource: {product: windows, category: process_creation}
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains|all: ['urlcache', 'http']
  condition: selection
level: high
tags: [attack.command_and_control, attack.t1105]
```

## 7. End-to-end scenario you must make work (this is the S12 demo, §9.2)

1. Atomic Red Team runs `certutil` payload download (T1105) then LSASS dump via `rundll32` + `comsvcs.dll` (T1003.001) on VM1.
2. Sysmon emits events 1 (process creation), 3 (network connection), 10 (LSASS process access).
3. Fluent Bit ships them to Loki in < 60 s.
4. APScheduler fires hunt H-03 and the matching Sigma rule — both hit.
5. The engine extracts public observables (download domain and IP) and queries VirusTotal / AbuseIPDB / OTX, or reads cache.
6. Scoring combines severity, reputation, asset criticality and corroboration (two techniques on the same host within an hour) → **critical**.
7. The alert is written to SQLite and a dedicated Loki stream, shown in Grafana, pushed to Discord/Slack, included in the weekly report.
8. The analyst qualifies it; the feedback tunes thresholds or creates a new hypothesis.

Scoring formula (§9.3, weights calibrated in sprint 6 — Youssef owns it, you feed it):
`Score = min(100, 40·S + 25·T + 15·C + 10·R + 10·K)` where S = Sigma severity (low 0.3 / medium 0.5 / high 0.8 / critical 1), T = max threat-intel reputation, C = asset criticality, R = 7-day rarity, K = corroboration (multiple detections on one host within an hour, or an Isolation Forest anomaly). Levels: low < 40, medium 40–69, high 70–84, critical ≥ 85.

## 8. Your deliverables and deadlines

| ID | Deliverable | Acceptance criterion | Week |
|---|---|---|---|
| L-05 | Hunting engine (source) | ≥ 20 Sigma rules, ≥ 10 hunts, test coverage ≥ 60% | **S8** |
| L-09 | Acceptance report | Coverage matrix; detection ≥ 80%; false positives ≤ 25% | **S11** |

Sprint plan: S5–6 Python engine + APScheduler, Sigma→LogQL, hunts v1, intermediate demo; S9–10 Isolation Forest + Suricata, **scope freeze end of S10**; S11–12 full Atomic campaign, measurements, fixes, defence. **Run unit Atomic tests from sprint 3 onward as you write each detection** — do not wait for the S11 campaign.

## 9. Risks that are yours

- **R-03** (criticality 6) — incomplete Sigma→LogQL conversion (fields, modifiers). *Mitigation: build a field-mapping pipeline, pick compatible rules, rewrite the rest as YAML hunts.*
- **R-05** — Microsoft Defender blocks Atomic tests. *Mitigation: exclusions or disable it, on the isolated VM only; snapshot before every test.*
- **R-06** — too many false positives. *Mitigation: 48 h baseline calibration, exclusion lists, tunable thresholds.*
- **R-07** — LogQL full-text search performance. *Mitigation: label filters, short time windows.*
- **R-12** — a simulated attack escaping the lab. *Mitigation: VirtualBox internal network, no bridged adapter on the Windows VM during tests. Non-negotiable.*

## 10. Gotchas specific to your machine

1. **VBS is running** (`VirtualizationBasedSecurityStatus = 2`). VirtualBox will fall back to slow Hyper-V paravirtualisation. Disable Core Isolation → Memory Integrity and VBS before installing VirtualBox (admin + reboot).
2. **You have Python 3.14; the spec says 3.12.** pySigma, scikit-learn and WeasyPrint wheels are unreliable on 3.14. Create a 3.12 venv and pin it for the team.
3. **VirtualBox, Docker and Vagrant are not installed yet** — only Git and Python.
4. **Disk placement**: put your lab on `X:\VMs` (dedicated second NVMe, 69 GB free), keep snapshots and OVA exports on `C:` (104 GB). Hold ≥ 25 GB free on X: — snapshots grow fast during Atomic campaigns.
5. You have an RTX 4060, but §4.2 excludes deep learning "because no GPU". Keep the exclusion — re-justify it as scope discipline (R-09), not hardware. Isolation Forest on CPU is the agreed choice.

## 11. Rules that apply to everyone

- **Cost: 0 €.** No paid component, no time-limited trial (BNF-15).
- **Git**: one private repo, branch per layer, every feature cross-reviewed, GitHub Projects, weekly sync.
- **Secrets**: `.env` in `.gitignore`, gitleaks in pre-commit, shared API keys in a Bitwarden vault (R-11).
- **BNF-07**: never send private IPs or internal hostnames to external APIs — enforce it with a unit test.
- **Ethics (§8.5)**: attacks only in the isolated lab, never on the school network. Fictitious data only.
- **Scope freeze end of S10.** *Could* items (playbooks BF-19, Velociraptor BF-20, Caldera BF-21) only if the *Must* core is done.
- **Excluded on purpose**: Elastic, Wazuh, Graylog, MISP, OpenCTI, TheHive/Cortex, Shuffle, Zeek, Active Directory, cloud logs, commercial EDR, automatic blocking without human validation, deep learning.

## 12. Status as of 2026-09-23

Cahier des charges v1.0 written and submitted for validation. Task reassignment just done on hardware grounds (needs a v1.1 amendment of §8.2, §11.2, §12 role table + RACI, §14 risks). No tooling installed yet on your machine. **Sprint 1 — you are blocked on Yassine's lab until S4; use that time to disable VBS, install VirtualBox + Python 3.12, and build the engine skeleton against a sample log dataset.**
