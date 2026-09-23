# PROJECT BRIEFING — Youssef Khemakhem (Enrichment & Output)

> Paste this whole file into your AI assistant as context before asking it anything about the project.

## 1. The project

**Threat Hunting automatisé** — Tek-Up (Université), Module Projet.
A proactive threat-hunting platform that is **100% free** (open source or permanently-free tiers, no trial licences) and **light** (detection platform ≤ 2 GB RAM), built by 3 students in **12 weeks / 6 sprints of 2 weeks**.

Core idea: SOC detection today is reactive (signatures, correlation rules). Attackers use living-off-the-land binaries (PowerShell, rundll32, certutil) that evade signatures, and dwell time runs into days or weeks. Threat hunting is the proactive answer: start from an explicit **hypothesis** mapped to a **MITRE ATT&CK** technique, translate it into log queries, automate the repetitive parts (execution, enrichment, prioritisation, reporting) and leave interpretation to the human analyst.

Reference document: `cahier_des_charges.pdf` v1.0 (LaTeX source is deliverable L-01).
Conventions: `OBJ-xx` objectives, `BF-xx` functional requirements, `BNF-xx` non-functional, `R-xx` risks, `L-xx` deliverables. Priorities are MoSCoW: Must / Should / Could / Won't.

## 2. Architecture (6 layers)

| # | Layer | Components | Owner |
|---|-------|-----------|-------|
| 1 | Sources | Sysmon + Windows logs (VM1), auditd/auth.log/syslog/Nginx/SSH (VM2), Suricata *(Should)* | Yassine |
| 2 | Collect & store | Fluent Bit agent on each VM → Grafana Loki (VM3), SQLite for app state | Yassine |
| 3 | Detection | Sigma → LogQL via pySigma, hunt YAML, OTX IOC search, Isolation Forest *(Should)* | Yahia |
| 4 | Enrichment | VirusTotal, AbuseIPDB, AlienVault OTX + 24 h local cache | **You** |
| 5 | Automation | Python engine + APScheduler, scoring 0–100, playbooks *(Could)* | Yahia (scoring → **you**) |
| 6 | Output | Grafana dashboards, Jinja2/WeasyPrint HTML+PDF reports, SMTP/Discord notifications, ATT&CK Navigator layer | **You** |

Two feedback loops: APScheduler triggers hunts (every 15 min to 24 h); the analyst's verdicts tune hypotheses and thresholds.

## 3. Team hardware (this drove the task assignment)

| Member | CPU | RAM | Free disk | Machine role |
|---|---|---|---|---|
| Yassine | — | 16 GB | 128 GB | **Primary lab host** (reference 3 VMs, always on) |
| Yahia | Ryzen 9 7845HX, 12C/24T, RTX 4060 | 16 GB | 173 GB (2× NVMe) | Compute + secondary lab, Atomic campaigns |
| **Youssef (you)** | — | OK | **17 GB** | **No VMs — local code + remote access to VM3** |

**Why you have no VMs:** the lab needs ~45 GB of disk. You have 17 GB. Your RAM is fine, disk is the blocker. Your layer is the only one that is pure code with no infrastructure, so the assignment still works — nothing in your scope requires a local VM.

**What your 17 GB can hold:** Git repo (< 100 MB), Python 3.12 venv + dependencies (~1–2 GB), WeasyPrint + GTK for PDF generation (~1 GB), SQLite (tiny), a capped sample-log dataset (~500 MB), a browser. **Keep ≥ 5 GB free at all times.**

**What you must not do:** install VirtualBox, run a local Loki with real retention (6 GB over 30 days), or pull large Docker images.

## 4. How you connect to the lab

Yassine runs the reference lab on his machine. VM3 (the platform: Loki + Grafana + Python engine) has **Tailscale** installed — a free WireGuard mesh VPN that works from anywhere, through NAT, with no port forwarding.

Install Tailscale on your laptop, join the team tailnet, and you get:
- `ssh youssef@vm3-lab` — your remote dev account (Yassine provisions it: user + Python 3.12 venv + WeasyPrint/GTK)
- `http://vm3-lab:3000` — Grafana (build your dashboards here in the browser, export JSON to Git)
- `http://vm3-lab:3100` — Loki HTTP API for LogQL queries

Recommended: **VS Code + Remote-SSH** into VM3. Heavy work (report generation, queries against real log volume) runs there; light work runs locally.

⚠️ VM1 and VM2 (the attack targets) are **not** reachable and must never be put on the tailnet — R-12 requires the attack lab to stay isolated.

## 5. YOUR ROLE — Enrichment & Output

You own **layers 4 and 6**, plus the scoring model.

### Requirements you own
- **BF-09** (Must) — Automatically enrich public observables via VirusTotal, AbuseIPDB and OTX, with cache and quota compliance. *Verify: reputation context shown on the alert; zero quota overrun.*
- **BF-10** (Must) — Compute a 0–100 risk score per alert from the documented formula. *Verify: score and level (low/medium/high/critical) present on every alert.*
- **BF-11** (Must) — Dashboard: alerts by score, by host, by technique; hunt status; coverage. *Verify: accessible and auto-refreshing.*
- **BF-12** (Must) — Automatic report (HTML and PDF): summary, top alerts, ATT&CK coverage, recommendations. *Verify: weekly report produced with no manual step.*
- **BF-14** (Should) — Notify alerts with score ≥ 70 by SMTP e-mail and Discord/Slack webhook. *Verify: received in under 2 minutes.*
- **BF-15** (Should) — Alert lifecycle (new, in progress, false positive, closed) and deduplication. *Verify: no duplicate for the same event; status is editable.*
- **BF-18** (Should) — Export coverage as an ATT&CK Navigator JSON layer. *Verify: importable into Navigator.*
- **BF-08 boundary** — you own the OTX client and daily IOC import; Yahia owns searching those IOCs in the logs.
- **BNF-07** (Security, critical) — **never send private IPs, usernames or internal hostnames to external APIs.** *Verify: enforced by a unit test.*
- **BNF-09** — API error handling with exponential backoff retries. *Verify: an enrichment failure does not interrupt the cycle.*
- **BNF-12** — standard formats: JSON alert export, ATT&CK Navigator layer.
- **BNF-13** (Ergonomics) — dashboards and reports **in French**, readable by a tier-1 analyst. *Verify: the top 5 alerts identified in ≤ 30 s, tested with 3 people.*
- **BNF-14** (GDPR) — minimisation, limited retention, **pseudonymised usernames in reports**, fictitious lab data only. *Verify: 30-day purge confirmed; no cleartext name in any report.*

### Your objectives
- **OBJ-04** — enrich 100% of alerts containing a public observable with **zero quota overrun**, by **S8**.
- **OBJ-06** — operational dashboard + automatic weekly report, generated with no intervention, by **S10**.

### Adjustment made for your disk
**Report generation (BF-12) runs on VM3, not on your laptop.** WeasyPrint's GTK dependency chain is heavy on Windows and the report pipeline belongs next to the data anyway. Develop templates locally, render on VM3.

## 6. The API quotas you must respect (§10.3)

| Service | Free-tier limit | Required strategy |
|---|---|---|
| **VirusTotal** (public API) | **4 req/min, 500/day**, non-commercial use only | Rate-limited queue; hashes and domains only; 24 h cache |
| **AbuseIPDB** | **1000 checks/day** | Public IPs only; 24 h cache |
| **AlienVault OTX** | Free with a key, non-contractual rate limits | Daily import of subscribed pulses; ad-hoc reputation queries |

Hard rules: the engine applies rate limiting matching these values; **enrichment is reserved for alerts with score ≥ 40** (R-04 mitigation); the 24 h cache lives in SQLite; quotas are checked every sprint. One account per service for the whole team (§8.5) — keys live in a shared Bitwarden vault, never in Git.

## 7. The scoring model you own (§9.3)

```
Score = min(100, 40·S + 25·T + 15·C + 10·R + 10·K)
```

| Factor | Meaning | Normalisation |
|---|---|---|
| **S** | Sigma rule severity | low 0.3 · medium 0.5 · high 0.8 · critical 1 |
| **T** | Threat-intel reputation | max of VirusTotal, AbuseIPDB, OTX scores |
| **C** | Asset criticality | per-host value you define |
| **R** | Behaviour rarity over 7 days | computed from history |
| **K** | Corroboration | several detections on one host within an hour, or an Isolation Forest anomaly |

Levels: **low < 40 · medium 40–69 · high 70–84 · critical ≥ 85**.
Weights are calibrated in **sprint 6** against Yahia's 48 h baseline run. Notifications fire at score ≥ 70; enrichment fires at score ≥ 40.

## 8. Your deliverables and deadlines

| ID | Deliverable | Acceptance criterion | Week |
|---|---|---|---|
| L-06 | Enrichment + scoring module | Zero quota overrun; formula documented | **S8** |
| L-07 | Grafana dashboards (JSON export) | BF-11 and BNF-13 verified | **S10** |
| L-08 | Automatic report | Weekly report produced with no intervention | **S10** |
| L-10 | Final report, demo, defence | End-to-end scenario demonstrated | **S12** |

Sprint plan: S7–8 OTX IOC + VirusTotal + AbuseIPDB, scoring, notifications; S9–10 dashboards and reports, **scope freeze end of S10**; S11–12 fixes, documentation, defence. You are also **R/A on documentation and the defence** (RACI).

**You are blocked on Loki having data until ~S4.** Use S1–6 to: build the API clients against recorded fixtures, write the cache and rate-limiter with unit tests, design the SQLite schema, and draft the Jinja2 templates. None of that needs the lab.

## 9. The end-to-end scenario your layer completes (§9.2)

Atomic Red Team runs a `certutil` download (T1105) then an LSASS dump via `rundll32` + `comsvcs.dll` (T1003.001) on VM1 → Sysmon events 1, 3, 10 → Fluent Bit → Loki in < 60 s → APScheduler fires hunt H-03 and the matching Sigma rule → **your** enrichment queries VT/AbuseIPDB/OTX on the download domain and IP (or reads cache) → **your** scoring combines severity + reputation + criticality + corroboration → **critical** → alert written to SQLite and a Loki stream, shown in **your** Grafana dashboard, pushed to Discord/Slack, included in **your** weekly report → the analyst qualifies it, and the feedback tunes thresholds.

## 10. Risks that are yours

- **R-04** (criticality 4) — API quotas exhausted. *Mitigation: 24 h cache, rate-limited queue, enrichment only for score ≥ 40.*
- **R-11** — API key leak. *Mitigation: `.env`, `.gitignore`, gitleaks pre-commit hook, private repo.*
- **R-13 (new)** — your disk filling up. *Mitigation: no local VM, no large Docker images, sample dataset capped at ~500 MB, keep ≥ 5 GB free, heavy work on VM3.*

## 11. Tools you must use

Python 3.12 (pinned venv) · `requests` · SQLite · Jinja2 + WeasyPrint (BSD-3, HTML→PDF) · Grafana OSS (dashboards, JSON export) · ATT&CK Navigator (Apache 2.0) · Git, pytest, ruff, gitleaks.

**Rejected on purpose** (do not propose them): MISP, OpenCTI, TheHive/Cortex, Shuffle — all replaced by AlienVault OTX + SQLite + light Python playbooks. Also excluded: Elastic, Wazuh, Graylog, Zeek, Active Directory, cloud logs, commercial EDR, automatic blocking without human validation, deep learning.

## 12. Rules that apply to everyone

- **Cost: 0 €.** No paid component, no time-limited trial (BNF-15).
- **Git**: one private repo, branch per layer, every feature cross-reviewed by another member, GitHub Projects, weekly sync.
- **Secrets**: `.env` in `.gitignore`, gitleaks in pre-commit, shared API keys in Bitwarden — never in the repo.
- **Python 3.12** pinned in a venv for all three of you.
- **Ethics (§8.5)**: attacks only in the isolated lab, never on the school network. Fictitious data only. One account per API service.
- **Scope freeze end of S10.** *Could* items only if the *Must* core is finished (R-09).
- Everything is config-as-code in Git — including your Grafana dashboard JSON exports and Jinja2 templates (R-10).

## 13. Status as of 2026-09-23

Cahier des charges v1.0 written and submitted for validation. Task reassignment just done on hardware grounds (needs a v1.1 amendment of §8.2, §11.2, §12 role table + RACI, §14 risks — including the new R-13). **Sprint 1 — install Tailscale, get your VM3 account from Yassine, set up a local Python 3.12 venv, and start the API clients against fixtures while the lab is being built.**
