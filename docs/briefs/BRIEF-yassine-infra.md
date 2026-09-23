# PROJECT BRIEFING — Tini Med Yassine (Infrastructure & Collection)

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
| 1 | Sources | Sysmon + Windows logs (VM1), auditd/auth.log/syslog/Nginx/SSH (VM2), Suricata *(Should)* | **You** (Suricata → Yahia) |
| 2 | Collect & store | Fluent Bit agent on each VM → Grafana Loki (VM3), SQLite for app state | **You** |
| 3 | Detection | Sigma rules → LogQL via pySigma, hunt YAML files, OTX IOC search, Isolation Forest *(Should)* | Yahia |
| 4 | Enrichment | VirusTotal, AbuseIPDB, AlienVault OTX + 24 h local cache | Youssef |
| 5 | Automation | Python engine + APScheduler, scoring 0–100, playbooks *(Could)* | Yahia |
| 6 | Output | Grafana dashboards, Jinja2/WeasyPrint HTML+PDF reports, SMTP/Discord notifications, ATT&CK Navigator layer | Youssef |

Two feedback loops: APScheduler triggers hunts (every 15 min to 24 h); the analyst's verdicts tune hypotheses and thresholds.

## 3. Team hardware (this drove the task assignment)

| Member | CPU | RAM | Free disk | Machine role |
|---|---|---|---|---|
| **Yassine (you)** | — | 16 GB | 128 GB | **Primary lab host** |
| Yahia | Ryzen 9 7845HX, 12C/24T, RTX 4060 | 16 GB | 173 GB (104 C: + 69 X:, 2× NVMe) | Compute + secondary lab |
| Youssef | — | OK | 17 GB | No VMs — local code + remote to VM3 |

The cahier des charges §8.2 assumed "8 GB, Core i5, no GPU". That is now wrong: both lab hosts have 16 GB. **RAM is no longer the binding constraint — disk is.** R-01 drops from criticality 9 to 3.

## 4. YOUR ROLE — Infrastructure & Collection

You own **layers 1 and 2**, and you are the **primary lab host**: the reference 3-VM lab runs on your machine, stays up, and is what the other two connect to.

### Requirements you own
- **BF-01** (Must) — Collect Sysmon events (IDs 1, 3, 7, 8, 10, 11, 13, 22 minimum) + Windows Security and PowerShell logs. *Verify: queryable in Loki < 60 s after generation.*
- **BF-02** (Must) — Collect Linux logs (auditd, auth.log, syslog) and application logs (Nginx, SSH). *Verify: each source queryable from Grafana.*
- **BF-03** (Must) — Normalise events: common labels `host`, `source`, `system`, `event_id`, JSON parsing. *Verify: 100% of streams labelled, filterable by host and source.*
- **BF-04** (Must) — Centralised storage with configurable retention. *Verify: 30-day retention applied, automatic purge confirmed.*
- **BNF-01** — event-to-Loki latency ≤ 60 s (95th percentile).
- **BNF-03** — VM3 platform ≤ 2 GB RAM, average CPU < 50% on 2 vCPU. **You measure and report this every sprint (OBJ-07).**
- **BNF-06** — API keys out of the code, authenticated Grafana access, services exposed only on the lab network. `.env` excluded from Git (gitleaks check), no default accounts.
- **BNF-08** — Automatic service restart, Fluent Bit disk buffering. *Verify: zero loss if Loki is down ≤ 10 min.*
- **BNF-11** — Reproducible deployment (Docker Compose or script), fresh VM in ≤ 30 min. **You build it; Yahia validates it by rebuilding from scratch.**
- **R-12** — Simulated attacks must never leave the lab: VirtualBox internal network only, no bridged adapter on the Windows VM during tests.

### New task assigned to you
- **Provision a remote dev account on VM3 for Youssef**: user, Python 3.12 venv, SSH access over Tailscale, and the report-generation dependencies (WeasyPrint/GTK). He has no VM of his own.

### Task moved AWAY from you
- **Suricata (BF-17, Should)** now belongs to Yahia — it is packet-inspection CPU work and a detection source, and it would compete with your always-on reference lab.

## 5. The lab you must build

| VM | OS | Role | vCPU | RAM | Disk |
|---|---|---|---|---|---|
| VM1 Windows | Windows 10/11 64-bit | Target: Sysmon, Fluent Bit, Atomic Red Team | 2 | 3 GB (min 2.5) | 50 GB dyn |
| VM2 Linux | Ubuntu Server 24.04 | Target: auditd, Nginx, SSH, Fluent Bit | 1 | 1 GB (1.5 with Suricata) | 15 GB dyn |
| VM3 Platform | Ubuntu Server 24.04 | Loki (~400 MB), Grafana (~200 MB), Python engine (~300 MB) | 2 | 2 GB | 30 GB dyn |

Total ~6–6.5 GB VMs + ~3 GB host = ~9.5 GB of your 16 GB. Log volume 50–200 MB/day, < 6 GB over 30 days retention.

**Network design — this is how the team connects:**

| VM | Adapter 1 | Adapter 2 | Static IP |
|---|---|---|---|
| VM1 Windows | Internal `labnet` | none (R-12) | 10.10.10.11 |
| VM2 Ubuntu | Internal `labnet` | none | 10.10.10.12 |
| VM3 Platform | Internal `labnet` | NAT (internet for enrichment APIs) | 10.10.10.10 |

Install **Tailscale inside VM3 only** (`sudo tailscale up --hostname=vm3-lab`). Free plan, WireGuard mesh, works through NAT from anywhere, no port forwarding. Teammates then reach `ssh user@vm3-lab`, `http://vm3-lab:3000` (Grafana), `http://vm3-lab:3100` (Loki API). **Never put VM1 or VM2 on the tailnet or on a bridged adapter.**

Set a real Grafana admin password — three people now reach it (BNF-06).

⚠️ If Youssef develops on VM3, his SSH session pollutes the BNF-03 ≤ 2 GB measurement. Either raise VM3 to 3 GB (total 10/16 GB on your machine, still fine) and measure only the service footprint, or take the OBJ-07 measurement with dev sessions closed. Document which — it is an acceptance criterion.

## 6. Your deliverables and deadlines

| ID | Deliverable | Acceptance criterion | Week |
|---|---|---|---|
| L-03 | Lab + install documentation | 3 VMs operational, RAM budget respected, install ≤ 30 min | **S4** |
| L-04 | Collection chain | BF-01 to BF-04 verified, latency ≤ 60 s | **S4** |

Sprint plan: S1–2 framing + install the 3 VMs; S3–4 Sysmon/Fluent Bit on Windows, Linux collection, Loki, Grafana. **Your critical path is the first four weeks — nobody else can start until logs land in Loki.**

## 7. Tools you must use (all free, licences already justified)

VirtualBox 7 (GPL v2) · Ubuntu Server 24.04 LTS, no GUI · Windows 10/11 education licence (R-02: request from Tek-Up in week 1) · Sysmon (Sysinternals freeware, SwiftOnSecurity or Olaf Hartong config) · Fluent Bit (Apache 2.0, disk buffering, Windows Event Log support) · Grafana Loki single binary (AGPL v3, label-only indexing) · SQLite · Grafana OSS · Git, pytest, ruff, gitleaks.

**Rejected on purpose** (do not propose them): Elastic Stack, Wazuh, Graylog (RAM), MISP, OpenCTI, TheHive/Cortex, Shuffle (too heavy), Zeek (redundant with Suricata), Active Directory (+2–4 GB RAM — so Kerberoasting/DCSync are out of scope), cloud logs, commercial EDR, HA clustering, GPU/deep learning.

## 8. Rules that apply to everyone

- **Cost: 0 €.** No paid component, no time-limited trial (BNF-15).
- **Git**: one private repo (GitHub/GitLab free), branch per layer, every feature cross-reviewed by another member, GitHub Projects for tracking, weekly sync.
- **Secrets**: `.env` in `.gitignore`, gitleaks in pre-commit, shared API keys in a Bitwarden vault — never in the repo (R-11).
- **Python 3.12** pinned in a venv for all three of you. (Yahia's machine currently has 3.14 — pySigma/scikit-learn/WeasyPrint wheels are unreliable there.)
- **BNF-07**: the engine must never send private IPs or internal hostnames to external APIs.
- **Ethics (§8.5)**: attacks run only in the isolated lab, never on the school network. Fictitious data only. One account per API service.
- **Scope freeze at end of S10.** *Could* items only if the *Must* core is finished (R-09).
- Everything is config-as-code in Git: Sysmon XML, Fluent Bit configs, Loki config, docker-compose, Sigma rules, hunt YAML, Grafana dashboard JSON exports, Jinja2 templates.

## 9. Status as of 2026-09-23

Cahier des charges v1.0 written and submitted for validation. Task reassignment just done on hardware grounds (needs a v1.1 amendment of §8.2, §11.2, §12 role table + RACI, §14 risks). No tooling installed yet. **Sprint 1 — your lab build is the immediate blocker for the whole team.**
