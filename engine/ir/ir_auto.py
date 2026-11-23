#!/usr/bin/env python3
"""IR auto — incident detection, evidence collection and reporting on VM3.

Usage:
    python3 ir_auto.py            # watch + auto-generate on detection
    python3 ir_auto.py --once     # one pass, then exit
"""
import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import ipaddress
import subprocess
import sys
import time
import urllib.request
import urllib.parse

# Import threat response
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# repo root (…/threat-hunting-automatise) — needed to import the enrichment package
# and engine.src.models, which live outside engine/ir/
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
from threat_response import create_response_engine

LOKI = "http://127.0.0.1:3100"
EVID = os.path.expanduser("~/evidence/incident")
TARGET_HOSTS = {"vm1-win", "vm2-linux"}
KALI_SCRAPE = "kali@10.147.20.13:/tmp/attack.pcap"

POLL_SEC = 5
WINDOW_MIN = 5          # look back for trigger
QUIET_MIN = 2           # quiet after this => incident closed

# Optional LLM analyst verdict. Unset OLLAMA_HOST (the default) and the call is skipped
# entirely — otherwise every incident blocks for OLLAMA_TIMEOUT seconds waiting for a
# host that may not exist. Set it in .env to enable.
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "").rstrip("/")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "xploiter/pentester:latest")
OLLAMA_TIMEOUT = 180


def log(msg):
    print(f"[{dt.datetime.utcnow().isoformat(timespec='seconds')}Z] {msg}", flush=True)


def loki_range(query, start, end, limit=5000):
    q = urllib.parse.urlencode({"query": query, "start": start, "end": end, "limit": limit})
    try:
        with urllib.request.urlopen(f"{LOKI}/loki/api/v1/query_range?{q}", timeout=30) as r:
            return json.load(r)["data"]["result"]
    except Exception as e:
        log(f"loki err: {e}")
        return []


def now_ns():
    return int(time.time() * 1e9)


def minutes_back_ns(m):
    return now_ns() - int(m * 60 * 1e9)


# Trigger set — ANY signal > 0 marks an incident.
# Each entry: (name, LogQL instant count query for the look-back window)
# (name, LogQL query, threshold) — threshold is the minimum count in the window before
# the signal is considered real. Baselines observed on this lab 2026-11-22: registry_persist
# 17 at idle and 32 during a Sysmon install, powershell_script 45 during setup. Anything
# with a threshold of 1 is an event that should never happen unattended.
TRIGGERS = [
    ("bruteforce_rdp", 'sum(count_over_time({host="vm1-win", event_id="4625"}[5m]))', 5),
    ("lsass_access", 'sum(count_over_time({host="vm1-win", source="sysmon", event_id="10"} | json | TargetImage =~ "(?i).*lsass\\.exe"[5m]))', 1),
    ("new_account", 'sum(count_over_time({host="vm1-win", event_id="4720"}[5m]))', 1),
    ("powershell_script", 'sum(count_over_time({host="vm1-win", source="powershell", event_id="4104"}[5m]))', 60),
    ("registry_persist", 'sum(count_over_time({host="vm1-win", source="sysmon", event_id="13"}[5m]))', 50),
    ("suricata_alert", 'sum(count_over_time({host="vm2-linux", source="suricata"} | json | event_type="alert"[5m]))', 1),
    ("ssh_bruteforce", 'sum(count_over_time({host="vm2-linux", source="authlog"} | json | ssh_event=~"failed.*|invalid_user"[5m]))', 5),
]

POLL_SEC = 5
WINDOW_MIN = 5          # look back for trigger
QUIET_MIN = 2           # quiet after this => incident closed


def count_signal(query, end_ns):
    q = urllib.parse.quote(query)
    url = f"{LOKI}/loki/api/v1/query?query={q}&time={end_ns}"
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            res = json.load(r)["data"]["result"]
            if res:
                return float(res[0]["value"][1])
    except Exception:
        pass
    return 0.0


def check_signals():
    """Return dict {name: count} of all currently-firing signals."""
    end = now_ns()
    out = {}
    for name, query, threshold in TRIGGERS:
        c = count_signal(query, end)
        if c >= threshold:
            out[name] = c
    return out


def collect_all(start_ns, end_ns):
    """Pull every stream from the incident window and return a unified event list."""
    events = []
    label_queries = [
        '{host="vm1-win"}',
        '{host="vm2-linux"}',
    ]
    for lq in label_queries:
        for stream in loki_range(lq, start_ns, end_ns):
            labels = stream["stream"]
            for ts, line in stream["values"]:
                try:
                    payload = json.loads(line)
                except Exception:
                    payload = {"raw": line}
                events.append({
                    "timestamp_ns": int(ts),
                    "timestamp": dt.datetime.fromtimestamp(int(ts) / 1e9, tz=dt.timezone.utc).isoformat(),
                    "labels": labels,
                    "payload": payload,
                })
    events.sort(key=lambda e: e["timestamp_ns"])
    return events


def _harvestable_ip(value):
    """Vrai seulement pour une IP unicast routable digne d'un IOC. Filtre le multicast
    (mDNS 224.x / ff02::), loopback, link-local, non spécifié et réservé — du bruit réseau,
    jamais un attaquant. Évite de 'bloquer' du multicast ou ses propres adresses."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_multicast or ip.is_loopback or ip.is_link_local
                or ip.is_unspecified or ip.is_reserved)


def extract_iocs(events):
    iocs = {"ips": set(), "users": set(), "hashes": set(), "signatures": set(),
            "techniques": set(), "hosts": set()}
    for e in events:
        p = e["payload"]
        labels = e.get("labels") or {}
        h = labels.get("host")
        if h:
            iocs["hosts"].add(h)
        # Suricata flow/http/dns events list every IP seen on the wire — they are benign
        # telemetry, not threats. Only its `alert` events carry an actual attacker. Taking
        # IOCs from the rest flooded the block list with the whole network (incl. our own PCs).
        if labels.get("source") == "suricata" and p.get("event_type") != "alert":
            continue
        # SOURCE-side IPs only: the DESTINATION of an event is normally the lab victim
        # (our own server), which must never be blocked. src_ip / SourceIp / IpAddress = attacker.
        for k in ("SourceIp", "IpAddress", "src_ip"):
            v = p.get(k)
            if isinstance(v, str) and v and _harvestable_ip(v):
                iocs["ips"].add(v)
        for k in ("User", "TargetUserName", "SubjectUserName", "user"):
            if isinstance(p.get(k), str) and p[k] and "-" != p[k]:
                iocs["users"].add(p[k])
        for k in ("Hashes", "hash"):
            if isinstance(p.get(k), str) and "=" in p.get(k, ""):
                iocs["hashes"].add(p[k])
        if p.get("signature"):
            iocs["signatures"].add(p["signature"])
        # NB: on NE ramasse PLUS p["RuleName"] — c'est une étiquette que Sysmon-modular
        # met sur des événements bénins qu'il surveille (ex. T1036 Masquerading), pas une
        # technique réellement exécutée. Les vraies techniques viennent de classify(signals).
    return iocs


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def scrape_kali_pcap(dest):
    """Best-effort: copy the pcap Kali captured (needs ssh keys)."""
    try:
        subprocess.run(["scp", "-o", "BatchMode=yes", KALI_SCRAPE, dest],
                       check=True, capture_output=True, timeout=60)
        return dest
    except Exception as e:
        log(f"pcap scrape nil: {e}")
        return None


def write_timeline(events, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "host", "source", "event_id", "summary"])
        for e in events:
            lbl = e["labels"]
            p = e["payload"]
            summary = (p.get("message") or p.get("CommandLine")
                       or p.get("TargetFilename") or p.get("signature")
                       or json.dumps(p)[:120] or "")
            w.writerow([e["timestamp"], lbl.get("host", ""), lbl.get("source", ""),
                        lbl.get("event_id", ""), summary])


def write_iocs(iocs, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["type", "value"])
        for i in sorted(iocs["ips"]): w.writerow(["ip", i])
        for u in sorted(iocs["users"]): w.writerow(["user", u])
        for h in sorted(iocs["hashes"]): w.writerow(["hash", h])
        for s in sorted(iocs["signatures"]): w.writerow(["signature", s])
        for t in sorted(iocs["techniques"]): w.writerow(["technique", t])


def llm_chat(prompt):
    """Ask the local Ollama model (xploiter/pentester) for an analyst verdict."""
    body = json.dumps({
        "model": OLLAMA_MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "options": {"temperature": 0.2},
    }).encode()
    req = urllib.request.Request(OLLAMA_HOST + "/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=OLLAMA_TIMEOUT) as r:
            return json.load(r)["message"]["content"]
    except Exception as e:
        log(f"ollama err: {e}")
        return ""


def push_loki(line, stream="ai_ir"):
    payload = {"streams": [{"stream": {"source": stream, "host": "vm3-server"},
        "values": [[now_ns(), line]]}]}
    try:
        req = urllib.request.Request(LOKI + "/loki/api/v1/push",
                                     data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:
        log(f"push err: {e}")


def enrich_iocs(iocs):
    """Best-effort external threat-intel on the incident's PUBLIC observables (layer 4).

    Returns a compact {value: [{provider, score}]} dict, or {} when disabled or
    unavailable. It must never raise: enrichment is advisory and runs after an incident
    is already being handled, so any failure here is logged and swallowed.

    Private lab addresses (10.147.20.x, etc.) never leave the network - Observable sets
    is_public=False for them at construction (BNF-07) and only public ones are sent.
    """
    try:
        import requests
        from enrichment.config import Settings
        from enrichment.storage import connect
        from enrichment.providers import (ProviderSet, VirusTotalClient,
                                           AbuseIPDBClient, OTXClient)
        from enrichment.enrichment import EnrichmentService
        from engine.src.models import Observable, Alert
    except Exception as e:
        log(f"enrich skip: layer unavailable ({e})")
        return {}

    settings = Settings.from_environment()
    if not (settings.virustotal_api_key or settings.abuseipdb_api_key or settings.otx_api_key):
        log("enrich skip: no API keys set (VIRUSTOTAL/ABUSEIPDB/OTX_API_KEY)")
        return {}

    observables = []
    for ip in iocs.get("ips", []):
        try:
            o = Observable(type="ip", value=ip)
            if o.is_public:
                observables.append(o)
        except Exception:
            pass
    for h in iocs.get("hashes", []):
        try:
            observables.append(Observable(type="hash", value=h))
        except Exception:
            pass
    if not observables:
        log("enrich skip: no public IP/hash observables in this incident")
        return {}

    try:
        sess = requests.Session()
        providers = ProviderSet(
            VirusTotalClient(settings.virustotal_api_key, sess),
            AbuseIPDBClient(settings.abuseipdb_api_key, sess),
            OTXClient(settings.otx_api_key, sess),
        )
        conn = connect(os.path.expanduser("~/evidence/enrichment-cache.db"))
        # an incident already fired, so force enrichment regardless of alert score
        alert = Alert(rule_id="ir-auto", rule_type="ioc", title="IR incident observables",
                      severity="high", host="vm3-platform", observables=observables, score=100)
        results = EnrichmentService(conn, providers, minimum_score=0).enrich(alert)
        conn.close()
    except Exception as e:
        log(f"enrich error: {e}")
        return {}

    compact = {}
    for value, items in results.items():
        compact[value] = [
            {"provider": it.get("provider"), "score": it.get("score"), "error": it.get("error")}
            for it in items
        ]
    hits = sum(1 for v in compact.values() for it in v if it.get("score"))
    log(f"enriched {len(observables)} observable(s) via threat intel: {hits} with a reputation score")
    return compact


def classify(signals, iocs):
    """Severity + MITRE technique mapping for the report."""
    sev = "low"
    if any(s in signals for s in ("lsass_access", "suricata_alert", "new_account")):
        sev = "high" if signals.get("suricata_alert") else "medium"
    tech = []
    for rn in iocs.get("techniques", []):
        m = rn.split("technique_name=")
        if len(m) > 1:
            tech.append(m[1].strip())
    for sig in iocs.get("signatures", []):
        m = sig.split("technique_name=")
        if len(m) > 1 and m[1].strip() not in tech:
            tech.append(m[1].strip())
    return sev, sorted(set(tech))[:8]


def pcap_summary(pcap):
    if not pcap or not os.path.exists(pcap):
        return ""
    try:
        out = subprocess.run(
            ["tshark", "-r", pcap, "-q", "-z", "io,stat,0"],
            capture_output=True, text=True, timeout=30).stdout
        return out.strip()
    except Exception as e:
        log(f"pcap stats err: {e}")
        return ""


def build_report(t0, t1, signals, events, iocs, artifacts, path_html, llm=None, enrichment=None):
    rows = ""
    for e in events[:400]:
        lbl = e["labels"]
        p = e["payload"]
        summary = (p.get("message") or p.get("CommandLine")
                   or p.get("TargetFilename") or p.get("signature")
                   or json.dumps(p)[:160] or "")
        summary = summary.replace("<", "&lt;").replace(">", "&gt;")
        rows += (f"<tr><td>{e['timestamp']}</td><td>{lbl.get('host','')}</td>"
                 f"<td>{lbl.get('source','')}</td><td>{lbl.get('event_id','')}</td>"
                 f"<td>{summary}</td></tr>")
    ioc_rows = ""
    for typ in ("ip", "user", "hash", "signature", "technique"):
        vals = sorted(iocs.get(typ + "s", []))
        if vals:
            ioc_rows += f"<tr><td colspan=2><b>{typ}</b></td></tr>"
        for v in vals:
            ioc_rows += f"<tr><td>{typ}</td><td>{v}</td></tr>"
    # Threat-intel section (layer 4) — one row per observable/provider reputation
    enrich_rows = ""
    for value, items in (enrichment or {}).items():
        for it in items:
            prov = it.get("provider", "")
            if it.get("error"):
                verdict = f"<span style='color:#888'>erreur: {str(it['error'])[:80]}</span>"
            else:
                sc = it.get("score")
                color = "#b00020" if (sc or 0) >= 0.5 else "#1a7d1a" if sc is not None else "#888"
                verdict = f"<span style='color:{color}'>score {sc}</span>" if sc is not None else "—"
            vv = str(value).replace("<", "&lt;").replace(">", "&gt;")
            enrich_rows += f"<tr><td>{vv}</td><td>{prov}</td><td>{verdict}</td></tr>"
    enrich_block = (
        "<h2>2b. Renseignement sur les menaces (VirusTotal / AbuseIPDB / OTX)</h2>"
        "<table><tr><th>observable</th><th>source</th><th>réputation</th></tr>"
        f"{enrich_rows}</table>"
        if enrich_rows else
        "<h2>2b. Renseignement sur les menaces</h2>"
        "<p style='color:#888'>Aucun observable public à enrichir pour cet incident "
        "(les adresses internes du laboratoire ne sont jamais envoyées — BNF-07).</p>"
    )
    art_rows = ""
    for a in artifacts:
        art_rows += f"<tr><td>{a}</td><td>{sha256(a)}</td></tr>"
    sev, tech = classify(signals, iocs)
    sig_names = ", ".join(f"{k}={v:.0f}" for k, v in signals.items())
    tech_str = ", ".join(tech) if tech else "non identifiée"
    llm_block = (f"<h2>Analyse IA (Ollama {OLLAMA_MODEL})</h2>"
                 f"<p style='white-space:pre-wrap'>{llm or 'indisponible'}</p>") if llm is not None else ""
    html = f"""<html><head><meta charset='utf-8'>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:40px}}
table{{border-collapse:collapse;width:100%;font-size:11px}}
td,th{{border:1px solid #999;padding:4px;text-align:left}}
h1,h2{{color:#1a3d6d}}</style></head><body>
<h1>Rapport d'incident — Réponse à incident &amp; investigation numérique</h1>
<table>
<tr><td><b>Détection (T0)</b></td><td>{t0}</td></tr>
<tr><td><b>Fin de la fenêtre (T1)</b></td><td>{t1}</td></tr>
<tr><td><b>Signaux déclencheurs</b></td><td>{sig_names}</td></tr>
<tr><td><b>Classification</b></td><td>{sev}</td></tr>
<tr><td><b>Techniques MITRE ATT&amp;CK</b></td><td>{tech_str}</td></tr>
<tr><td><b>Événements collectés</b></td><td>{len(events)}</td></tr>
</table>
{llm_block}
<h2>1. Chronologie de l'incident</h2>
<table><tr><th>timestamp</th><th>host</th><th>source</th>
<th>event_id</th><th>détail</th></tr>{rows}</table>
<h2>2. Indicators of Compromise (IOC)</h2>
<table><tr><th>type</th><th>valeur</th></tr>{ioc_rows}</table>
{enrich_block}
<h2>3. Preuves &amp; empreintes (SHA256)</h2>
<table><tr><th>artefact</th><th>sha256</th></tr>{art_rows}</table>
<h2>4. Contexte réseau (pcap)</h2>
<pre>{pcap_summary(artifacts[2] if len(artifacts)>2 else None)}</pre>
<h2>5. Plan de confinement, remédiation et reprise</h2>
<p><b>Confinement :</b> isoler les hôtes concernés (couper l'accès réseau du host touché),
geler les comptes compromis, bloquer les IP sources (IOC).</p>
<p><b>Remédiation :</b> supprimer les artefacts identifiés, révoquer les sessions/credentials,
corriger les surfaces vulnérables, remédier les techniques MITRE listées ci-dessus.</p>
<p><b>Reprise :</b> restaurer depuis sauvegarde propre, renforcer l'authentification (MFA,
verrouillage de compte), re-verrouiller les journaux, valider la non-persistance.</p>
</body></html>"""
    with open(path_html, "w", encoding="utf-8") as f:
        f.write(html)
    return path_html


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    os.makedirs(EVID, exist_ok=True)
    
    # Initialize threat response engine
    response_engine = create_response_engine({
        "ad_ip": "10.147.20.11",
        "ad_user": "administrator",
        "ad_pass": os.environ.get("AD_PASS", ""),
        "kali_ip": "10.147.20.13",
        # Blocking is whitelist-protected and local, so it stays on. Isolation and session
        # revocation reach into VM1/VM2 over WinRM/SSH and will act on every host and user
        # seen in the incident window - too blunt to leave armed. Turn them on deliberately
        # for a demo, not by default.
        "auto_block": True,
        "auto_isolate": False,
        "auto_revoke": False,
        "auto_memory_dump": True,
        "auto_forensics": True,
        "winrm_enabled": False,  # pas de winrm sur VM3; activer seulement si WinRM configuré
        # Never block lab infrastructure: the four lab VMs + both team PCs (.20 Yahia,
        # .21 Yassine) + loopback + the Docker bridge. Kali (.13) stays whitelisted so
        # the attack box is not cut off mid-demo; remove it to demo real attacker blocking.
        "whitelist_ips": ["10.147.20.10", "10.147.20.11", "10.147.20.12", "10.147.20.13",
                          "10.147.20.20", "10.147.20.21", "172.17.0.1",
                          "192.168.232.0/24", "127.0.0.0/8", "::1"],
    })
    
    log(f"IR auto start — watching Loki ({LOKI})")

    incidents = 0
    while True:
        signals = check_signals()
        status = " ".join(f"{k}={v:.0f}" for k, v in signals.items()) or "all=0"
        log(f"watch: {status}")

        if signals:
            incidents += 1
            t0 = dt.datetime.now(dt.timezone.utc)
            log(f"INCIDENT #{incidents} detected — {status}")

            # wait for quiet (bounded so a persistent signal can't wedge the incident forever)
            MAX_INCIDENT_SEC = 120
            incident_start = time.time()
            last_grow = time.time()
            while time.time() - last_grow < QUIET_MIN * 60:
                time.sleep(POLL_SEC)
                if check_signals():
                    last_grow = time.time()
                if time.time() - incident_start > MAX_INCIDENT_SEC:
                    log(f"max incident duration ({MAX_INCIDENT_SEC}s) reached — forcing collection despite active signals")
                    break
            t1 = dt.datetime.now(dt.timezone.utc)

            t0_ns = int(t0.timestamp() * 1e9) - 5 * 60 * 1e9
            t1_ns = int(t1.timestamp() * 1e9) + 60 * 1e9
            events = collect_all(int(t0_ns), int(t1_ns))
            iocs = extract_iocs(events)
            sig_names = ", ".join(f"{k}={v:.0f}" for k, v in signals.items())

            # Layer 4 — enrich public observables against external threat intel (best-effort)
            enrichment = enrich_iocs(iocs)
            if enrichment:
                push_loki("[IR-%d] enrichment %s" % (incidents, json.dumps(enrichment)[:1600]),
                          stream="ir_response")

            base = f"{EVID}/incident-{t0.strftime('%Y%m%d-%H%M%S')}"
            tl = base + "-timeline.csv"
            ioc_csv = base + "-iocs.csv"
            rep_html = base + "-report.html"
            rep_pdf = base + "-report.pdf"
            write_timeline(events, tl)
            write_iocs(iocs, ioc_csv)

            pcap = scrape_kali_pcap(base + ".pcap")
            artifacts = [p for p in (tl, ioc_csv, pcap, rep_html, rep_pdf) if p and os.path.exists(p)]

            # LLM analyst verdict
            prompt = (
                "You are a tier-1 SOC analyst writing an incident report in French. "
                "Signals: {sig}. Events collected: {n}. Top IOCs: {ioc}. "
                "Summarize the attack in French (3-4 sentences), state the likely MITRE techniques, "
                "who is affected, and list 3 concrete containment/remediation actions.".format(
                    sig=sig_names, n=len(events),
                    ioc=json.dumps({k: sorted(list(v))[:5] for k, v in iocs.items() if v})[:1200])
                + (" Threat-intel reputation: " + json.dumps(enrichment)[:800] if enrichment else ""))
            if OLLAMA_HOST:
                log("asking ollama for analyst verdict...")
                llm_text = llm_chat(prompt)
            else:
                llm_text = None
                log("llm skip: OLLAMA_HOST not set")
            if llm_text:
                push_loki(f"[IR-{incidents}] {llm_text[:1800]}")
                log(f"ollama verdict pushed ({len(llm_text)} chars)")

            # Execute automated threat response
            log("Executing automated threat response...")
            response_results = response_engine.execute_full_response(signals, iocs, events, pcap)
            log(f"Threat response executed: blocked={response_engine.blocked_ips}, isolated={response_engine.isolated_hosts}, revoked={response_engine.revoked_users}")

            build_report(t0.isoformat(), t1.isoformat(), signals, events, iocs, artifacts,
                         rep_html, llm=llm_text or None, enrichment=enrichment)
            try:
                from weasyprint import HTML
                HTML(rep_html).write_pdf(rep_pdf)
            except Exception as e:
                rep_pdf = None
                log(f"pdf skip: {e}")

            summary = {
                "incident": incidents, "t0": t0.isoformat(), "t1": t1.isoformat(),
                "signals": signals, "llm": llm_text[:400] if llm_text else "",
                "events": len(events),
                "iocs": {k: len(v) for k, v in iocs.items()},
                "enrichment": enrichment,
                "files": [os.path.basename(a) for a in artifacts],
                "response": {
                    "blocked_ips": list(response_engine.blocked_ips),
                    "isolated_hosts": list(response_engine.isolated_hosts),
                    "revoked_users": list(response_engine.revoked_users),
                    "memory_dumps": response_engine.memory_dumps,
                }
            }
            with open(base + "-summary.json", "w") as f:
                json.dump(summary, f, indent=2)
            log(f"INCIDENT #{incidents} complete — artifacts in {EVID}")
            for a in artifacts:
                log(f"  {a}  ({sha256(a)[:16]}...)")

            if args.once:
                break

        if args.once:
            break
        time.sleep(POLL_SEC)


if __name__ == "__main__":
    main()
