from __future__ import annotations

import copy
import hashlib
import json
import smtplib
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import requests
from jinja2 import Template

REPORT_TEMPLATE = """<!doctype html>
<html lang=\"fr\"><head><meta charset=\"utf-8\"><title>Rapport de chasse aux menaces</title>
<style>body{font-family:Arial,sans-serif;color:#17202a} table{border-collapse:collapse;width:100%} th,td{border:1px solid #ccd;padding:6px;text-align:left} .critical{color:#a00;font-weight:bold}</style>
</head><body><h1>Rapport hebdomadaire de chasse aux menaces</h1>
<p>Généré le {{ generated_at }}. Alertes analysées : {{ alerts|length }}.</p>
<h2>Alertes prioritaires</h2><table><tr><th>Titre</th><th>Hôte</th><th>Utilisateur</th><th>Score</th><th>Niveau</th><th>Technique</th></tr>
{% for alert in alerts %}<tr><td>{{ alert.title }}</td><td>{{ alert.host }}</td><td>{{ alert.username|default('non communiqué') }}</td><td>{{ alert.score }}</td><td class=\"{{ alert.level }}\">{{ alert.level }}</td><td>{{ alert.techniques|join(', ') }}</td></tr>{% endfor %}</table>
<h2>Couverture ATT&CK</h2><p>{{ coverage|join(', ') }}</p>
<h2>Recommandations</h2><ul>{% for item in recommendations %}<li>{{ item }}</li>{% endfor %}</ul>
</body></html>"""


def pseudonymize_username(username: str, salt: str = "threat-hunting-report") -> str:
    digest = hashlib.sha256(f"{salt}:{username}".encode()).hexdigest()[:12]
    return f"utilisateur-{digest}"


def _privacy_copy(value: Any) -> Any:
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key.lower() in {"username", "user", "user_name"} and isinstance(item, str):
                result[key] = pseudonymize_username(item)
            elif key.lower() in {"raw", "payload", "log_line"}:
                continue
            else:
                result[key] = _privacy_copy(item)
        return result
    if isinstance(value, list):
        return [_privacy_copy(item) for item in value]
    return value


def render_html_report(
    alerts: list[dict[str, Any]],
    coverage: list[str],
    recommendations: list[str],
    generated_at: str,
) -> str:
    context = _privacy_copy(
        copy.deepcopy({"alerts": alerts, "coverage": coverage, "recommendations": recommendations})
    )
    context["generated_at"] = generated_at
    return Template(REPORT_TEMPLATE).render(**context)


def render_pdf(html: str, output_path: str | Path) -> None:
    try:
        from weasyprint import HTML
    except ImportError as exc:
        raise RuntimeError("PDF rendering must run on VM3 with WeasyPrint installed") from exc
    HTML(string=html).write_pdf(str(output_path))


def export_navigator_layer(
    technique_scores: dict[str, float], name: str = "Threat Hunting Coverage"
) -> dict[str, Any]:
    return {
        "name": name,
        "versions": {"layer": "4.5", "navigator": "4.9"},
        "domain": "enterprise-attack",
        "description": "Couverture issue des alertes de chasse aux menaces",
        "filters": {"platforms": ["Windows", "Linux"]},
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showAggregateScores": True},
        "hideDisabled": False,
        "techniques": [
            {"techniqueID": technique_id, "score": max(0, min(100, score)), "enabled": True}
            for technique_id, score in sorted(technique_scores.items())
        ],
    }


def write_json(data: dict[str, Any], output_path: str | Path) -> None:
    Path(output_path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def send_discord(webhook_url: str, content: str, session: requests.Session | None = None) -> None:
    response = (session or requests.Session()).post(
        webhook_url, json={"content": content}, timeout=15
    )
    response.raise_for_status()


def send_email(
    host: str,
    port: int,
    username: str,
    password: str,
    sender: str,
    recipient: str,
    subject: str,
    body: str,
) -> None:
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = sender, recipient, subject
    message.set_content(body)
    with smtplib.SMTP(host, port, timeout=15) as server:
        server.starttls()
        server.login(username, password)
        server.send_message(message)
