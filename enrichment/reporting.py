from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .outputs import render_html_report, render_pdf


def report_context(connection: Any, now: datetime | None = None) -> dict[str, Any]:
    current = (now or datetime.now(UTC)).astimezone(UTC)
    since = (current - timedelta(days=7)).isoformat()
    rows = connection.execute(
        "SELECT title, host, score, level, technique_ids_json, enrichment_json "
        "FROM alerts WHERE observed_at >= ? ORDER BY score DESC LIMIT 5",
        (since,),
    ).fetchall()
    alerts = []
    techniques: set[str] = set()
    for row in rows:
        alert_techniques = json.loads(row["technique_ids_json"])
        techniques.update(alert_techniques)
        alerts.append(
            {
                "title": row["title"],
                "host": row["host"],
                "score": row["score"],
                "level": row["level"] or "non classé",
                "techniques": alert_techniques,
                "enrichment": json.loads(row["enrichment_json"]),
            }
        )
    return {
        "alerts": alerts,
        "coverage": sorted(techniques),
        "recommendations": [
            "Qualifier les alertes critiques et vérifier la machine concernée.",
            "Examiner les observables ayant une réputation élevée.",
        ],
        "generated_at": current.isoformat(),
    }


def generate_weekly_report(
    connection: Any, html_path: str | Path, pdf_path: str | Path | None = None
) -> str:
    context = report_context(connection)
    html = render_html_report(**context)
    Path(html_path).write_text(html, encoding="utf-8")
    if pdf_path is not None:
        render_pdf(html, pdf_path)
    return html
