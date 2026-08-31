"""Machine-readable JSON and standalone HTML report generation."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import Alert, DetectionResult


def result_document(
    result: DetectionResult, source_name: str, generated_at: datetime | None = None
) -> dict[str, Any]:
    created = generated_at or datetime.now(timezone.utc)
    return {
        "report": {
            "title": "Authentication Threat Detection Report",
            "generated_at": created.isoformat(),
            "source": source_name,
            "events_processed": result.events_processed,
            "alerts_total": len(result.alerts),
            "highest_severity": result.highest_severity.label,
            "severity_counts": result.severity_counts,
        },
        "alerts": [alert.to_dict() for alert in result.alerts],
    }


def write_json_report(
    result: DetectionResult,
    output: str | Path,
    source_name: str,
    generated_at: datetime | None = None,
) -> Path:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    document = result_document(result, source_name, generated_at)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _evidence_rows(alert: Alert) -> str:
    rows = []
    for event in alert.evidence:
        rows.append(
            "<tr>"
            f"<td>{html.escape(event.timestamp.isoformat())}</td>"
            f"<td>{html.escape(event.username)}</td>"
            f"<td><code>{html.escape(event.source_ip)}</code></td>"
            f"<td>{html.escape(event.status)}</td>"
            "</tr>"
        )
    return "".join(rows)


def render_html_report(
    result: DetectionResult, source_name: str, generated_at: datetime | None = None
) -> str:
    created = generated_at or datetime.now(timezone.utc)
    counts = result.severity_counts
    cards = "".join(
        f'<div class="metric {severity}"><span>{severity.title()}</span><strong>{count}</strong></div>'
        for severity, count in counts.items()
    )
    alert_sections = []
    for alert in result.alerts:
        username = html.escape(alert.username) if alert.username else "Multiple accounts"
        alert_sections.append(
            f"""
            <article class="alert">
              <div class="alert-heading">
                <div><span class="badge {alert.severity.label}">{alert.severity.label.upper()}</span>
                <span class="rule">{html.escape(alert.rule_id)}</span></div>
                <code>{html.escape(alert.alert_id)}</code>
              </div>
              <h2>{html.escape(alert.title)}</h2>
              <p>{html.escape(alert.description)}</p>
              <dl>
                <div><dt>User</dt><dd>{username}</dd></div>
                <div><dt>Source IP</dt><dd><code>{html.escape(alert.source_ip)}</code></dd></div>
                <div><dt>First seen</dt><dd>{html.escape(alert.first_seen.isoformat())}</dd></div>
                <div><dt>Last seen</dt><dd>{html.escape(alert.last_seen.isoformat())}</dd></div>
                <div><dt>MITRE ATT&amp;CK</dt><dd>{html.escape(alert.mitre_attack_id)} — {html.escape(alert.mitre_attack_name)}</dd></div>
              </dl>
              <h3>Recommended response</h3>
              <p>{html.escape(alert.recommendation)}</p>
              <details>
                <summary>Evidence ({alert.event_count} events)</summary>
                <div class="table-wrap"><table><thead><tr><th>Timestamp (UTC)</th><th>User</th><th>Source IP</th><th>Status</th></tr></thead>
                <tbody>{_evidence_rows(alert)}</tbody></table></div>
              </details>
            </article>
            """
        )
    empty_state = (
        '<section class="empty"><h2>No threats detected</h2><p>No enabled rule matched the supplied events.</p></section>'
        if not alert_sections
        else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authentication Threat Detection Report</title>
  <style>
    :root {{ color-scheme: dark; --bg:#07111f; --panel:#101d2f; --line:#25354d; --text:#e8eef7; --muted:#9fb0c8; }}
    * {{ box-sizing:border-box; }} body {{ margin:0; background:var(--bg); color:var(--text); font:15px/1.55 system-ui,sans-serif; }}
    main {{ width:min(1100px,92%); margin:3rem auto; }} header {{ margin-bottom:2rem; }} h1 {{ margin:.25rem 0; font-size:clamp(1.8rem,4vw,2.7rem); }}
    .eyebrow,.rule,dt {{ color:var(--muted); text-transform:uppercase; letter-spacing:.08em; font-size:.75rem; }}
    .summary {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:.8rem; margin:1.5rem 0 2.5rem; }}
    .metric {{ background:var(--panel); border:1px solid var(--line); border-top:3px solid var(--muted); border-radius:10px; padding:1rem; }}
    .metric span {{ display:block; color:var(--muted); }} .metric strong {{ font-size:1.9rem; }}
    .metric.low,.badge.low {{ border-color:#38bdf8; }} .metric.medium,.badge.medium {{ border-color:#facc15; }}
    .metric.high,.badge.high {{ border-color:#fb923c; }} .metric.critical,.badge.critical {{ border-color:#f43f5e; }}
    .alert,.empty {{ background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:1.4rem; margin:1rem 0; }}
    .alert-heading {{ display:flex; justify-content:space-between; gap:1rem; align-items:center; }}
    .badge {{ display:inline-block; border:1px solid; border-radius:999px; padding:.15rem .55rem; margin-right:.6rem; font-size:.75rem; font-weight:700; }}
    dl {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:.8rem; }} dl div {{ border-left:2px solid var(--line); padding-left:.7rem; }}
    dt,dd {{ margin:0; }} code {{ color:#bae6fd; }} details {{ margin-top:1rem; }} summary {{ cursor:pointer; font-weight:650; }}
    .table-wrap {{ overflow-x:auto; }} table {{ width:100%; border-collapse:collapse; margin-top:1rem; }} th,td {{ padding:.6rem; text-align:left; border-bottom:1px solid var(--line); }}
    .meta {{ color:var(--muted); }} footer {{ color:var(--muted); margin-top:2rem; border-top:1px solid var(--line); padding-top:1rem; }}
  </style>
</head>
<body><main>
  <header><div class="eyebrow">Security Operations Report</div><h1>Authentication Threat Detection</h1>
    <p class="meta">Source: {html.escape(source_name)} · Generated: {html.escape(created.isoformat())} · Events processed: {result.events_processed}</p>
  </header>
  <section class="summary" aria-label="Alert summary">{cards}</section>
  {empty_state}{''.join(alert_sections)}
  <footer>Generated by Auth Threat Detector. Findings require analyst validation and should not be treated as proof of compromise.</footer>
</main></body></html>
"""


def write_html_report(
    result: DetectionResult,
    output: str | Path,
    source_name: str,
    generated_at: datetime | None = None,
) -> Path:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html_report(result, source_name, generated_at), encoding="utf-8")
    return path
