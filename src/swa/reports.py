import html
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from swa import __version__
from urllib.parse import urlsplit, urlunsplit


def summary(findings):
    counts = {
        status: sum(item.status == status for item in findings)
        for status in ("PASS", "WARN", "FAIL")
    }
    if any(
        item.severity == "HIGH" and item.status in ("WARN", "FAIL")
        for item in findings
    ):
        risk = "HIGH"
    elif counts["WARN"] or counts["FAIL"]:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {
        "total": len(findings),
        **{key.lower(): value for key, value in counts.items()},
        "risk_level": risk,
    }


def _status_class(value):
    normalized = str(value).strip().lower()
    return normalized if normalized in {"pass", "warn", "fail", "high", "medium", "low", "info"} else "neutral"


def _render_html(data):
    report_summary = data["summary"]
    target = html.escape(data["target"])
    generated_at = html.escape(data["generated_at"])
    risk = _status_class(report_summary["risk_level"])

    cards = "".join(
        f"""
        <article class="stat-card stat-{status.lower()}">
          <span class="stat-label">{label}</span>
          <strong class="stat-value">{report_summary[key]}</strong>
        </article>
        """
        for status, label, key in (
            ("total", "Total checks", "total"),
            ("pass", "Passed", "pass"),
            ("warn", "Warnings", "warn"),
            ("fail", "Failed", "fail"),
        )
    )

    rows = []
    for item in data["findings"]:
        status = _status_class(item["status"])
        severity = _status_class(item["severity"])
        rows.append(
            "<tr>"
            f'<td><span class="badge badge-{status}">{html.escape(str(item["status"]))}</span></td>'
            f'<td><span class="severity severity-{severity}">{html.escape(str(item["severity"]))}</span></td>'
            f'<td><span class="check-title">{html.escape(str(item["title"]))}</span>'
            f'<span class="check-id">{html.escape(str(item["check_id"]))}</span></td>'
            f'<td>{html.escape(str(item["description"]))}</td>'
            f'<td class="evidence">{html.escape(str(item["evidence"]) or "—")}</td>'
            f'<td>{html.escape(str(item["recommendation"]))}</td>'
            "</tr>"
        )

    table_rows = "".join(rows) or (
        '<tr><td class="empty-state" colspan="6">No findings were recorded.</td></tr>'
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <title>ScaryNet Web Assessment — Security Report</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #08090b;
      --surface: #111318;
      --surface-raised: #171a21;
      --border: #272b35;
      --text: #f3f4f6;
      --muted: #9299a6;
      --red: #e63946;
      --green: #35c98a;
      --amber: #f0ad4e;
      --danger: #ff5964;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: radial-gradient(ellipse at 50% -20%, #20232c 0, var(--bg) 58%);
      color: var(--text);
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.55;
      min-height: 100vh;
    }}
    .page {{ width: min(1440px, calc(100% - 48px)); margin: 0 auto; padding: 44px 0 32px; }}
    .topline {{ display: flex; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 34px; }}
    .brand {{ display: flex; align-items: center; gap: 12px; font-weight: 750; letter-spacing: .02em; }}
    .brand-mark {{ display: grid; place-items: center; width: 38px; height: 38px; border-radius: 11px; background: rgba(230,57,70,.13); border: 1px solid rgba(230,57,70,.38); color: var(--red); font-size: 20px; }}
    .brand-name {{ font-size: 15px; }}
    .brand-tagline {{ display: block; color: var(--muted); font-size: 10px; letter-spacing: .18em; font-weight: 600; }}
    .report-type {{ color: var(--muted); font-size: 12px; letter-spacing: .12em; text-transform: uppercase; }}
    .hero {{ display: flex; align-items: flex-end; justify-content: space-between; gap: 28px; margin-bottom: 26px; }}
    h1 {{ margin: 0 0 8px; font-size: clamp(28px, 4vw, 42px); line-height: 1.12; letter-spacing: -.04em; }}
    .subtitle {{ margin: 0; color: var(--muted); font-size: 14px; }}
    .risk-card {{ min-width: 170px; padding: 15px 18px; border: 1px solid var(--border); border-radius: 13px; background: var(--surface); }}
    .risk-label {{ display: block; color: var(--muted); font-size: 10px; letter-spacing: .13em; text-transform: uppercase; }}
    .risk-value {{ display: inline-flex; align-items: center; gap: 8px; margin-top: 5px; font-size: 18px; font-weight: 800; }}
    .risk-value::before {{ content: ""; width: 8px; height: 8px; border-radius: 50%; background: currentColor; box-shadow: 0 0 12px currentColor; }}
    .risk-high {{ color: var(--danger); }} .risk-medium {{ color: var(--amber); }} .risk-low {{ color: var(--green); }}
    .target-panel {{ padding: 16px 18px; border: 1px solid var(--border); border-radius: 13px; background: rgba(17,19,24,.88); margin-bottom: 22px; }}
    .eyebrow {{ display: block; margin-bottom: 5px; color: var(--muted); font-size: 10px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; }}
    .target {{ overflow-wrap: anywhere; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }}
    .stats {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 0 0 30px; }}
    .stat-card {{ min-height: 104px; padding: 17px 18px; border: 1px solid var(--border); border-radius: 13px; background: var(--surface); position: relative; overflow: hidden; }}
    .stat-card::after {{ content: ""; position: absolute; inset: auto 0 0; height: 2px; background: var(--border); }}
    .stat-pass::after {{ background: var(--green); }} .stat-warn::after {{ background: var(--amber); }} .stat-fail::after {{ background: var(--danger); }}
    .stat-label {{ display: block; color: var(--muted); font-size: 12px; }}
    .stat-value {{ display: block; margin-top: 5px; font-size: 30px; line-height: 1.1; font-weight: 780; font-variant-numeric: tabular-nums; }}
    .section-heading {{ display: flex; align-items: baseline; justify-content: space-between; gap: 12px; margin: 0 0 12px; }}
    h2 {{ margin: 0; font-size: 17px; letter-spacing: -.02em; }}
    .section-meta {{ color: var(--muted); font-size: 12px; }}
    .table-wrap {{ overflow: hidden; border: 1px solid var(--border); border-radius: 14px; background: var(--surface); }}
    table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 12px; }}
    thead {{ background: #191c24; }}
    th {{ padding: 13px 14px; color: #aeb5c1; font-size: 10px; font-weight: 700; letter-spacing: .1em; text-transform: uppercase; }}
    td {{ padding: 15px 14px; border-top: 1px solid var(--border); vertical-align: top; color: #cbd0d8; }}
    tbody tr:nth-child(even) {{ background: rgba(255,255,255,.018); }}
    tbody tr:hover {{ background: rgba(255,255,255,.035); }}
    .badge {{ display: inline-flex; align-items: center; padding: 4px 8px; border-radius: 6px; font-size: 10px; font-weight: 800; letter-spacing: .06em; }}
    .badge-pass {{ color: var(--green); background: rgba(53,201,138,.12); }}
    .badge-warn {{ color: var(--amber); background: rgba(240,173,78,.12); }}
    .badge-fail {{ color: var(--danger); background: rgba(255,89,100,.13); }}
    .severity {{ font-size: 10px; font-weight: 750; letter-spacing: .04em; }}
    .severity-high {{ color: var(--danger); }} .severity-medium {{ color: var(--amber); }} .severity-low {{ color: #a9b4c4; }} .severity-info {{ color: var(--muted); }}
    .check-title {{ display: block; color: var(--text); font-weight: 700; }}
    .check-id {{ display: block; margin-top: 3px; color: #77808e; font-family: ui-monospace, monospace; font-size: 10px; }}
    .evidence {{ color: #aeb6c3; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }}
    .empty-state {{ padding: 30px; color: var(--muted); text-align: center; }}
    footer {{ display: flex; justify-content: space-between; gap: 12px; margin-top: 22px; color: #707987; font-size: 11px; }}
    @media (max-width: 900px) {{
      .stats {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
      .table-wrap {{ overflow-x: auto; }}
      table {{ min-width: 850px; }}
    }}
    @media (max-width: 600px) {{
      .page {{ width: min(100% - 28px, 1440px); padding-top: 25px; }}
      .topline {{ margin-bottom: 25px; }}
      .report-type {{ display: none; }}
      .hero {{ align-items: flex-start; flex-direction: column; gap: 16px; }}
      .risk-card {{ width: 100%; }}
      .stats {{ gap: 9px; }}
      .stat-card {{ min-height: 90px; padding: 13px; }}
      .stat-value {{ font-size: 25px; }}
      footer {{ flex-direction: column; }}
    }}
    @media print {{
      :root {{ color-scheme: light; }}
      body {{ background: #fff; color: #15171b; }}
      .page {{ width: 100%; padding: 0; }}
      .target-panel, .stat-card, .risk-card, .table-wrap {{ background: #fff; border-color: #d8dce3; }}
      .subtitle, .eyebrow, .stat-label, .section-meta, footer, td {{ color: #454b55; }}
      thead {{ background: #eef0f4; }}
      th {{ color: #333; }}
      .check-title {{ color: #111; }}
      tbody tr:nth-child(even) {{ background: #f8f9fb; }}
    }}
  </style>
</head>
<body>
  <main class="page">
    <div class="topline">
      <div class="brand">
        <span class="brand-mark">S</span>
        <span class="brand-name">ScaryNet<span class="brand-tagline">THINK. BUILD. SECURE.</span></span>
      </div>
      <span class="report-type">Security assessment report · v{html.escape(data["version"])}</span>
    </div>

    <header class="hero">
      <div>
        <h1>Web Assessment</h1>
        <p class="subtitle">Security configuration findings and assessment summary</p>
      </div>
      <div class="risk-card">
        <span class="risk-label">Overall risk level</span>
        <span class="risk-value risk-{risk}">{html.escape(report_summary["risk_level"])}</span>
      </div>
    </header>

    <section class="target-panel" aria-label="Assessment target">
      <span class="eyebrow">Assessed target</span>
      <div class="target">{target}</div>
    </section>

    <section class="stats" aria-label="Assessment statistics">
      {cards}
    </section>

    <section aria-labelledby="findings-heading">
      <div class="section-heading">
        <h2 id="findings-heading">Assessment findings</h2>
        <span class="section-meta">{report_summary["total"]} checks recorded</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">Status</th>
              <th scope="col">Severity</th>
              <th scope="col">Check</th>
              <th scope="col">Details</th>
              <th scope="col">Evidence</th>
              <th scope="col">Recommendation</th>
            </tr>
          </thead>
          <tbody>{table_rows}</tbody>
        </table>
      </div>
    </section>

    <footer>
      <span>Generated by ScaryNet Web Assessment</span>
      <span>{generated_at}</span>
    </footer>
  </main>
</body>
</html>
"""


def save(target, findings):
    output_dir = Path("reports")
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    parsed_target = urlsplit(target)
    safe_target = urlunsplit((
        parsed_target.scheme, parsed_target.netloc,
        parsed_target.path, "", ""
    ))
    data = {
        "tool": "ScaryNet Web Assessment",
        "version": __version__,
        "target": safe_target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary(findings),
        "findings": [asdict(item) for item in findings],
    }

    json_path = output_dir / f"swa-{timestamp}.json"
    html_path = output_dir / f"swa-{timestamp}.html"
    json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    html_path.write_text(_render_html(data), encoding="utf-8")
    return json_path, html_path
