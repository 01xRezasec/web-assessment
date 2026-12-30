import html
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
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
        "version": "1.0.0",
        "target": safe_target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary(findings),
        "findings": [asdict(item) for item in findings],
    }

    json_path = output_dir / f"swa-{timestamp}.json"
    html_path = output_dir / f"swa-{timestamp}.html"
    json_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    rows = "".join(
        "<tr>" + "".join(
            f"<td>{html.escape(str(value))}</td>"
            for value in (
                item.status, item.severity, item.title, item.description,
                item.evidence, item.recommendation
            )
        ) + "</tr>"
        for item in findings
    )
    document = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>ScaryNet Web Assessment</title></head><body>"
        "<h1>ScaryNet Web Assessment</h1><p>"
        + html.escape(safe_target)
        + "</p><pre>"
        + html.escape(json.dumps(data["summary"], indent=2))
        + "</pre><table border=\"1\"><thead><tr>"
        "<th>Status</th><th>Severity</th><th>Check</th><th>Details</th>"
        "<th>Evidence</th><th>Advice</th></tr></thead><tbody>"
        + rows
        + "</tbody></table></body></html>"
    )
    html_path.write_text(document, encoding="utf-8")
    return json_path, html_path
