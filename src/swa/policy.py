"""Semantic analysis for HTTP security policy headers.

These checks evaluate observable policy structure only. They do not prove
exploitability or application-wide protection.
"""
from swa.checks import Finding


def _header(headers, name):
    if hasattr(headers, "get"):
        value = headers.get(name, "")
    else:
        value = next(
            (v for k, v in headers.items() if str(k).lower() == name.lower()),
            "",
        )
    return str(value or "").strip()


def _parse_directives(value):
    directives = {}
    duplicates = []
    for raw in value.split(";"):
        tokens = raw.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name in directives:
            duplicates.append(name)
        else:
            directives[name] = tokens[1:]
    return directives, duplicates


def evaluate_csp(value):
    """Return evidence-based CSP structure findings without claiming exploitability."""
    if not value:
        return [Finding(
            "csp.presence", "Content Security Policy", "WARN", "MEDIUM",
            "No Content-Security-Policy header was observed.",
            "Define a policy appropriate to the application's resource model.",
            "Header absent.",
        )]

    directives, duplicates = _parse_directives(value)
    findings = [Finding(
        "csp.presence", "Content Security Policy", "PASS", "INFO",
        "A Content-Security-Policy header was observed.",
        "Review the policy against the application's actual resource requirements.",
        "Header present.",
    )]

    missing = [
        name for name in ("default-src", "script-src", "object-src", "base-uri")
        if name not in directives
    ]
    findings.append(Finding(
        "csp.coverage", "CSP directive coverage",
        "WARN" if missing else "PASS",
        "MEDIUM" if missing else "INFO",
        ("Important directives not explicitly defined: " + ", ".join(missing) + ".")
        if missing else "Core resource-restriction directives are explicitly defined.",
        "Define explicit directives where appropriate; consider object-src 'none' and a restrictive base-uri.",
        "Missing: " + (", ".join(missing) if missing else "none"),
    ))

    weak = []
    for name, sources in directives.items():
        if "'unsafe-inline'" in sources:
            weak.append(f"{name}: 'unsafe-inline'")
        if "'unsafe-eval'" in sources:
            weak.append(f"{name}: 'unsafe-eval'")
        if "*" in sources:
            weak.append(f"{name}: wildcard source")
    findings.append(Finding(
        "csp.weak-sources", "CSP broad or unsafe sources",
        "WARN" if weak else "PASS",
        "MEDIUM" if weak else "INFO",
        ("Potentially permissive source expressions observed: " + "; ".join(weak) + ".")
        if weak else "No wildcard, unsafe-inline, or unsafe-eval source expressions were observed.",
        "Replace broad sources with explicit origins and use nonces or hashes where feasible.",
        "; ".join(weak) if weak else "No listed weak source expressions observed.",
    ))

    if duplicates:
        findings.append(Finding(
            "csp.duplicate-directives", "Duplicate CSP directives", "WARN", "LOW",
            "Duplicate directives were observed: " + ", ".join(duplicates) + ".",
            "Remove duplicate directives and verify the browser-enforced policy.",
            ", ".join(duplicates),
        ))
    else:
        findings.append(Finding(
            "csp.duplicate-directives", "Duplicate CSP directives", "PASS", "INFO",
            "No duplicate directives were observed.",
            "Keep the policy unambiguous.",
            "No duplicates observed.",
        ))
    return findings


def evaluate_hsts(value):
    if not value:
        return [Finding(
            "hsts.policy", "HSTS policy", "WARN", "HIGH",
            "Strict-Transport-Security was not observed.",
            "Enable HSTS after confirming HTTPS is consistently available.",
            "Header absent.",
        )]

    directives = {}
    duplicates = []
    for raw in value.split(";"):
        part = raw.strip()
        if not part:
            continue
        name, separator, argument = part.partition("=")
        key = name.strip().lower()
        if key in directives:
            duplicates.append(key)
        else:
            directives[key] = argument.strip() if separator else ""

    raw_age = directives.get("max-age", "")
    valid_age = bool(raw_age) and raw_age.isdigit()
    age = int(raw_age) if valid_age else None
    issues = []
    if not valid_age or age == 0:
        issues.append("max-age must be a single positive integer")
    if duplicates:
        issues.append("duplicate directives: " + ", ".join(duplicates))
    if "preload" in directives and "includesubdomains" not in directives:
        issues.append("preload is present without includeSubDomains")
    status = "WARN" if issues else "PASS"
    return [Finding(
        "hsts.policy", "HSTS directive analysis", status,
        "HIGH" if issues else "INFO",
        ("; ".join(issues) + ".") if issues else
        f"Valid positive max-age observed ({age} seconds).",
        "Use a deliberate max-age; add includeSubDomains only when every subdomain supports HTTPS. Treat preload as an operational commitment.",
        value[:200],
    )]

def evaluate_information_disclosure(headers):
    findings = []
    for name, check_id, title in (
        ("server", "http.server-disclosure", "Server banner disclosure"),
        ("x-powered-by", "http.x-powered-by", "Technology banner disclosure"),
    ):
        value = _header(headers, name)
        findings.append(Finding(
            check_id, title, "WARN" if value else "PASS",
            "LOW" if value else "INFO",
            f"{name} header exposes a value." if value else f"No {name} header was observed.",
            "Remove unnecessary product and version details from public response headers.",
            value[:120] if value else "Header absent.",
        ))
    return findings


def evaluate_http_policy(headers):
    """Evaluate selected HTTP policy semantics from one response."""
    csp = _header(headers, "content-security-policy")
    hsts = _header(headers, "strict-transport-security")
    return [
        *evaluate_csp(csp),
        *evaluate_hsts(hsts),
        *evaluate_information_disclosure(headers),
    ]
