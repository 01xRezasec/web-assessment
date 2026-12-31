from dataclasses import dataclass


@dataclass
class Finding:
    check_id: str
    title: str
    status: str
    severity: str
    description: str
    recommendation: str
    evidence: str = ""


HEADERS = {
    "strict-transport-security": (
        "HSTS", "HIGH", "Configure Strict-Transport-Security."
    ),
    "content-security-policy": (
        "Content Security Policy", "MEDIUM",
        "Define a restrictive Content-Security-Policy."
    ),
    "x-content-type-options": (
        "MIME sniffing protection", "LOW",
        "Set X-Content-Type-Options: nosniff."
    ),
    "referrer-policy": (
        "Referrer policy", "LOW",
        "Set a privacy-conscious Referrer-Policy."
    ),
    "permissions-policy": (
        "Permissions Policy", "LOW",
        "Disable unneeded browser features."
    ),
    "x-frame-options": (
        "Clickjacking protection", "MEDIUM",
        "Use CSP frame-ancestors and legacy X-Frame-Options where appropriate."
    ),
}


def evaluate_headers(headers):
    values = {str(key).lower(): str(value).strip()
              for key, value in headers.items()}
    findings = []

    for key, (title, severity, advice) in HEADERS.items():
        value = values.get(key, "")
        present = bool(value)
        valid = present
        if key == "x-content-type-options":
            valid = value.lower() == "nosniff"
        elif key == "strict-transport-security":
            max_age = None
            for part in value.split(";"):
                name, separator, raw_value = part.strip().partition("=")
                if separator and name.lower() == "max-age":
                    if raw_value.isdigit():
                        max_age = int(raw_value)
            valid = max_age is not None and max_age > 0

        if not present:
            status, detail = "WARN", "Header is missing."
        elif not valid:
            status, detail = "WARN", "Header is present but its value needs review."
        else:
            status, detail = "PASS", "Header is present."

        findings.append(Finding(
            "header." + key, title, status,
            "INFO" if status == "PASS" else severity,
            detail,
            "Review policy periodically." if status == "PASS" else advice,
            value[:200]
        ))
    return findings


def evaluate_cookies(values):
    if not values:
        return [Finding(
            "cookies", "Cookie attributes", "PASS", "INFO",
            "No Set-Cookie header observed.",
            "Assess authenticated routes separately."
        )]

    findings = []
    for index, raw in enumerate(values, 1):
        attributes = {}
        for item in raw.split(";")[1:]:
            item = item.strip()
            if not item:
                continue
            key, separator, value = item.partition("=")
            attributes[key.strip().lower()] = value.strip() if separator else ""

        missing = []
        if "secure" not in attributes:
            missing.append("Secure")
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        same_site = attributes.get("samesite", "").lower()
        if same_site not in {"strict", "lax", "none"}:
            missing.append("SameSite")

        findings.append(Finding(
            f"cookie.{index}", f"Cookie #{index}",
            "WARN" if missing else "PASS",
            "MEDIUM" if missing else "INFO",
            "Missing or invalid: " + ", ".join(missing)
            if missing else "Recommended attributes present.",
            "Set Secure, HttpOnly where appropriate, and a suitable SameSite value.",
            "Cookie value and name redacted."
        ))
    return findings
