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
    """Assess cookie attributes without retaining cookie names or values."""
    if not values:
        return [Finding(
            "cookies", "Cookie attributes", "PASS", "INFO",
            "No Set-Cookie header observed.",
            "Assess authenticated routes separately."
        )]

    findings = []
    for index, raw in enumerate(values, 1):
        parts = [part.strip() for part in str(raw).split(";")]
        first = parts[0] if parts else ""
        cookie_name = first.partition("=")[0].strip()
        attributes = {}
        for item in parts[1:]:
            if not item:
                continue
            key, separator, value = item.partition("=")
            normalized = key.strip().lower()
            # Preserve duplicate attributes as an explicit ambiguity.
            if normalized in attributes:
                attributes[normalized] = None
            else:
                attributes[normalized] = value.strip() if separator else ""

        issues = []
        if "secure" not in attributes:
            issues.append("Secure is missing")
        if "httponly" not in attributes:
            issues.append("HttpOnly is missing")
        same_site = attributes.get("samesite", "")
        if same_site is None:
            issues.append("Duplicate SameSite attributes")
        elif str(same_site).lower() not in {"strict", "lax", "none"}:
            issues.append("SameSite is missing or invalid")
        elif str(same_site).lower() == "none" and "secure" not in attributes:
            issues.append("SameSite=None requires Secure")

        if "domain" in attributes:
            domain = attributes["domain"]
            if domain is None or not domain:
                issues.append("Domain attribute is empty or duplicated")
            else:
                issues.append("Domain attribute broadens cookie scope; review necessity")

        path = attributes.get("path")
        if path is None and "path" in attributes:
            issues.append("Duplicate Path attributes")
        elif path is not None and not str(path).startswith("/"):
            issues.append("Path attribute is malformed")

        if cookie_name.startswith("__Host-"):
            if "secure" not in attributes:
                issues.append("__Host- prefix requires Secure")
            if "domain" in attributes:
                issues.append("__Host- prefix forbids Domain")
            if path != "/":
                issues.append("__Host- prefix requires Path=/")
        elif cookie_name.startswith("__Secure-") and "secure" not in attributes:
            issues.append("__Secure- prefix requires Secure")

        findings.append(Finding(
            f"cookie.{index}", f"Cookie #{index}",
            "WARN" if issues else "PASS",
            "MEDIUM" if issues else "INFO",
            "; ".join(dict.fromkeys(issues))
            if issues else "Cookie attributes and prefix constraints passed.",
            "Set Secure and an appropriate SameSite value; use HttpOnly for cookies not read by client-side scripts. Review Domain and Path scope. Enforce __Host- and __Secure- prefix requirements where used.",
            "Cookie name and value redacted; attributes only."
        ))
    return findings
