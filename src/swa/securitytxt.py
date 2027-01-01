"""RFC 9116 security.txt presence and structure checks."""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit


MAX_SECURITY_TXT_BYTES = 64 * 1024


def _finding(check_id, title, status, severity, description, recommendation, evidence=""):
    from swa.checks import Finding
    return Finding(
        check_id, title, status, severity, description, recommendation, evidence
    )


def _header(headers, name):
    value = headers.get(name, "") if hasattr(headers, "get") else ""
    return str(value or "").strip()


def _parse_expiry(value):
    raw = value.strip()
    if "T" not in raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        return None
    return parsed.astimezone(timezone.utc)


def evaluate_security_txt(status, headers, body, truncated=False, now=None):
    """Evaluate a bounded /.well-known/security.txt response.

    Only public metadata is inspected. The caller must fetch the document over
    the already validated, pinned HTTPS connection.
    """
    if status == 404:
        return [_finding(
            "securitytxt.presence", "security.txt availability", "WARN", "LOW",
            "No security.txt file was found at the RFC 9116 well-known location.",
            "Publish a security.txt file at /.well-known/security.txt with valid Contact and Expires fields.",
            "HTTP 404.",
        )]
    if status in (401, 403):
        return [_finding(
            "securitytxt.presence", "security.txt availability", "WARN", "LOW",
            f"The well-known security.txt resource returned HTTP {status} and could not be reviewed.",
            "Make the public disclosure policy readable without authentication.",
            f"HTTP {status}.",
        )]
    if status != 200:
        return [_finding(
            "securitytxt.presence", "security.txt availability", "WARN", "LOW",
            f"The well-known security.txt resource returned HTTP {status}.",
            "Serve the disclosure policy with HTTP 200 at the well-known location.",
            f"HTTP {status}.",
        )]

    findings = [_finding(
        "securitytxt.presence", "security.txt availability", "PASS", "INFO",
        "A security.txt resource was returned from the RFC 9116 well-known location.",
        "Keep the disclosure policy current and reachable.",
        "HTTP 200 at /.well-known/security.txt.",
    )]

    content_type = _header(headers, "Content-Type").lower()
    content_type_ok = (
        content_type.split(";", 1)[0].strip() == "text/plain"
        and "charset=utf-8" in content_type.replace(" ", "")
    )
    if not content_type_ok:
        findings.append(_finding(
            "securitytxt.content-type", "security.txt media type", "WARN", "LOW",
            "The resource was not served with a text/plain media type.",
            "Serve security.txt as text/plain; charset=utf-8.",
            content_type[:160] or "Content-Type absent.",
        ))
    else:
        findings.append(_finding(
            "securitytxt.content-type", "security.txt media type", "PASS", "INFO",
            "The resource uses a text/plain media type.",
            "Use UTF-8 encoding for the document.",
            content_type[:160],
        ))

    if truncated:
        findings.append(_finding(
            "securitytxt.size", "security.txt document size", "WARN", "LOW",
            "The document exceeded the assessment read limit and was only partially inspected.",
            f"Keep the public security.txt document below {MAX_SECURITY_TXT_BYTES} bytes.",
            f"Read limit: {MAX_SECURITY_TXT_BYTES} bytes.",
        ))
        return findings

    try:
        text = body.decode("utf-8-sig") if isinstance(body, bytes) else str(body)
        text.encode("utf-8")
    except (UnicodeDecodeError, UnicodeEncodeError):
        findings.append(_finding(
            "securitytxt.encoding", "security.txt encoding", "FAIL", "MEDIUM",
            "The document is not valid UTF-8 text.",
            "Encode the security.txt document as UTF-8.",
            "UTF-8 decoding failed.",
        ))
        return findings

    fields = {}
    malformed = []
    for line_number, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition(":")
        if not separator or not name.strip():
            malformed.append(line_number)
            continue
        key = name.strip().lower()
        fields.setdefault(key, []).append(value.strip())

    findings.append(_finding(
        "securitytxt.syntax", "security.txt field syntax",
        "WARN" if malformed else "PASS",
        "LOW" if malformed else "INFO",
        ("One or more non-comment lines do not follow Field: Value syntax (lines "
         + ", ".join(str(number) for number in malformed) + ").")
        if malformed else "All non-comment lines use Field: Value syntax.",
        "Use one field per line in the form Field: Value; comments should start with #.",
        "Malformed line numbers: " + (", ".join(map(str, malformed)) if malformed else "none") + ".",
    ))

    contacts = fields.get("contact", [])
    def is_absolute_contact_uri(value):
        try:
            parsed = urlsplit(value)
            return bool(parsed.scheme) and (
                parsed.scheme.lower() != "https" or bool(parsed.netloc)
            ) and (
                parsed.scheme.lower() != "mailto" or bool(parsed.path)
            )
        except ValueError:
            return False

    valid_contacts = [
        value for value in contacts
        if not any(character.isspace() for character in value)
        and is_absolute_contact_uri(value)
    ]
    findings.append(_finding(
        "securitytxt.contact", "Security contact",
        "PASS" if valid_contacts else "FAIL", "INFO" if valid_contacts else "MEDIUM",
        (f"{len(valid_contacts)} supported Contact value(s) were found.")
        if valid_contacts else
        "No usable Contact field was found; RFC 9116 requires at least one contact URI.",
        "Provide at least one valid absolute Contact URI, such as mailto: or https:.",
        "Contact fields: " + str(len(contacts)) + "; supported: " + str(len(valid_contacts)) + ".",
    ))

    expiry_values = fields.get("expires", [])
    expiry = _parse_expiry(expiry_values[0]) if len(expiry_values) == 1 else None
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    if len(expiry_values) != 1:
        expiry_status, expiry_severity = "FAIL", "MEDIUM"
        expiry_detail = "Exactly one valid Expires field is required."
    elif expiry is None:
        expiry_status, expiry_severity = "FAIL", "MEDIUM"
        expiry_detail = "Expires must be a valid UTC date-time."
    elif expiry <= current.astimezone(timezone.utc):
        expiry_status, expiry_severity = "WARN", "MEDIUM"
        expiry_detail = "The security.txt Expires date has passed."
    elif expiry > current.astimezone(timezone.utc) + timedelta(days=366):
        expiry_status, expiry_severity = "WARN", "LOW"
        expiry_detail = "The Expires date is more than approximately one year in the future."
    else:
        expiry_status, expiry_severity = "PASS", "INFO"
        expiry_detail = "A future UTC Expires date within approximately one year was found."

    findings.append(_finding(
        "securitytxt.expires", "Security policy expiration",
        expiry_status, expiry_severity, expiry_detail,
        "Set one UTC Expires date-time in the future and refresh the document before it expires.",
        expiry_values[0][:100] if len(expiry_values) == 1 else
        f"Expires fields found: {len(expiry_values)}.",
    ))

    canonical_values = fields.get("canonical", [])
    if not canonical_values:
        findings.append(_finding(
            "securitytxt.canonical", "Canonical security.txt location", "PASS", "INFO",
            "No Canonical field was declared; this optional field is not required for basic validity.",
            "Consider adding a Canonical field pointing to the canonical HTTPS location of this file.",
            "Optional Canonical field absent.",
        ))
    else:
        def is_https_canonical(value):
            try:
                parsed = urlsplit(value)
                return parsed.scheme.lower() == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password
            except ValueError:
                return False

        canonical_valid = all(is_https_canonical(value) for value in canonical_values)
        findings.append(_finding(
            "securitytxt.canonical", "Canonical security.txt location",
            "PASS" if canonical_valid else "WARN",
            "INFO" if canonical_valid else "LOW",
            "HTTPS Canonical location(s) were declared."
            if canonical_valid else
            "One or more Canonical values are not HTTPS URLs.",
            "Use the canonical HTTPS URL for this security.txt document.",
            f"Canonical fields: {len(canonical_values)}.",
        ))

    return findings
