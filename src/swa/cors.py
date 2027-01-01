"""Low-impact CORS response assessment using a synthetic Origin value.

The probe sends one additional GET request and inspects response headers only.
It does not fetch or retain response bodies.
"""
from swa.checks import Finding


PROBE_ORIGIN = "https://scarynet-cors-probe.invalid"


def evaluate_cors(headers, probe_origin=PROBE_ORIGIN):
    """Evaluate observable CORS response semantics without claiming exploitability."""
    allow_origin = str(headers.get("Access-Control-Allow-Origin", "") or "").strip()
    allow_credentials = str(
        headers.get("Access-Control-Allow-Credentials", "") or ""
    ).strip().lower()
    vary = str(headers.get("Vary", "") or "")

    if not allow_origin:
        return [Finding(
            "cors.allow-origin", "Cross-Origin Resource Sharing", "PASS", "INFO",
            "No Access-Control-Allow-Origin response header was observed for the synthetic Origin probe.",
            "Reassess authenticated and application-specific endpoints when their CORS behavior is in scope.",
            "Access-Control-Allow-Origin absent.",
        )]

    if "," in allow_origin:
        return [Finding(
            "cors.allow-origin", "CORS origin response", "WARN", "MEDIUM",
            "Access-Control-Allow-Origin contains multiple origins; this is not a valid single-origin response value.",
            "Return either one explicitly allowed origin or the wildcard, according to the resource's access model.",
            allow_origin[:200],
        )]

    if allow_origin == "*":
        if allow_credentials == "true":
            return [Finding(
                "cors.wildcard-credentials", "CORS wildcard with credentials", "WARN", "MEDIUM",
                "Wildcard origin and credential allowance were both observed. Browsers reject credentialed CORS responses using a wildcard origin, so this is a configuration inconsistency rather than proof of credential exposure.",
                "Choose an explicit trusted origin when credentialed cross-origin access is required; otherwise remove the credential allowance.",
                "Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
            )]
        return [Finding(
            "cors.wildcard-origin", "Public wildcard CORS policy", "PASS", "INFO",
            "The response allows any origin without credentialed CORS access. A wildcard alone is not evidence of a vulnerability.",
            "Confirm that the returned resource is intended to be publicly readable cross-origin.",
            "Access-Control-Allow-Origin: *",
        )]

    if allow_origin == probe_origin:
        return [Finding(
            "cors.origin-reflection", "CORS origin reflection", "WARN", "MEDIUM",
            "The response returned the synthetic untrusted Origin value, indicating that the supplied origin is accepted or reflected.",
            "Review the server-side origin allowlist and ensure it uses exact, trusted origins. Assess credentialed endpoints separately.",
            "Access-Control-Allow-Origin matched the synthetic probe origin."
            + (" Vary: Origin observed." if "origin" in vary.lower() else " Vary: Origin not observed."),
        )]

    if allow_credentials == "true":
        return [Finding(
            "cors.fixed-origin-credentials", "Credentialed CORS policy", "PASS", "INFO",
            "A specific Access-Control-Allow-Origin value and credential allowance were observed; the synthetic untrusted origin was not reflected.",
            "Verify that the configured origin is an explicitly trusted application origin.",
            f"Access-Control-Allow-Origin: {allow_origin[:160]}; Access-Control-Allow-Credentials: true",
        )]

    return [Finding(
        "cors.fixed-origin", "Specific CORS origin policy", "PASS", "INFO",
        "A specific Access-Control-Allow-Origin value was returned; the synthetic untrusted origin was not reflected.",
        "Keep the allowed-origin list explicit and review it as application dependencies change.",
        f"Access-Control-Allow-Origin: {allow_origin[:160]}",
    )]
