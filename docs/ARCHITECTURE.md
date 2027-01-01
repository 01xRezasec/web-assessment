# Architecture

- `cli.py` provides the interactive menu, collects the target, and requires explicit authorization before DNS resolution or network activity.
- `scope.py` normalizes HTTP(S) input, enforces supported ports, resolves the target once, and rejects non-global addresses. It returns the validated IP addresses for connection pinning.
- `scanner.py` performs HTTPS GET requests using a pinned public IP while preserving hostname-based TLS SNI and certificate verification. Redirects are manually validated and limited to the original HTTPS hostname and port 443. An additional read-only GET sends a reserved synthetic Origin value for CORS response analysis, and a separate bounded GET retrieves the well-known security.txt document.
- `checks.py` evaluates baseline security headers and cookie attributes into structured findings.
- `cors.py` evaluates the observed CORS response, distinguishes wildcard public access from origin reflection, and avoids treating wildcard-only policies as vulnerabilities.
- `policy.py` performs semantic analysis of CSP directives, HSTS directives, and public technology-banner disclosure; findings describe observed configuration, not exploitability.
- `securitytxt.py` validates the RFC 9116 well-known security.txt response, including UTF-8 media type and encoding, field syntax, Contact URIs, UTC Expires, optional Canonical, and a bounded document read.\n- `reports.py` writes JSON and HTML reports. HTML values are escaped before insertion.
- `tests/` verifies normalization, scope rejection, DNS answer validation, cookie redaction, CORS response semantics, RFC 9116 security.txt parsing, and risk classification.

Findings remain structured data so future releases can add checks without coupling assessment logic to terminal output or report formatting.
