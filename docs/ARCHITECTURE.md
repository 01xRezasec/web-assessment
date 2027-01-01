# Architecture

- `cli.py` provides the interactive menu, collects the target, and requires explicit authorization before DNS resolution or network activity.
- `scope.py` normalizes HTTP(S) input, enforces supported ports, resolves the target once, and rejects non-global addresses. It returns the validated IP addresses for connection pinning.
- `scanner.py` performs HTTPS GET requests using only the fixed set of public IP addresses validated by `scope.py`. If a TCP connection to one validated address fails, it tries the next validated address without resolving DNS again; TLS handshake or certificate-verification failures are not masked by fallback. Hostname-based TLS SNI and certificate verification remain tied to the original hostname. Redirects are manually validated and limited to the original HTTPS hostname and port 443. An additional read-only GET sends a reserved synthetic Origin value for CORS response analysis, and a separate bounded GET retrieves the well-known security.txt document.
- `checks.py` evaluates baseline security headers and cookie attributes into structured findings.
- `cors.py` evaluates the observed CORS response, distinguishes wildcard public access from origin reflection, and avoids treating wildcard-only policies as vulnerabilities.
- `policy.py` performs semantic analysis of CSP directives, HSTS directives, and public technology-banner disclosure; findings describe observed configuration, not exploitability.
- `securitytxt.py` validates the RFC 9116 well-known security.txt response, including UTF-8 media type and encoding, field syntax, Contact URIs, UTC Expires, optional Canonical, and a bounded document read. 
- `reports.py` writes JSON and HTML reports. HTML values are escaped before insertion.
- `tests/` verifies normalization, scope rejection, DNS answer validation, multi-address connection fallback, hostname-based TLS verification, cookie redaction, CORS response semantics, RFC 9116 security.txt parsing, and risk classification.

Findings remain structured data so future releases can add checks without coupling assessment logic to terminal output or report formatting.

The CI workflow's live-acceptance job is explicitly gated by a push commit message containing `[live-acceptance]`. That job assesses only the ScaryNet-owned website configured in the workflow; ordinary pushes and pull-request checks do not perform live network assessment.
