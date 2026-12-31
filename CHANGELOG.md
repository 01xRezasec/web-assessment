# Changelog

## [1.0.0] - Unreleased
- Interactive CLI with explicit authorization confirmation before DNS or network activity.
- HTTPS-only assessment on standard port 443, with public IP validation and pinned connections.
- Same-host HTTPS redirect handling, limited to three redirects.
- Security-header, cookie-attribute, TLS protocol and certificate-expiry checks.
- PASS / WARN / FAIL findings and HIGH / MEDIUM / LOW risk summary.
- Timestamped JSON reports and responsive, dark-themed HTML reports with ScaryNet branding, status colors, summary cards, and risk indicators.
- HTML escaping, Cookie redaction and URL query redaction in generated reports.
- Automated tests for scope validation, DNS pinning, redirect boundaries, authorization flow and report safety, including HTML dashboard rendering.
- CI coverage for Python 3.11 and 3.12 on Linux and Windows, including source and wheel builds.
- Windows and Linux manual acceptance-test guide.
