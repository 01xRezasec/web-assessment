# ScaryNet Web Assessment v1.1.0

> Draft release notes. This document describes the proposed v1.1.0 changes on the development branch; it is not a publication announcement. The release remains unpublished until the pull request is reviewed, merged, and an approved release is created.

## Overview

Web Assessment v1.1.0 expands the original low-impact HTTP security-header review into a modular, evidence-oriented assessment of selected public HTTP, TLS, cookie, CORS, and security-disclosure configuration.

The tool remains a configuration assessment utility. It is not a web vulnerability scanner or penetration-testing framework, and a finding does not by itself establish exploitability.

## What's new

### HTTP security policy analysis
- Parses Content Security Policy directives and reports missing core directives, wildcard sources, `'unsafe-inline'`, `'unsafe-eval'`, and duplicate directives.
- Evaluates HSTS `max-age`, duplicate directives, and the relationship between `preload` and `includeSubDomains`.
- Reports public `Server` and `X-Powered-By` response-header disclosure.

### TLS and certificate metadata
- Reports certificate validity start and expiry.
- Summarizes peer certificate DNS/IP Subject Alternative Name entries and issuer metadata exposed by Python's TLS runtime.
- Reports the negotiated TLS protocol.
- Uses Python's default TLS context for certificate-chain and hostname verification during the handshake; it does not claim a separate full certificate-chain or cryptographic audit.

### Cookie configuration
- Reviews `Secure`, `HttpOnly`, and `SameSite` attributes.
- Checks `SameSite=None` with `Secure`, duplicate attributes, and `__Host-` / `__Secure-` prefix constraints.
- Flags broad `Domain` scope and malformed `Path` attributes for review.
- Redacts cookie names and values from findings.

### Controlled CORS response review
- Sends one additional same-scope HTTPS GET with a reserved synthetic Origin value.
- Identifies reflected synthetic origins and inconsistent wildcard/credential response headers.
- Does not classify wildcard-only CORS as a vulnerability and does not perform OPTIONS/preflight requests.

### RFC 9116 security.txt
- Retrieves `/.well-known/security.txt` over the already validated HTTPS destination.
- Checks availability, media type/UTF-8 encoding, field-line syntax, Contact URI presence, UTC Expires, and optional Canonical URL structure.
- Limits the document read to 64 KiB and avoids including Contact or Canonical values in findings.

### Network connection safety
- Uses only the fixed public IP addresses returned by scope validation.
- Falls back to another already-validated address when a TCP connection fails, without resolving DNS again.
- Preserves the original hostname for TLS SNI and certificate verification.
- Does not retry other addresses after TLS handshake or certificate-verification failures.

### Reporting and packaging
- Centralizes the package version and uses it in generated reports.
- Retains JSON and HTML reports, with HTML escaping and query-string redaction.
- Adds structured check identifiers to findings and documents the assessment architecture and request flow.

## Safety and scope

- Requires Python 3.11 or newer.
- Supports public HTTPS targets on the standard HTTPS port; HTTP input is normalized to HTTPS.
- Requires the operator to confirm ownership or explicit authorization before network activity.
- Uses low-impact GET requests only.
- Does not crawl pages, scan ports, brute-force, fuzz, exploit vulnerabilities, submit forms, or perform state-changing requests.
- Redirects remain restricted to HTTPS on the original hostname and standard port.
- CORS and security.txt checks are limited to the explicitly documented additional requests.

## Validation

The development branch passed GitHub Actions on:
- Ubuntu / Python 3.11
- Ubuntu / Python 3.12
- Windows / Python 3.11
- Windows / Python 3.12

The authorized live-acceptance job against the ScaryNet-owned website also passed. The CI workflow uploaded the `scary-net-live-acceptance-report` artifact.

## Upgrade notes

This is a proposed feature release from v1.0.0. The interactive menu workflow remains in place. No third-party runtime dependencies are introduced.

## Known limitations

- Findings are based on the observed public response and do not prove application-wide behavior or exploitability.
- TLS certificate reporting is limited to peer metadata exposed by Python's standard library and successful default-context verification.
- CORS behavior is sampled with one synthetic Origin GET; authenticated routes, browser preflight behavior, and application-specific endpoints require separate authorized review.
- security.txt checks validate selected RFC 9116 structure and fields, not the entire disclosure process or contact responsiveness.
- No crawling or authenticated application assessment is performed.
