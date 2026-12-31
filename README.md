# ScaryNet Web Assessment

**ScaryNet Web Assessment (SWA)** is an interactive command-line tool for low-impact checks of public web services you own or are explicitly authorized to assess.

## Features

- Interactive target entry; no command-line arguments or scripting required.
- HTTP input is normalized to HTTPS.
- Explicit authorization confirmation before DNS resolution or network activity.
- Public-address validation with pinned IP connections to reduce DNS-rebinding risk.
- HTTPS response and redirect-scope checks.
- Security-header and cookie-attribute review.
- TLS protocol and certificate-expiry checks using the same verified HTTPS session.
- PASS / WARN / FAIL findings with a risk summary.
- Timestamped JSON reports.
- Responsive, dark-themed HTML reports with ScaryNet branding, risk indicators, status colors, and assessment summary cards.

## Requirements

- Python 3.11 or newer.
- Network access to the authorized public target on HTTPS port 443.

## Install

Clone the repository, enter its directory, and install the package:

```bash
python -m pip install -e .
```

Start the interactive tool:

```bash
swa
```

You can also run it as a Python module:

```bash
python -m swa
```

Select **Start assessment**, enter a hostname or URL, and confirm that you own the target or have explicit permission to assess it. Reports are written to the local `reports/` directory.

## Checks included in v1.0

- HTTPS response status
- Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy
- X-Frame-Options
- Secure, HttpOnly, and SameSite cookie attributes
- Negotiated TLS protocol
- TLS certificate expiry

## Safety limits

SWA uses HTTPS on port 443 and follows at most three redirects, only when they remain on the original hostname and HTTPS. It rejects non-global destination addresses and pins network connections to the validated IP. Cookie values and names are not written to findings.

It does **not** crawl, scan ports, brute-force, exploit, fuzz, submit forms, or issue state-changing requests. It is not a full penetration-testing framework. Read [Safety and Scope](docs/SAFETY.md) before use.

## Development

Run the test suite:

```bash
python -m pip install -e . pytest
python -m pytest -q
```

See [Architecture](docs/ARCHITECTURE.md) for the module layout and the [Manual Testing Guide](docs/TESTING.md) for Windows and Linux acceptance checks.
