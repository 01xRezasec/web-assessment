# Web Assessment v1.1.0 — Quick Start

This page gets you from download to your first report. For the full explanation of every check and report field, continue to the [Full User Guide](USER-GUIDE.md).

## Before you start

- Use SWA only on a public website you own or are explicitly authorized to assess.
- Install Python 3.11 or newer.
- Download the `scarynet_web_assessment-1.1.0-py3-none-any.whl` package from the [v1.1.0 release](https://github.com/01xRezasec/web-assessment/releases/tag/v1.1.0).
- SWA is an interactive Python CLI, not a standalone Windows executable.

## Windows (PowerShell)

Open PowerShell in the folder containing the downloaded wheel:

```powershell
py --version
py -3 -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install .\\scarynet_web_assessment-1.1.0-py3-none-any.whl
.\\.venv\\Scripts\\swa.exe
```

## Linux

Open a terminal in the folder containing the downloaded wheel:

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ./scarynet_web_assessment-1.1.0-py3-none-any.whl
swa
```

## Run your first assessment

1. Select `1. Start assessment`.
2. Enter a public hostname or URL, for example `https://example.com`.
3. Check the normalized target displayed by SWA.
4. Confirm with `yes` only when you own the target or have explicit authorization. Any other response cancels before DNS resolution or network requests.
5. Read the terminal findings and summary.
6. Open the generated HTML report. Keep the JSON report when you need structured data.

SWA normalizes HTTP input to HTTPS. Only standard input ports 80 and 443 are accepted; assessment traffic uses HTTPS on port 443.

## Where are my reports?

Reports are written to a `reports/` directory under the terminal's current working directory. Choose the folder where you want reports first, then launch SWA from that folder.

Each run creates a timestamp-matched pair:

- `reports/swa-<UTC timestamp>.html`
- `reports/swa-<UTC timestamp>.json`

The exact filenames are printed when the run completes.

## What v1.1.0 checks

- HTTP security policy semantics, including selected CSP and HSTS directives.
- Public `Server` and `X-Powered-By` response-header disclosure.
- Cookie attributes and selected cookie-prefix rules; cookie names and values are redacted.
- Negotiated TLS protocol and peer certificate metadata/expiry.
- A controlled same-scope CORS GET using a synthetic Origin.
- RFC 9116 `/.well-known/security.txt` structure and selected fields, with a 64 KiB read limit.

It does not crawl, scan ports, brute-force, fuzz, exploit, authenticate, submit forms, or perform state-changing requests. A finding is an observed configuration signal, not proof of exploitability.

## Next

- [Full User Guide](USER-GUIDE.md) — all checks, statuses, risk summary, reports and troubleshooting.
- [Safety and Scope](SAFETY.md) — target validation and network boundaries.
- [Architecture](ARCHITECTURE.md) — implementation and request flow.
- [Release Notes](RELEASE-NOTES-v1.1.0.md) — changes introduced in v1.1.0.
