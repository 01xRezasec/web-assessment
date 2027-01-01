# ScaryNet Web Assessment (SWA)

**ScaryNet Web Assessment** is an interactive command-line tool for reviewing the externally visible HTTP security configuration of a public website you own or are explicitly authorized to assess.

It performs a deliberately narrow, low-impact assessment of selected HTTP, TLS, cookie, CORS, and security-disclosure behavior. It is **not** a vulnerability scanner or a replacement for an authenticated penetration test.

- **Latest release:** [v1.1.0](https://github.com/01xRezasec/web-assessment/releases/tag/v1.1.0)
- **Start here:** [Quick Start](docs/QUICK-START.md)
- **Complete instructions:** [Full User Guide](docs/USER-GUIDE.md)
- **Common problems:** [Troubleshooting](docs/TROUBLESHOOTING.md)
- **Safety boundaries:** [Safety and Scope](docs/SAFETY.md)
- **Release changes:** [v1.1.0 Release Notes](docs/RELEASE-NOTES-v1.1.0.md)
- **License:** MIT

## What v1.1.0 assesses

| Area | Assessment |
|---|---|
| HTTP security policy | Selected CSP directive coverage and weak-source signals; HSTS directive semantics and consistency |
| Information disclosure | Public `Server` and `X-Powered-By` response headers |
| Cookies | Secure, HttpOnly, SameSite, selected duplicate/scope attributes, and `__Host-` / `__Secure-` prefix rules |
| TLS | Negotiated protocol and peer certificate validity/expiry and available metadata |
| CORS | One controlled same-scope HTTPS GET with a reserved synthetic Origin |
| security.txt | Selected RFC 9116 location, media type, UTF-8, Contact, Expires, and Canonical checks |
| Reports | Timestamped HTML and JSON reports with structured findings |

A finding describes what was observed by a specific check. It does not, by itself, prove exploitability or application-wide behavior.

## Requirements and installation

- Python **3.11 or newer** on Windows or Linux.
- Network access to the authorized public target over HTTPS.
- Download the Python wheel from the [v1.1.0 release page](https://github.com/01xRezasec/web-assessment/releases/tag/v1.1.0).

The wheel is a Python package, not a standalone executable.

### Windows (PowerShell)

In the folder containing the downloaded wheel:

```powershell
py -3 -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install .\\scarynet_web_assessment-1.1.0-py3-none-any.whl
.\\.venv\\Scripts\\swa.exe
```

### Linux

In the folder containing the downloaded wheel:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ./scarynet_web_assessment-1.1.0-py3-none-any.whl
swa
```

## First assessment

1. Select `1. Start assessment`.
2. Enter a public hostname or URL, such as `https://example.com`.
3. Review the normalized target.
4. Confirm with `yes` only if you own the target or have explicit permission. Declining cancels before DNS resolution or network requests.
5. Review the terminal findings and summary.
6. Open the generated HTML report; retain the JSON report for structured workflows.

Reports are saved under `reports/` in the terminal's current working directory. The exact filenames are printed when the assessment completes.

For a guided first run, see [Quick Start](docs/QUICK-START.md). For all menu options, checks, risk meanings, report fields, network behavior, and platform-specific examples, see the [Full User Guide](docs/USER-GUIDE.md).

## Safety boundaries

- Only assess systems you own or are explicitly authorized to test.
- Only public targets and standard input ports 80/443 are accepted; assessment traffic uses HTTPS on port 443.
- Localhost, single-label hostnames, and non-global destination IPs are rejected.
- DNS results are validated and connections are pinned to the validated public IP set; TLS hostname verification remains enabled.
- Redirects are limited to three and must remain HTTPS on the original hostname and port 443.
- Requests are low-impact GET requests, including one controlled CORS probe and a bounded security.txt read.
- No crawling, port scanning, brute force, fuzzing, exploitation, authentication attempts, form submission, or state-changing requests.
- Cookie names and values are redacted from findings and reports.

Read [Safety and Scope](docs/SAFETY.md) before use.

## Reports

Each run creates a timestamp-matched pair in the current working directory's `reports/` folder:

- `swa-<UTC timestamp>.html` — human-readable report.
- `swa-<UTC timestamp>.json` — structured report for scripts and downstream workflows.

SWA does not upload reports to ScaryNet or another remote service.

## Documentation

| Document | Purpose |
|---|---|
| [Quick Start](docs/QUICK-START.md) | Install and complete a first assessment |
| [Full User Guide](docs/USER-GUIDE.md) | Detailed installation, menu, checks, interpretation, reports, and usage |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common installation, network, and reporting issues |
| [Safety and Scope](docs/SAFETY.md) | Authorization, target validation, and network limits |
| [Architecture](docs/ARCHITECTURE.md) | Components and assessment flow |
| [Testing](docs/TESTING.md) | Automated and manual validation |
| [Release Notes](docs/RELEASE-NOTES-v1.1.0.md) | Changes and known limitations in v1.1.0 |

## Development

From a source checkout:

```bash
python -m pip install -e .
python -m pip install pytest
python -m pytest -q
```

## Project

- **Maintainer:** Reza Mahmoudi
- **Project:** ScaryNet — Think. Build. Secure.
- **Contact:** scarynet3@gmail.com
- **Repository:** https://github.com/01xRezasec/web-assessment
