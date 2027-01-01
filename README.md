# ScaryNet Web Assessment (SWA)

**ScaryNet Web Assessment** is a small, interactive command-line tool for reviewing the externally visible HTTP security configuration of a public website you own or are explicitly authorized to assess.

It is designed for a quick, low-impact configuration review. It is **not** a vulnerability scanner or a replacement for a full penetration test.

- **Latest release:** [v1.0.0](https://github.com/01xRezasec/web-assessment/releases/tag/v1.0.0)
- **Full user guide:** [Installation, commands, checks, and reports](docs/USER-GUIDE.md)
- **Safety and scope:** [docs/SAFETY.md](docs/SAFETY.md)
- **License:** MIT

## What it checks

SWA performs one HTTPS assessment flow and reports:

| Area | What is reviewed |
|---|---|
| HTTPS response | Whether the HTTPS endpoint responds and its HTTP status |
| HSTS | Whether `Strict-Transport-Security` exists and has a positive `max-age` |
| Content Security Policy | Whether `Content-Security-Policy` is present |
| MIME sniffing | Whether `X-Content-Type-Options` is set to `nosniff` |
| Referrer policy | Whether `Referrer-Policy` is present |
| Browser permissions | Whether `Permissions-Policy` is present |
| Clickjacking | Whether `X-Frame-Options` is present |
| Cookies | Whether observed cookies include `Secure`, `HttpOnly`, and an accepted `SameSite` value |
| TLS protocol | Whether the negotiated protocol is TLS 1.2 or TLS 1.3 |
| Certificate expiry | How many days remain before the presented certificate expires |
| HTTP policy semantics | CSP directive coverage and weak sources, HSTS directive consistency, and technology-banner disclosure |
| CORS | A controlled synthetic-Origin request to identify reflection and credential/wildcard inconsistencies |
| security.txt | RFC 9116 location, UTF-8 media type/encoding, Contact URI, UTC Expires, field syntax, and Canonical validation |

Each finding includes a status, severity, explanation, evidence (when applicable), and a recommendation. The tool then produces a summary and saves both HTML and JSON reports.

## Quick start

Requirements: **Python 3.11 or newer** and network access to the authorized public target over HTTPS.

### Windows (PowerShell)

Download the Windows-independent Python wheel from the [v1.0.0 release](https://github.com/01xRezasec/web-assessment/releases/tag/v1.0.0), open PowerShell in the download folder, and run:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .\scarynet_web_assessment-1.0.0-py3-none-any.whl
.\.venv\Scripts\swa.exe
```

### Linux

Download the same `.whl` file from the [v1.0.0 release](https://github.com/01xRezasec/web-assessment/releases/tag/v1.0.0), open a terminal in the download folder, and run:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./scarynet_web_assessment-1.0.0-py3-none-any.whl
swa
```

The wheel is a Python package, not a standalone native executable. Python 3.11+ is required on both platforms.

## How to use it

When SWA starts, it displays this menu:

```text
1. Start assessment
2. Safety information
0. Exit
```

1. Choose `1` to start an assessment.
2. Enter a hostname or URL, for example `example.com` or `https://example.com`.
3. Review the normalized target shown by the program.
4. Confirm with `yes` only if you own the target or have explicit permission to assess it. Any other answer cancels the assessment before DNS resolution or network requests.
5. Review the findings and summary printed in the terminal.
6. Open the HTML report for a readable report, or the JSON report for structured data.

Choose `2` to display a short safety reminder. Choose `0` to exit.

SWA is intentionally interactive in v1.0. It does **not** currently provide command-line flags, batch mode, or a target argument. The complete guide explains every step and shows how to open the generated reports on Windows and Linux: [docs/USER-GUIDE.md](docs/USER-GUIDE.md).

## Where reports are saved

SWA creates a `reports` folder in the **current working directory** (the folder from which you launched `swa`). Each run creates two files with the same UTC timestamp:

- `reports/swa-YYYYMMDDTHHMMSSffffffZ.html`
- `reports/swa-YYYYMMDDTHHMMSSffffffZ.json`

The exact paths are printed at the end of the assessment. The HTML file can be opened in a web browser. The JSON file can be opened in a text editor, VS Code, or a JSON viewer. See the [report instructions](docs/USER-GUIDE.md#viewing-the-reports).

## Safety boundaries

- Use only systems you own or are explicitly authorized to assess.
- Only standard input ports 80 and 443 are accepted; assessment traffic uses HTTPS on port 443.
- HTTP input is normalized to HTTPS.
- The tool rejects localhost, single-label hostnames, and non-global destination IP addresses.
- It validates every DNS result and pins connections to that fixed set of validated public IPs. If a connection attempt fails, it tries the next validated address without performing another DNS lookup; TLS verification failures are not bypassed. Hostname-based TLS SNI and certificate verification remain tied to the original hostname.
- It follows no more than three redirects, and only on HTTPS, the original hostname, and port 443.
- It sends low-impact HTTP GET requests only, including one controlled CORS probe and one bounded read of `/.well-known/security.txt` (maximum 64 KiB).
- It does not crawl, scan ports, brute-force, exploit, fuzz, submit forms, or issue state-changing requests.
- Cookie names and values are not included in findings or reports.

Read [Safety and Scope](docs/SAFETY.md) before use. For exact installation commands, explanations of every check, status/risk meanings, report examples, and troubleshooting, read the **[Full User Guide](docs/USER-GUIDE.md)**.

## Development and tests

From a source checkout:

```bash
python -m pip install -e .
python -m pip install pytest
python -m pytest -q
```

See [Architecture](docs/ARCHITECTURE.md) and [Manual Testing](docs/TESTING.md).
