# Manual Testing Guide

Run these checks only against a public system you own or are explicitly authorized to assess. Do not use a third-party production site as a test target without written permission.

## Automated tests

From the repository root:

```bash
python -m pip install -e . pytest
python -m pytest -q
```

The test suite covers URL normalization, public-address validation, pinned-IP connections, redirect scope, cookie redaction, report escaping, and risk classification.

## Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e . pytest
python -m pytest -q
swa
```

If PowerShell blocks activation, use the Python executable inside the environment directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -e . pytest
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\swa.exe
```

## Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e . pytest
python -m pytest -q
swa
```

## Interactive acceptance checks

1. Select **Start assessment**, enter a domain you control, and answer `no` to the authorization prompt. Confirm that the assessment is cancelled and no report is generated.
2. Enter `localhost`, a single-label hostname, or a private IP as the target. Confirm that scope validation rejects it.
3. Enter an unsupported port such as `:8443`. Confirm that the target is rejected.
4. Enter your authorized site using `http://`. Confirm that the displayed assessment URL is normalized to HTTPS.
5. For an authorized public HTTPS target, answer `yes`. Confirm that findings are printed and JSON and HTML reports are created in `reports/`.
6. Open both reports. Confirm that the target, summary, checks, and recommendations are readable, HTML content is rendered as text, and URL query parameters and Cookie values are not exposed.

## Expected boundaries

- Assessment traffic uses HTTPS on port 443.
- No network activity should occur when authorization is declined.
- Redirects must remain on HTTPS, the original hostname, and port 443; no more than three redirects are followed.
- A target that resolves to any non-global address is rejected.
- The scanner performs GET requests only. It does not crawl, scan ports, brute-force, exploit, fuzz, submit forms, or modify application state.

Record the operating system, Python version, test output, and any unexpected behavior before approving a release.
