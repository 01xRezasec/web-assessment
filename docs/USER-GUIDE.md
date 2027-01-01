# ScaryNet Web Assessment — Full User Guide

This guide explains what SWA does, what it does not do, how to install and run it on Windows and Linux, every menu option, every assessment check, and how to open the HTML and JSON reports.

- Product: ScaryNet Web Assessment (SWA)
- Current documented release: v1.0.0
- Python requirement: 3.11 or newer
- Release downloads: https://github.com/01xRezasec/web-assessment/releases/tag/v1.0.0

## 1. What is SWA?

SWA is an interactive command-line program for a low-impact review of a public website's externally visible HTTP security configuration.

You give it a hostname or URL. After you explicitly confirm that you are authorized to assess that target, SWA validates the destination, connects over HTTPS, reviews selected response headers and cookies, inspects the TLS session and certificate expiry, then saves two reports:

- **HTML:** a formatted report intended for people to read in a browser.
- **JSON:** structured data intended for developers, automation, evidence handling, or further analysis.

SWA checks the configuration visible from the supplied URL. It does not log in, crawl the website, inspect application source code, or test authenticated functionality.

## 2. What the program does — from start to finish

1. Prints the SWA version and the main menu.
2. Waits for you to choose an action.
3. If you start an assessment, asks for a hostname or URL.
4. Normalizes the input to HTTPS and validates its format and permitted port.
5. Displays the target and asks you to confirm ownership or explicit authorization.
6. If you do not answer `yes` or `y`, cancels. No DNS lookup or network request is made after a declined authorization.
7. Resolves the hostname and rejects the target if any resolved address is not globally routable.
8. Pins HTTPS connections to the fixed set of validated public IPs. If a connection to one address fails, it tries the next validated address without another DNS lookup. TLS SNI and certificate hostname verification still use the original hostname; TLS verification failures are not bypassed.
9. Sends a low-impact HTTPS GET request and inspects the response, headers, cookies, negotiated TLS protocol, and certificate metadata.
10. Sends a controlled same-scope GET with a synthetic Origin value for CORS response analysis.
11. Requests `/.well-known/security.txt` over the same validated HTTPS connection and reads at most 64 KiB for RFC 9116 checks.
12. Prints each finding and its recommendation in the terminal.
13. Calculates the summary and overall risk level.
14. Creates a timestamped HTML report and a timestamped JSON report in the local `reports/` directory.
15. Prints the exact paths of both files.

The report directory is relative to the **terminal's current working directory**, not automatically the directory where Python or the package was installed. If you want reports saved in a particular folder, open your terminal in that folder before launching SWA.

## 3. Installation on Windows

### 3.1 Install Python

Install Python 3.11 or newer. During installation, enable the option to add Python to PATH if the installer offers it.

Open PowerShell and check:

```powershell
py --version
```

The output should show Python 3.11 or newer.

### 3.2 Download SWA

1. Open the [SWA v1.0.0 release page](https://github.com/01xRezasec/web-assessment/releases/tag/v1.0.0).
2. Download `scarynet_web_assessment-1.0.0-py3-none-any.whl`.
3. Optionally download `SHA256SUMS.txt` to verify the downloaded release files.
4. Put the downloaded files in a folder, for example `C:\Tools\SWA`.

The `.whl` file is the installable Python package. It is not a standalone `.exe`; Python must be installed.

### 3.3 Create an isolated environment and install

In PowerShell, move to the folder containing the downloaded wheel. Replace the example path if you used another folder:

```powershell
cd C:\Tools\SWA
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .\scarynet_web_assessment-1.0.0-py3-none-any.whl
```

A virtual environment keeps this tool's installation separate from other Python projects.

### 3.4 Start SWA

Run:

```powershell
.\.venv\Scripts\swa.exe
```

If you prefer to activate the environment first:

```powershell
.\.venv\Scripts\Activate.ps1
swa
```

If PowerShell blocks script activation because of the execution policy, do not change the system policy just for this tool. Use the direct executable command in the first example.

### 3.5 Run it from a chosen report folder

For example, to save reports under `C:\Assessments\Client-A`:

```powershell
New-Item -ItemType Directory -Force C:\Assessments\Client-A
Set-Location C:\Assessments\Client-A
& C:\Tools\SWA\.venv\Scripts\swa.exe
```

The generated `reports` folder will be created under `C:\Assessments\Client-A`.

## 4. Installation on Linux

The commands below work on common Linux distributions that provide Python 3.11+ and the venv package.

### 4.1 Check Python

```bash
python3 --version
```

If your distribution separates venv support into a package and virtual environment creation fails, install the matching package. On Debian or Ubuntu, for example:

```bash
sudo apt update
sudo apt install python3-venv
```

Use the Python version that is 3.11 or newer.

### 4.2 Download the release package

Open the [SWA v1.0.0 release page](https://github.com/01xRezasec/web-assessment/releases/tag/v1.0.0) and download:

`scarynet_web_assessment-1.0.0-py3-none-any.whl`

Save it in a working directory, then open a terminal in that directory.

### 4.3 Create an environment and install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ./scarynet_web_assessment-1.0.0-py3-none-any.whl
```

### 4.4 Start SWA

```bash
swa
```

If the command is not found, confirm that the virtual environment is active. You can also run it directly:

```bash
./.venv/bin/swa
```

### 4.5 Choose where reports are saved

Change to the directory where you want the reports before starting the program:

```bash
mkdir -p ~/assessments/client-a
cd ~/assessments/client-a
/path/to/your/swa-project/.venv/bin/swa
```

Replace `/path/to/your/swa-project` with the actual path where you created the virtual environment. SWA creates `reports/` inside `~/assessments/client-a`.

## 5. Installing from source (Windows and Linux)

Use this option if you want to inspect or modify the source code instead of installing the release wheel.

First clone the repository:

```bash
git clone https://github.com/01xRezasec/web-assessment.git
cd web-assessment
```

Create and activate an environment:

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
swa
```

If activation is blocked:

```powershell
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\swa.exe
```

**Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
swa
```

## 6. Every menu option and input

When launched, the program displays:

```text
ScaryNet Web Assessment v1.0.0
Think. Build. Secure.

1. Start assessment
2. Safety information
0. Exit

Select:
```

| Input | What it does |
|---|---|
| `1` | Starts the assessment workflow |
| `2` | Prints a short reminder about authorization and the tool's low-impact scope, then returns to the menu |
| `0` | Exits the program |
| Anything else | Prints an invalid-option message and shows the menu again |

### Target URL or hostname

After selecting `1`, enter a hostname or URL, for example:

- `example.com`
- `https://example.com`
- `http://example.com`

HTTP input is normalized to HTTPS. Only standard ports 80 and 443 are accepted as input; the assessment itself uses HTTPS on port 443. A custom port such as `:8443` is rejected.

### Authorization confirmation

SWA displays the normalized target and asks:

```text
Confirm ownership or explicit authorization (yes/no):
```

Enter `yes` or `y` only if you own the system or have explicit permission to assess it. Any other answer cancels the run. The program states that no network request was made.

### Important: there are no extra CLI flags in v1.0.0

The supported launch commands are:

```bash
swa
```

or:

```bash
python -m swa
```

The target is entered interactively after launch. Options such as `--target`, `--json`, `--html`, `--output`, or `--timeout` are **not implemented** in v1.0.0. Do not rely on them.

## 7. Exactly what gets checked

### 7.1 HTTPS availability and response status

SWA connects using HTTPS and records the HTTP response status.

- A response from 200 through 399 is marked PASS.
- Other HTTP statuses are marked WARN.
- A connection, TLS, redirect, or request error is marked FAIL.

A successful HTTP response only means the endpoint responded; it does not mean the application is secure.

### 7.2 HTTP security headers

SWA reviews these six response headers:

| Header | Purpose | What SWA checks |
|---|---|---|
| `Strict-Transport-Security` | Tells browsers to use HTTPS for the site | Header must exist and contain a positive numeric `max-age` |
| `Content-Security-Policy` | Restricts allowed sources and reduces the impact of content injection | Header is present |
| `X-Content-Type-Options` | Helps prevent MIME-type sniffing | Value must be `nosniff` |
| `Referrer-Policy` | Controls referrer information sent by the browser | Header is present |
| `Permissions-Policy` | Controls access to browser features such as camera and microphone | Header is present |
| `X-Frame-Options` | Provides legacy framing protection against clickjacking | Header is present |

For headers that are checked only for presence, SWA does not prove that the policy is optimally configured. For example, a present Content Security Policy can still be too permissive. A human review is needed to judge the actual policy.

Missing or invalid headers are reported as WARN. A present and accepted value is reported as PASS.

### 7.3 Cookie attributes

SWA inspects `Set-Cookie` response headers and checks for:

- `Secure`: restricts the cookie to secure transport.
- `HttpOnly`: prevents ordinary page scripts from reading the cookie.
- `SameSite`: controls when browsers send the cookie in cross-site contexts.

The accepted SameSite values are `Strict`, `Lax`, and `None`.

If no `Set-Cookie` header is observed on the tested response, SWA reports that no cookie header was observed and recommends assessing authenticated routes separately. This does **not** prove that the whole website has no cookies.

Cookie names and values are redacted from findings and reports. The report identifies cookies by a sequence number, such as Cookie #1.

### 7.4 TLS protocol

SWA inspects the TLS protocol negotiated by the HTTPS connection.

- TLS 1.2 and TLS 1.3 are PASS.
- Other or unknown negotiated protocols are WARN.

This is the protocol used by this assessment connection. It is not a full inventory of every protocol or cipher suite the server might support.

### 7.5 TLS certificate expiry

SWA reads the presented certificate's expiry date and calculates the remaining days:

- More than 30 days remaining: PASS.
- Between 0 and 30 days remaining: WARN.
- Expired: FAIL.

A missing expiry value cannot be evaluated by this check.

### 7.6 security.txt (RFC 9116)

On the v1.1.0 development branch, SWA requests the well-known resource at `/.well-known/security.txt` over the same validated HTTPS hostname and pinned public IP. Redirects remain limited to HTTPS on the original hostname and port 443. The response body is read only for HTTP 200 and is capped at 64 KiB; the document is not copied into the report.

SWA reviews:

- **Availability:** whether the well-known resource returns HTTP 200; missing (404), forbidden, or unexpected statuses are reported separately.
- **Media type:** `Content-Type` should be `text/plain; charset=utf-8`.
- **Encoding:** the document must be valid UTF-8.
- **Field syntax:** non-comment lines should use `Field: Value`; comments beginning with `#` are ignored.
- **Contact:** at least one valid absolute Contact URI is required. Multiple contacts are allowed.
- **Expires:** exactly one valid UTC date-time is required. Expired dates are WARN; dates more than approximately one year ahead are also WARN.
- **Canonical:** when present, values must be absolute HTTPS URLs. The field is optional and its absence is not treated as a failure.

A valid security.txt file is a disclosure contact mechanism, not proof that a vulnerability disclosure program is staffed or that reports will receive a response. SWA does not submit reports or contact the listed addresses.

## 8. Understanding findings, severity, and overall risk

Every finding contains:

- **Status:** PASS, WARN, or FAIL.
- **Severity:** the relative importance assigned to the check.
- **Description:** what SWA observed.
- **Evidence:** the relevant value or a short explanation, when available.
- **Recommendation:** what to review or improve.




### Status meanings

| Status | Meaning |
|---|---|
| PASS | The specific check met the condition implemented by SWA |
| WARN | A configuration is missing, invalid, or deserves review |
| FAIL | The check could not be completed successfully or a failure condition was detected |

A PASS is not a guarantee that the entire website is secure. It means only that the individual check passed its implemented rule.

### Severity meanings

- **HIGH:** a potentially important security issue or connection/protocol failure.
- **MEDIUM:** a meaningful configuration weakness that should be reviewed.
- **LOW:** a lower-priority hardening recommendation.
- **INFO:** an informational result, often used when a check passes.

### Overall risk calculation in v1.0.0

The summary uses the following deterministic rules:

1. **HIGH** if at least one HIGH-severity finding has status WARN or FAIL.
2. Otherwise **MEDIUM** if any finding has status WARN or FAIL.
3. Otherwise **LOW**.

This is a simple configuration-review summary, not a CVSS score, exploitability estimate, or formal risk assessment. It does not account for business impact, asset criticality, compensating controls, or application context.

## 9. Viewing the reports

After a successful assessment, the terminal prints something similar to:

```text
Summary: {'total': 10, 'pass': 5, 'warn': 5, 'fail': 0, 'risk_level': 'MEDIUM'}
Reports saved:
  JSON: reports/swa-20261231T061832309463Z.json
  HTML: reports/swa-20261231T061832309463Z.html
```

The timestamp above is an example. Your filenames will be different.

Both files use the same timestamp so you can identify the HTML and JSON reports from the same run.

### 9.1 Open the HTML report on Windows

From the same working directory where you launched SWA:

```powershell
Get-ChildItem .\reports
```

Open the newest HTML report in your default browser:

```powershell
$html = Get-ChildItem .\reports\swa-*.html | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Start-Process $html.FullName
```

To open a specific report:

```powershell
Start-Process .\reports\swa-20261231T061832309463Z.html
```

Replace the example filename with the exact filename printed by your run.

### 9.2 Open the JSON report on Windows

Open the newest JSON report in the default application:

```powershell
$json = Get-ChildItem .\reports\swa-*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Start-Process $json.FullName
```

Or open it in Notepad:

```powershell
notepad $json.FullName
```

If VS Code is installed:

```powershell
code $json.FullName
```

### 9.3 Open the HTML report on Linux

From the directory where you launched SWA:

```bash
ls -lt reports/
xdg-open reports/swa-20261231T061832309463Z.html
```

Replace the example filename with the filename printed by SWA. On a desktop Linux system, `xdg-open` opens the file in the default browser.

If you are using a headless server or WSL without a Linux desktop, copy the report to a Windows-accessible folder or open it from the Windows side. For example, from WSL:

```bash
explorer.exe "$(wslpath -w reports/swa-20261231T061832309463Z.html)"
```

This WSL command requires Windows Explorer integration to be available.

### 9.4 Open the JSON report on Linux

Print the JSON in the terminal:

```bash
cat reports/swa-20261231T061832309463Z.json
```

Pretty-print it if `jq` is installed:

```bash
jq . reports/swa-20261231T061832309463Z.json
```

Open it in a graphical text editor:

```bash
xdg-open reports/swa-20261231T061832309463Z.json
```

### 9.5 What is inside each report?

The HTML report is intended for reading and sharing. It contains:

- ScaryNet branding and report version.
- Assessed target (without URL query parameters).
- Generation time in UTC.
- Overall risk level.
- Total, PASS, WARN, and FAIL counts.
- A findings table with status, severity, check name, details, evidence, and recommendation.

The JSON report contains the same underlying assessment in structured form:

- `tool` and `version`
- `target`
- `generated_at`
- `summary` with `total`, `pass`, `warn`, `fail`, and `risk_level`
- `findings`, an array of objects with `check_id`, `title`, `status`, `severity`, `description`, `recommendation`, and `evidence`

The JSON format is useful for parsing results or importing them into another workflow. It is not an executable file.

### 9.6 Why do I see two files?

SWA deliberately creates both formats:

- Use **HTML** when you want to read the assessment or share a human-readable report.
- Use **JSON** when you want structured data for scripts, dashboards, evidence systems, or comparisons.

The files are saved locally. SWA does not upload reports to ScaryNet or another remote service.

## 10. Network behavior and safety limits

SWA v1.0.0 has a deliberately narrow scope:

- Only public targets are accepted.
- Localhost, single-label hostnames, and non-global destination IP addresses are rejected.
- Only standard ports 80 and 443 are accepted as input. The actual assessment uses HTTPS on port 443.
- HTTP URLs are normalized to HTTPS.
- All DNS results are validated before connecting; connections are pinned to that fixed set of validated IPs. A failed connection attempt can fall back to another address in the same set, without another DNS lookup.
- TLS SNI and certificate hostname verification use the original hostname.
- A maximum of three redirects is followed.
- Redirects must stay on HTTPS, the original hostname, and port 443.
- Requests use HTTP GET.
- The request timeout is 10 seconds per address connection attempt. Fallback is limited to the validated address set; TLS verification failures stop the request.
- Cookie names and values are not included in findings or reports.
- URL query parameters are removed from the target stored in reports.

SWA does not:

- Crawl links or enumerate website paths.
- Scan ports or discover services.
- Attempt logins or test credentials.
- Brute-force, fuzz, exploit, or perform injection attacks.
- Submit forms or send state-changing requests.
- Test authenticated pages unless the supplied public URL itself exposes them without authentication.
- Assess internal networks, localhost, or private IP targets.
- Replace a manual review, authenticated assessment, or full penetration test.

Only run it against systems you own or have explicit permission to assess. See [Safety and Scope](SAFETY.md).

## 11. Troubleshooting

### `py` or `python3` is not found

Install Python 3.11 or newer and reopen the terminal. On Windows, try `py --version`; on Linux, try `python3 --version`.

### `No module named venv` on Linux

Install your distribution's venv package. On Debian/Ubuntu:

```bash
sudo apt install python3-venv
```

### `swa` command is not found

Make sure the virtual environment is active. Or run the environment's executable directly:

**Windows**

```powershell
.\.venv\Scripts\swa.exe
```

**Linux**

```bash
./.venv/bin/swa
```

### PowerShell refuses to activate the environment

Use the direct executable method described in the Windows installation section. You do not need to change the machine-wide execution policy.

### Target rejected

Check that:

- The hostname is a fully qualified public hostname.
- The target does not resolve to localhost, a private, loopback, link-local, or otherwise non-global address.
- You did not specify a custom port such as 8443.
- The URL does not redirect to a different hostname or a non-HTTPS destination.

These are intentional scope protections, not necessarily installation problems.

### HTTPS request failed

Check DNS resolution, outbound network access, whether the target accepts HTTPS on port 443, and whether its TLS certificate is valid for the hostname. SWA does not bypass certificate validation.

### I cannot find the reports folder

SWA saves reports relative to the terminal's current directory. In PowerShell, run `Get-Location`. In Linux, run `pwd`. Then look for a `reports` directory in that location.

### The HTML report does not open

Make sure you open the `.html` file, not the `.json` file. On Linux desktop, use `xdg-open`; on Windows, use `Start-Process`.

## 12. Verify release downloads

The release includes `SHA256SUMS.txt`. You can calculate the hash of the downloaded wheel and compare it with the corresponding entry in that file.

**Windows PowerShell**

```powershell
Get-FileHash .\scarynet_web_assessment-1.0.0-py3-none-any.whl -Algorithm SHA256
```

**Linux**

```bash
sha256sum -c SHA256SUMS.txt
```

Run the Linux verification command from the folder containing both the checksum file and the downloaded release assets.

## 13. Development and automated tests

From a source checkout, install the package and test dependency:

```bash
python -m pip install -e .
python -m pip install pytest
python -m pytest -q
```

The test suite covers URL normalization, public-address validation, pinned-IP connections, redirect scope, cookie redaction, report escaping, and risk classification.

See [Architecture](ARCHITECTURE.md) and [Manual Testing](TESTING.md).

---

ScaryNet — Think. Build. Secure.
