# Troubleshooting — Web Assessment v1.1.0

This page covers common installation and runtime problems. If the issue persists, include the exact error text, operating system, Python version, and SWA version when opening a [GitHub issue](https://github.com/01xRezasec/web-assessment/issues). Do not include credentials, session cookies, private URLs, or sensitive assessment data.

## Installation

### `py` or `python3` is not recognized

Install Python 3.11 or newer and verify it in a new terminal:

- Windows: `py --version`
- Linux: `python3 --version`

On Windows, use the Python launcher (`py -3`) where available.

### `No module named venv` or virtual environment creation fails

On Debian/Ubuntu, install the matching venv package:

```bash
sudo apt update
sudo apt install python3-venv
```

Then recreate the environment and install the wheel again.

### `swa` command is not found

Confirm that the virtual environment is active. Alternatively, invoke the installed entry point directly:

**Windows PowerShell**
```powershell
.\\.venv\\Scripts\\swa.exe
```

**Linux**
```bash
./.venv/bin/swa
```

### The wheel is reported as incompatible

Check that you downloaded the v1.1.0 wheel from the official [GitHub release](https://github.com/01xRezasec/web-assessment/releases/tag/v1.1.0), and that Python is 3.11 or newer. The wheel is platform-independent but still requires Python; it is not a native executable.

## Target and network errors

### The target is rejected before assessment

SWA deliberately accepts only public targets on standard HTTP/HTTPS input ports. It rejects localhost, single-label hostnames, non-global IP addresses, and custom ports. HTTP input is normalized to HTTPS. Do not try to bypass these checks; they are intentional scope controls.

### DNS resolution fails

Check the hostname spelling and whether it resolves from your current network. SWA requires public DNS results and rejects a target if a resolved address is not globally routable.

### Connection or TLS verification fails

Check that the public HTTPS service is reachable and presents a certificate valid for the hostname. SWA does not disable certificate verification. A TLS verification failure is not bypassed by trying another address.

### Redirect is rejected

Redirects are restricted to HTTPS on the original hostname and standard port 443, with a maximum of three redirects. A redirect to another hostname, HTTP, or a custom port is outside the supported assessment scope.

### Authorization was cancelled

Only `yes` or `y` confirms authorization. Any other response cancels before DNS resolution or network activity. This is expected behavior.

## Reports

### I cannot find the `reports/` directory

The report directory is created under the terminal's current working directory, not necessarily the repository or installation directory. Check the folder from which you launched SWA. The program prints the exact HTML and JSON paths after a successful run.

### The HTML report opens but looks blank or incomplete

Open the paired JSON file and check that it contains the findings and summary. If the JSON is also incomplete, preserve the error output and open a GitHub issue with sanitized details.

### I expected a JSON-only or custom output path option

The v1.1.0 interface is interactive and does not implement command-line flags such as `--target`, `--json`, `--html`, `--output`, or `--timeout`. Choose the desired report directory by changing the terminal's current working directory before starting SWA.

## Interpreting results

### A header is present but the application may still be unsafe

A PASS means only that the specific implemented check passed. Presence checks do not prove that a policy is optimally configured or that the application is secure. Review the evidence and recommendation, then validate the control in its application context.

### No cookies were reported

SWA only observes `Set-Cookie` headers on the tested response. This does not prove that other pages or authenticated routes do not set cookies. Review those routes separately under an authorized assessment.

### CORS is marked as a concern

SWA sends one controlled GET with a synthetic Origin value. This is a narrow response sample; it does not test browser preflight behavior, authenticated routes, or every application endpoint. Wildcard-only CORS is not automatically classified as a vulnerability.

### security.txt is missing or invalid

SWA checks the well-known `/.well-known/security.txt` resource and selected RFC 9116 fields. The report is a configuration observation; it does not verify whether a disclosure contact is staffed or responsive.

## Still stuck?

Read the [Full User Guide](USER-GUIDE.md), then open a [GitHub issue](https://github.com/01xRezasec/web-assessment/issues) with sanitized diagnostic details.
