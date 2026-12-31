# v1.0.0 Release Acceptance

The release candidate is checked by the cross-platform CI matrix and a one-time live acceptance run against the ScaryNet-owned public website.

## Automated acceptance

The live acceptance job is deliberately gated by a push commit message containing `[live-acceptance]`. It performs only the SWA v1 checks: DNS/public-address validation, HTTPS GET, same-host redirect handling, response headers, cookie attributes, TLS protocol, and certificate expiry.

The live acceptance job must confirm a successful HTTPS response and TLS 1.2 or TLS 1.3. Its JSON and HTML reports are retained as a GitHub Actions artifact.

## Manual operator checks

Before release, verify that the CLI starts, displays the authorization prompt before network activity, saves both report formats, and that the HTML report opens correctly. Only assess systems owned by the operator or explicitly authorized for testing.
