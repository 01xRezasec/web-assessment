from swa import __version__
from swa.scope import ScopeError, normalize_target, validate_public_target
from swa.scanner import assess
from swa.reports import summary, save


def main():
    print(f"\nScaryNet Web Assessment v{__version__}\nThink. Build. Secure.\n")
    while True:
        print("1. Start assessment\n2. Safety information\n0. Exit")
        choice = input("\nSelect: ").strip()

        if choice == "0":
            return
        if choice == "2":
            print(
                "Only assess systems you own or have explicit permission to test. "
                "The tool performs low-impact HTTPS GET requests and TLS checks only. "
                "No exploits, brute force or state-changing requests are performed.\n"
            )
            continue
        if choice != "1":
            print("Invalid option.\n")
            continue

        try:
            target = normalize_target(input("Target URL or hostname: "))
        except ScopeError as exc:
            print(f"Scope rejected: {exc}\n")
            continue

        print(f"Target: {target}")
        authorized = input(
            "Confirm ownership or explicit authorization (yes/no): "
        ).strip().lower()
        if authorized not in {"yes", "y"}:
            print("Cancelled. No network request was made.\n")
            continue

        try:
            pinned_ips = validate_public_target(target)
        except ScopeError as exc:
            print(f"Scope rejected: {exc}\n")
            continue

        print(f"Validated public destination: {', '.join(pinned_ips)}")
        print("\nRunning low-impact checks...")
        findings = assess(target, pinned_ips)

        for finding in findings:
            print(
                f"[{finding.status}] [{finding.severity}] "
                f"{finding.title}: {finding.description}"
            )
            print(f"  Recommendation: {finding.recommendation}")

        print("\nSummary:", summary(findings))
        json_path, html_path = save(target, findings)
        print(f"Reports saved:\n  JSON: {json_path}\n  HTML: {html_path}\n")


if __name__ == "__main__":
    main()
