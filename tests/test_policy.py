from email.message import Message

from swa.policy import evaluate_csp, evaluate_hsts, evaluate_http_policy


def by_id(findings, check_id):
    return next(item for item in findings if item.check_id == check_id)


def test_csp_missing_core_directives_warns():
    findings = evaluate_csp("img-src https:")
    finding = by_id(findings, "csp.coverage")
    assert finding.status == "WARN"
    assert "default-src" in finding.evidence
    assert "base-uri" in finding.evidence


def test_csp_reports_unsafe_sources():
    findings = evaluate_csp("default-src 'self'; script-src 'self' 'unsafe-inline' *")
    finding = by_id(findings, "csp.weak-sources")
    assert finding.status == "WARN"
    assert "unsafe-inline" in finding.evidence
    assert "wildcard" in finding.evidence


def test_csp_duplicate_directive_is_reported():
    finding = by_id(
        evaluate_csp("default-src 'self'; default-src https:"),
        "csp.duplicate-directives",
    )
    assert finding.status == "WARN"
    assert "default-src" in finding.evidence


def test_csp_strong_explicit_policy_passes_semantic_checks():
    findings = evaluate_csp(
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"
    )
    assert by_id(findings, "csp.coverage").status == "PASS"
    assert by_id(findings, "csp.weak-sources").status == "PASS"


def test_hsts_positive_max_age_passes():
    finding = by_id(evaluate_hsts("max-age=31536000; includeSubDomains"), "hsts.policy")
    assert finding.status == "PASS"


def test_hsts_zero_or_invalid_age_warns():
    for value in ("max-age=0", "max-age=abc", "includeSubDomains"):
        assert by_id(evaluate_hsts(value), "hsts.policy").status == "WARN"


def test_hsts_duplicate_directive_warns():
    finding = by_id(
        evaluate_hsts("max-age=100; max-age=200"),
        "hsts.policy",
    )
    assert finding.status == "WARN"
    assert "duplicate" in finding.description


def test_preload_without_include_subdomains_warns():
    finding = by_id(evaluate_hsts("max-age=31536000; preload"), "hsts.policy")
    assert finding.status == "WARN"


def test_information_disclosure_is_reported_without_version_claims():
    headers = Message()
    headers["Server"] = "example-server/1.2"
    findings = evaluate_http_policy(headers)
    server = by_id(findings, "http.server-disclosure")
    powered = by_id(findings, "http.x-powered-by")
    assert server.status == "WARN"
    assert server.evidence == "example-server/1.2"
    assert powered.status == "PASS"


def test_assessment_includes_semantic_policy_findings(monkeypatch):
    from swa import scanner

    headers = Message()
    headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'self'"
    )
    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    headers["Server"] = "test-server/2.0"

    observed_address_sets = []

    def fake_request(*args, **kwargs):
        observed_address_sets.append(args[2])
        if kwargs.get("body_limit") is not None:
            return 404, Message(), {}, "TLSv1.3", b"", False
        return 200, headers, {}, "TLSv1.3"

    monkeypatch.setattr(scanner, "_https_request", fake_request)
    validated_addresses = ("93.184.216.34", "1.1.1.1")
    findings = scanner.assess("https://example.com/", validated_addresses)
    assert observed_address_sets == [validated_addresses] * 3
    ids = {item.check_id for item in findings}

    assert "csp.coverage" in ids
    assert "csp.weak-sources" in ids
    assert "hsts.policy" in ids
    assert "http.server-disclosure" in ids
    assert "header.content-security-policy" not in ids
    assert "header.strict-transport-security" not in ids
