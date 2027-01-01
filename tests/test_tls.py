from datetime import datetime, timezone

from swa.tls import evaluate_tls_certificate


def by_id(findings, check_id):
    return next(item for item in findings if item.check_id == check_id)


def sample_certificate():
    return {
        "notBefore": "Jan  1 00:00:00 2026 GMT",
        "notAfter": "Jan  1 00:00:00 2028 GMT",
        "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
        "issuer": ((("commonName", "Example Test CA"),),),
    }


def test_tls_certificate_reports_validity_san_issuer_and_hostname():
    findings = evaluate_tls_certificate(
        sample_certificate(), "TLSv1.3", "example.com",
        now=datetime(2027, 1, 1, tzinfo=timezone.utc),
    )
    assert by_id(findings, "tls.certificate.not-before").status == "PASS"
    assert by_id(findings, "tls.certificate.expiry").status == "PASS"
    assert "2 DNS" in by_id(findings, "tls.certificate.san").description
    assert "Example Test CA" in by_id(findings, "tls.certificate.issuer").evidence
    assert by_id(findings, "tls.hostname-verification").status == "PASS"
    assert by_id(findings, "tls.protocol").status == "PASS"


def test_tls_certificate_not_yet_valid_fails():
    findings = evaluate_tls_certificate(
        sample_certificate(), "TLSv1.2", "example.com",
        now=datetime(2025, 12, 31, tzinfo=timezone.utc),
    )
    assert by_id(findings, "tls.certificate.not-before").status == "FAIL"


def test_tls_certificate_expired_fails():
    findings = evaluate_tls_certificate(
        sample_certificate(), "TLSv1.2", "example.com",
        now=datetime(2029, 1, 1, tzinfo=timezone.utc),
    )
    assert by_id(findings, "tls.certificate.expiry").status == "FAIL"


def test_missing_certificate_metadata_is_reported_as_warning():
    findings = evaluate_tls_certificate({}, None, "example.com")
    assert by_id(findings, "tls.certificate.expiry").status == "WARN"
    assert by_id(findings, "tls.certificate.san").status == "WARN"
    assert by_id(findings, "tls.certificate.issuer").status == "WARN"
    assert by_id(findings, "tls.protocol").status == "WARN"
