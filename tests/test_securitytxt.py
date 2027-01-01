from datetime import datetime, timezone
from email.message import Message

from swa.securitytxt import MAX_SECURITY_TXT_BYTES, evaluate_security_txt
from swa.scanner import _https_request


NOW = datetime(2027, 1, 2, tzinfo=timezone.utc)


def headers(**values):
    result = Message()
    for key, value in values.items():
        result[key.replace("_", "-")] = value
    return result


def valid_document():
    return (
        "Contact: mailto:security@example.com\n"
        "Expires: 2027-06-01T00:00:00Z\n"
        "Canonical: https://example.com/.well-known/security.txt\n"
        "Preferred-Languages: en\n"
    ).encode()


def test_valid_rfc9116_document_passes_required_fields():
    findings = evaluate_security_txt(
        200, headers(Content_Type="text/plain; charset=utf-8"),
        valid_document(), now=NOW,
    )
    by_id = {item.check_id: item for item in findings}
    assert by_id["securitytxt.presence"].status == "PASS"
    assert by_id["securitytxt.content-type"].status == "PASS"
    assert by_id["securitytxt.contact"].status == "PASS"
    assert by_id["securitytxt.expires"].status == "PASS"
    assert by_id["securitytxt.canonical"].status == "PASS"


def test_missing_contact_fails_required_field():
    body = b"Expires: 2027-06-01T00:00:00Z\n"
    findings = evaluate_security_txt(200, headers(Content_Type="text/plain"), body, now=NOW)
    assert next(x for x in findings if x.check_id == "securitytxt.contact").status == "FAIL"


def test_missing_or_duplicate_expires_fails():
    body = (
        "Contact: mailto:security@example.com\n"
        "Expires: 2027-06-01T00:00:00Z\n"
        "Expires: 2027-07-01T00:00:00Z\n"
    )
    finding = next(x for x in evaluate_security_txt(200, headers(), body, now=NOW)
                   if x.check_id == "securitytxt.expires")
    assert finding.status == "FAIL"


def test_expired_expires_is_warning():
    body = "Contact: mailto:security@example.com\nExpires: 2026-12-01T00:00:00Z\n"
    finding = next(x for x in evaluate_security_txt(200, headers(), body, now=NOW)
                   if x.check_id == "securitytxt.expires")
    assert finding.status == "WARN"
    assert "passed" in finding.description


def test_expires_without_timezone_is_invalid():
    body = "Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00\n"
    finding = next(x for x in evaluate_security_txt(200, headers(), body, now=NOW)
                   if x.check_id == "securitytxt.expires")
    assert finding.status == "FAIL"


def test_non_utf8_document_is_rejected():
    findings = evaluate_security_txt(200, headers(), b"Contact: \xff")
    assert next(x for x in findings if x.check_id == "securitytxt.encoding").status == "FAIL"


def test_malformed_lines_are_reported():
    body = "Contact: mailto:security@example.com\nnot a field\nExpires: 2027-06-01T00:00:00Z\n"
    finding = next(x for x in evaluate_security_txt(200, headers(), body, now=NOW)
                   if x.check_id == "securitytxt.syntax")
    assert finding.status == "WARN"
    assert "2" in finding.evidence


def test_missing_canonical_is_optional_and_not_failure():
    body = "Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n"
    finding = next(x for x in evaluate_security_txt(200, headers(), body, now=NOW)
                   if x.check_id == "securitytxt.canonical")
    assert finding.status == "PASS"


def test_wrong_media_type_is_reported():
    findings = evaluate_security_txt(200, headers(Content_Type="application/json"), valid_document(), now=NOW)
    assert next(x for x in findings if x.check_id == "securitytxt.content-type").status == "WARN"


def test_404_reports_missing_security_txt():
    finding = evaluate_security_txt(404, headers(), b"")[0]
    assert finding.check_id == "securitytxt.presence"
    assert finding.status == "WARN"


def test_large_document_is_bounded_and_flagged():
    findings = evaluate_security_txt(
        200, headers(Content_Type="text/plain"), b"x" * MAX_SECURITY_TXT_BYTES,
        truncated=True, now=NOW,
    )
    assert next(x for x in findings if x.check_id == "securitytxt.size").status == "WARN"
    assert not any(x.check_id == "securitytxt.contact" for x in findings)


def test_securitytxt_request_reads_only_bounded_body(monkeypatch):
    captured = {}

    class FakeSocket:
        def getpeercert(self):
            return {}
        def version(self):
            return "TLSv1.3"

    class FakeResponse:
        status = 200
        headers = headers(Content_Type="text/plain")
        def getheader(self, name):
            return self.headers.get(name)
        def read(self, amount):
            captured["read_limit"] = amount
            return b"Contact: mailto:security@example.com\n"

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            self.sock = FakeSocket()
        def request(self, method, path, headers=None):
            captured.update(method=method, path=path)
        def getresponse(self):
            return FakeResponse()
        def close(self):
            pass

    monkeypatch.setattr("swa.scanner.PinnedHTTPSConnection", FakeConnection)
    result = _https_request(
        "https://example.com/.well-known/security.txt", "example.com",
        "93.184.216.34", body_limit=MAX_SECURITY_TXT_BYTES,
    )
    assert captured["method"] == "GET"
    assert captured["path"] == "/.well-known/security.txt"
    assert captured["read_limit"] == MAX_SECURITY_TXT_BYTES + 1
    assert result[4].startswith(b"Contact:")
    assert result[5] is False


def test_text_plain_without_utf8_charset_is_reported():
    findings = evaluate_security_txt(200, headers(Content_Type="text/plain"), valid_document(), now=NOW)
    assert next(x for x in findings if x.check_id == "securitytxt.content-type").status == "WARN"


def test_future_expiry_beyond_one_year_is_warning():
    body = "Contact: mailto:security@example.com\nExpires: 2028-06-01T00:00:00Z\n"
    finding = next(x for x in evaluate_security_txt(200, headers(), body, now=NOW)
                   if x.check_id == "securitytxt.expires")
    assert finding.status == "WARN"
    assert "one year" in finding.description


def test_contact_accepts_absolute_tel_uri():
    body = "Contact: tel:+1-555-0100\nExpires: 2027-06-01T00:00:00Z\n"
    finding = next(x for x in evaluate_security_txt(200, headers(), body, now=NOW)
                   if x.check_id == "securitytxt.contact")
    assert finding.status == "PASS"


def test_canonical_must_be_absolute_https_uri():
    body = (
        "Contact: mailto:security@example.com\n"
        "Expires: 2027-06-01T00:00:00Z\n"
        "Canonical: https:///missing-host\n"
    )
    finding = next(x for x in evaluate_security_txt(200, headers(), body, now=NOW)
                   if x.check_id == "securitytxt.canonical")
    assert finding.status == "WARN"
