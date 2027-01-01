import ipaddress
import json
import ssl
from email.message import Message

import pytest

from swa.checks import Finding, evaluate_cookies, evaluate_headers
from swa.reports import save, summary
from swa.scope import ScopeError, normalize_target, validate_public_target
from swa.scanner import PinnedHTTPSConnection, _https_request


def test_normalize_hostname():
    assert normalize_target("example.com") == "https://example.com/"


def test_normalize_http_to_https():
    assert normalize_target("http://example.com/path?q=1") == (
        "https://example.com/path?q=1"
    )


@pytest.mark.parametrize("target", [
    "ftp://example.com", "http://localhost", "https://sub.localhost",
    "https://a:b@example.com", "https://example.com:8443",
    "https://example.com/#fragment", "",
])
def test_reject_unsafe_or_invalid_targets(target):
    with pytest.raises(ScopeError):
        normalize_target(target)


def test_normalize_ipv6_literal():
    assert normalize_target("https://[2606:4700:4700::1111]") == (
        "https://[2606:4700:4700::1111]/"
    )


def test_reject_private_dns_answer(monkeypatch):
    monkeypatch.setattr(
        "swa.scope.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (None, None, None, None, ("93.184.216.34", 443)),
            (None, None, None, None, ("127.0.0.1", 443)),
        ],
    )
    with pytest.raises(ScopeError):
        validate_public_target("https://example.com/")


def test_return_pinned_public_addresses(monkeypatch):
    monkeypatch.setattr(
        "swa.scope.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (None, None, None, None, ("93.184.216.34", 443)),
        ],
    )
    assert validate_public_target("https://example.com/") == ("93.184.216.34",)


def test_missing_headers_warn():
    assert all(item.status == "WARN" for item in evaluate_headers({}))


@pytest.mark.parametrize("value", ["max-age=abc", "max-age=0", "max-age=-1"])
def test_invalid_hsts_warns(value):
    message = Message()
    message["Strict-Transport-Security"] = value
    finding = next(
        item for item in evaluate_headers(message)
        if item.check_id == "header.strict-transport-security"
    )
    assert finding.status == "WARN"
    assert finding.severity == "HIGH"


def test_invalid_nosniff_warns():
    message = Message()
    message["X-Content-Type-Options"] = "anything"
    finding = next(
        item for item in evaluate_headers(message)
        if item.check_id == "header.x-content-type-options"
    )
    assert finding.status == "WARN"


def test_cookie_value_and_name_redacted():
    finding = evaluate_cookies(["session-secret=secret; Path=/"])[0]
    assert "secret" not in finding.evidence
    assert "secret" not in finding.description
    assert "session-secret" not in finding.title


def test_cookie_attributes_case_insensitive():
    finding = evaluate_cookies(["sid=abc; secure; HTTPONLY; SameSite=Lax"])[0]
    assert finding.status == "PASS"


def test_invalid_samesite_warns():
    finding = evaluate_cookies(["sid=abc; Secure; HttpOnly; SameSite=Invalid"])[0]
    assert finding.status == "WARN"
    assert "SameSite" in finding.description


def test_warn_risk():
    finding = Finding("x", "x", "WARN", "LOW", "d", "r")
    assert summary([finding])["risk_level"] == "MEDIUM"


def test_high_severity_warning_sets_high_risk():
    finding = Finding("x", "x", "WARN", "HIGH", "d", "r")
    assert summary([finding])["risk_level"] == "HIGH"


def test_public_address_classification():
    assert ipaddress.ip_address("93.184.216.34").is_global


def test_connection_uses_pinned_ip_and_hostname_sni(monkeypatch):
    calls = {}

    class FakeContext:
        check_hostname = True
        verify_mode = 2

        def wrap_socket(self, raw_socket, server_hostname):
            calls["server_hostname"] = server_hostname
            return object()

    def fake_create_connection(address, timeout, source_address):
        calls["address"] = address
        return object()

    monkeypatch.setattr("swa.scanner.socket.create_connection", fake_create_connection)
    connection = PinnedHTTPSConnection(
        "example.com", "93.184.216.34", FakeContext()
    )
    connection.connect()
    assert calls["address"] == ("93.184.216.34", 443)
    assert calls["server_hostname"] == "example.com"


class FakeSocket:
    def getpeercert(self):
        return {}

    def version(self):
        return "TLSv1.3"


class FakeResponse:
    def __init__(self, status, location=None):
        self.status = status
        self.headers = Message()
        if location:
            self.headers["Location"] = location

    def getheader(self, name):
        return self.headers.get(name)

    def read(self):
        raise AssertionError("Assessment must not download response bodies.")


def test_redirect_to_other_host_is_blocked(monkeypatch):
    class FakeConnection:
        def __init__(self, *args, **kwargs):
            self.sock = FakeSocket()

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResponse(302, "https://attacker.example/")

        def close(self):
            pass

    monkeypatch.setattr("swa.scanner.PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(ValueError, match="Out-of-scope redirect blocked"):
        _https_request("https://example.com/", "example.com", "93.184.216.34")


def test_same_host_https_redirect_is_followed(monkeypatch):
    responses = [FakeResponse(302, "/login"), FakeResponse(200)]
    requested_paths = []

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            self.sock = FakeSocket()

        def request(self, method, path, headers=None):
            requested_paths.append(path)

        def getresponse(self):
            return responses.pop(0)

        def close(self):
            pass

    monkeypatch.setattr("swa.scanner.PinnedHTTPSConnection", FakeConnection)
    status, _, cert, protocol = _https_request(
        "https://example.com/", "example.com", "93.184.216.34"
    )
    assert status == 200
    assert requested_paths == ["/", "/login"]
    assert cert == {}
    assert protocol == "TLSv1.3"


def test_html_report_escapes_untrusted_content(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    finding = Finding(
        "x", "<script>alert(1)</script>", "WARN", "LOW",
        "detail", "recommendation", "<img src=x>"
    )
    _, html_path = save("https://example.com/", [finding])
    report = html_path.read_text(encoding="utf-8")
    assert "<script>" not in report
    assert "&lt;script&gt;" in report
    assert "&lt;img" in report


def test_html_report_contains_dashboard_and_status_styles(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    findings = [
        Finding("check.pass", "HTTPS availability", "PASS", "INFO", "Available", "None"),
        Finding("check.warn", "HSTS", "WARN", "HIGH", "Missing", "Configure HSTS"),
        Finding("check.fail", "TLS validation", "FAIL", "HIGH", "Invalid", "Fix TLS"),
    ]

    _, html_path = save("https://owned.example/", findings)
    report = html_path.read_text(encoding="utf-8")

    assert "ScaryNet" in report
    assert "THINK. BUILD. SECURE." in report
    assert "Overall risk level" in report
    assert "HIGH" in report
    assert "Total checks" in report
    assert "Passed" in report
    assert "Warnings" in report
    assert "Failed" in report
    assert 'class="badge badge-pass"' in report
    assert 'class="badge badge-warn"' in report
    assert 'class="badge badge-fail"' in report
    assert "@media (max-width: 600px)" in report
    assert "@media print" in report


def test_report_redacts_query_parameters(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    json_path, html_path = save(
        "https://example.com/path?token=top-secret",
        [Finding("x", "x", "PASS", "INFO", "ok", "none")]
    )
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    html_report = html_path.read_text(encoding="utf-8")
    assert payload["target"] == "https://example.com/path"
    assert "top-secret" not in json_path.read_text(encoding="utf-8")
    assert "top-secret" not in html_report


def test_declining_authorization_makes_no_dns_request(monkeypatch, capsys):
    from swa import cli

    answers = iter(["1", "example.com", "no", "0"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))

    def unexpected_dns(*args, **kwargs):
        raise AssertionError("DNS must not be queried before authorization.")

    monkeypatch.setattr(cli, "validate_public_target", unexpected_dns)
    cli.main()
    output = capsys.readouterr().out
    assert "Cancelled. No network request was made." in output



def test_host_cookie_prefix_requires_secure_host_only_and_root_path():
    finding = evaluate_cookies([
        "__Host-session=secret; HttpOnly; SameSite=Lax; Path=/"
    ])[0]
    assert finding.status == "WARN"
    assert "Secure" in finding.description
    assert "Domain" not in finding.description
    assert "secret" not in finding.evidence
    assert "__Host-session" not in finding.title


def test_valid_host_cookie_prefix_passes():
    finding = evaluate_cookies([
        "__Host-session=secret; Secure; HttpOnly; SameSite=Strict; Path=/"
    ])[0]
    assert finding.status == "PASS"


def test_secure_prefix_requires_secure_attribute():
    finding = evaluate_cookies([
        "__Secure-session=secret; HttpOnly; SameSite=Lax; Path=/"
    ])[0]
    assert finding.status == "WARN"
    assert "__Secure- prefix requires Secure" in finding.description


def test_samesite_none_requires_secure():
    finding = evaluate_cookies([
        "session=secret; HttpOnly; SameSite=None; Path=/"
    ])[0]
    assert finding.status == "WARN"
    assert "Secure is missing" in finding.description


def test_cookie_domain_scope_is_flagged_without_leaking_cookie_data():
    finding = evaluate_cookies([
        "private-session=do-not-leak; Secure; HttpOnly; SameSite=Lax; Domain=example.com; Path=/"
    ])[0]
    assert finding.status == "WARN"
    assert "broadens cookie scope" in finding.description
    assert "private-session" not in finding.description
    assert "do-not-leak" not in finding.description
    assert "do-not-leak" not in finding.evidence


def test_duplicate_cookie_attributes_are_flagged():
    finding = evaluate_cookies([
        "sid=secret; Secure; HttpOnly; SameSite=Lax; SameSite=Strict; Path=/"
    ])[0]
    assert finding.status == "WARN"
    assert "Duplicate SameSite attributes" in finding.description


def test_connection_falls_back_only_to_validated_addresses(monkeypatch):
    calls = []
    wrapped = []

    class RawSocket:
        def close(self):
            pass

    class FakeContext:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True
        post_handshake_auth = None

        def wrap_socket(self, raw_socket, server_hostname):
            wrapped.append(server_hostname)
            return object()

    def fake_create_connection(address, timeout, source_address):
        calls.append(address)
        if address[0] == "93.184.216.34":
            raise OSError("first address unreachable")
        return RawSocket()

    monkeypatch.setattr("swa.scanner.socket.create_connection", fake_create_connection)
    connection = PinnedHTTPSConnection(
        "example.com",
        ("93.184.216.34", "1.1.1.1"),
        FakeContext(),
    )
    connection.connect()

    assert calls == [("93.184.216.34", 443), ("1.1.1.1", 443)]
    assert wrapped == ["example.com"]


def test_connection_reports_failure_when_all_validated_addresses_fail(monkeypatch):
    calls = []

    def fake_create_connection(address, timeout, source_address):
        calls.append(address)
        raise OSError(f"unreachable: {address[0]}")

    monkeypatch.setattr("swa.scanner.socket.create_connection", fake_create_connection)

    class FakeContext:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True
        post_handshake_auth = None

    connection = PinnedHTTPSConnection(
        "example.com",
        ("93.184.216.34", "1.1.1.1"),
        FakeContext(),
    )

    with pytest.raises(OSError, match="unreachable: 1.1.1.1"):
        connection.connect()

    assert calls == [("93.184.216.34", 443), ("1.1.1.1", 443)]


def test_tls_verification_failure_does_not_fall_back(monkeypatch):
    calls = []

    class RawSocket:
        def close(self):
            pass

    class FakeContext:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True
        post_handshake_auth = None

        def wrap_socket(self, raw_socket, server_hostname):
            raise ssl.SSLCertVerificationError("hostname mismatch")

    def fake_create_connection(address, timeout, source_address):
        calls.append(address)
        return RawSocket()

    monkeypatch.setattr("swa.scanner.socket.create_connection", fake_create_connection)
    connection = PinnedHTTPSConnection(
        "example.com",
        ("93.184.216.34", "1.1.1.1"),
        FakeContext(),
    )

    with pytest.raises(ssl.SSLCertVerificationError):
        connection.connect()

    assert calls == [("93.184.216.34", 443)]

