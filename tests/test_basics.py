import ipaddress

import pytest

from swa.checks import Finding, evaluate_cookies, evaluate_headers
from swa.reports import summary
from swa.scope import ScopeError, normalize_target, validate_public_target


def test_normalize_hostname():
    assert normalize_target("example.com") == "https://example.com/"


def test_normalize_http_to_https():
    assert normalize_target("http://example.com/path?q=1") == (
        "https://example.com/path?q=1"
    )


@pytest.mark.parametrize("target", [
    "ftp://example.com",
    "http://localhost",
    "https://sub.localhost",
    "https://a:b@example.com",
    "https://example.com:8443",
    "https://example.com/#fragment",
    "",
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


def test_cookie_value_redacted():
    finding = evaluate_cookies(["sid=secret; Path=/"])[0]
    assert "secret" not in finding.evidence
    assert "secret" not in finding.description


def test_cookie_attributes_case_insensitive():
    finding = evaluate_cookies(["sid=abc; secure; HTTPONLY; SameSite=Lax"])[0]
    assert finding.status == "PASS"


def test_warn_risk():
    finding = Finding("x", "x", "WARN", "LOW", "d", "r")
    assert summary([finding])["risk_level"] == "MEDIUM"


def test_high_severity_warning_sets_high_risk():
    finding = Finding("x", "x", "WARN", "HIGH", "d", "r")
    assert summary([finding])["risk_level"] == "HIGH"


def test_public_address_classification():
    assert ipaddress.ip_address("93.184.216.34").is_global
