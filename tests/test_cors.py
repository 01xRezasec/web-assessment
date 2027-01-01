from email.message import Message

from swa.cors import PROBE_ORIGIN, evaluate_cors
from swa.scanner import _https_request


def make_headers(**values):
    message = Message()
    for key, value in values.items():
        message[key.replace("_", "-")] = value
    return message


def test_no_allow_origin_is_not_reported_as_vulnerability():
    finding = evaluate_cors(make_headers())[0]
    assert finding.check_id == "cors.allow-origin"
    assert finding.status == "PASS"


def test_wildcard_without_credentials_is_not_vulnerability():
    finding = evaluate_cors(make_headers(Access_Control_Allow_Origin="*"))[0]
    assert finding.check_id == "cors.wildcard-origin"
    assert finding.status == "PASS"


def test_wildcard_with_credentials_is_reported_as_inconsistent():
    finding = evaluate_cors(make_headers(
        Access_Control_Allow_Origin="*",
        Access_Control_Allow_Credentials="true",
    ))[0]
    assert finding.check_id == "cors.wildcard-credentials"
    assert finding.status == "WARN"
    assert "rather than proof of credential exposure" in finding.description


def test_synthetic_origin_reflection_is_detected():
    finding = evaluate_cors(make_headers(
        Access_Control_Allow_Origin=PROBE_ORIGIN, Vary="Origin"
    ))[0]
    assert finding.check_id == "cors.origin-reflection"
    assert finding.status == "WARN"
    assert "Vary: Origin observed" in finding.evidence


def test_untrusted_origin_not_reflected_when_fixed_origin_returned():
    finding = evaluate_cors(make_headers(
        Access_Control_Allow_Origin="https://app.example.com"
    ))[0]
    assert finding.check_id == "cors.fixed-origin"
    assert finding.status == "PASS"


def test_multiple_allow_origin_values_are_flagged():
    finding = evaluate_cors(make_headers(
        Access_Control_Allow_Origin="https://a.example, https://b.example"
    ))[0]
    assert finding.status == "WARN"
    assert "multiple origins" in finding.description


def test_request_headers_are_sent_on_controlled_get(monkeypatch):
    captured = {}

    class FakeSocket:
        def getpeercert(self):
            return {}
        def version(self):
            return "TLSv1.3"

    class FakeResponse:
        status = 200
        headers = Message()
        def getheader(self, name):
            return self.headers.get(name)

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            self.sock = FakeSocket()
        def request(self, method, path, headers=None):
            captured.update(method=method, path=path, headers=headers)
        def getresponse(self):
            return FakeResponse()
        def close(self):
            pass

    monkeypatch.setattr("swa.scanner.PinnedHTTPSConnection", FakeConnection)
    _https_request(
        "https://example.com/", "example.com", "93.184.216.34",
        request_headers={"Origin": PROBE_ORIGIN},
    )
    assert captured["method"] == "GET"
    assert captured["headers"]["Origin"] == PROBE_ORIGIN
