import pytest
from swa.scope import normalize_target,ScopeError
from swa.checks import evaluate_headers,evaluate_cookies,Finding
from swa.reports import summary
def test_normalize(): assert normalize_target('example.com')=='https://example.com/'
def test_reject_unsafe():
 for x in ('ftp://example.com','http://localhost','https://a:b@example.com','https://example.com:8443'):
  with pytest.raises(ScopeError): normalize_target(x)
def test_missing_headers_warn(): assert all(x.status=='WARN' for x in evaluate_headers({}))
def test_cookie_value_redacted(): assert 'secret' not in evaluate_cookies(['sid=secret; Path=/'])[0].evidence
def test_warn_risk(): assert summary([Finding('x','x','WARN','LOW','d','r')])['risk_level']=='MEDIUM'
