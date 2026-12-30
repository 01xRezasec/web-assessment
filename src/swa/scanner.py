import socket,ssl,urllib.request,urllib.error
from datetime import datetime,timezone
from urllib.parse import urlsplit
from swa.checks import Finding,evaluate_headers,evaluate_cookies
class Redirects(urllib.request.HTTPRedirectHandler):
 def __init__(self,h): super().__init__(); self.h=h
 def redirect_request(self,req,fp,code,msg,headers,url):
  p=urlsplit(url)
  if p.scheme!='https' or p.hostname!=self.h or p.port not in (None,443): raise urllib.error.HTTPError(req.full_url,code,'Out-of-scope redirect blocked',headers,fp)
  return super().redirect_request(req,fp,code,msg,headers,url)
def tls_check(host):
 out=[]
 try:
  with socket.create_connection((host,443),timeout=8) as raw:
   with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as s: cert,proto=s.getpeercert(),s.version()
  exp=cert.get('notAfter')
  if exp:
   days=(datetime.strptime(exp,'%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)-datetime.now(timezone.utc)).days; st='PASS' if days>30 else 'WARN' if days>=0 else 'FAIL'; out.append(Finding('tls.expiry','Certificate expiry',st,'INFO' if st=='PASS' else 'MEDIUM',f'Certificate expires in {days} days.','Renew before expiry.',exp))
  good=proto in ('TLSv1.2','TLSv1.3'); out.append(Finding('tls.protocol','TLS protocol','PASS' if good else 'WARN','INFO' if good else 'HIGH',f'Negotiated {proto}.','Prefer TLS 1.2 or 1.3.',proto))
 except (OSError,ssl.SSLError,ValueError) as e: out.append(Finding('tls.handshake','TLS handshake','FAIL','HIGH',f'Verified TLS failed: {type(e).__name__}.','Check certificate, hostname and HTTPS listener.',str(e)[:160]))
 return out
def assess(url):
 h=urlsplit(url).hostname; out=[]; op=urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()),Redirects(h)); req=urllib.request.Request(url,headers={'User-Agent':'ScaryNet-Web-Assessment/1.0.0'},method='GET')
 try:
  with op.open(req,timeout=10) as r:
   c,heads=r.status,r.headers; out.append(Finding('https.response','HTTPS availability','PASS' if 200<=c<400 else 'WARN','INFO',f'HTTPS returned HTTP {c}.','Investigate unexpected status codes.',str(c))); out+=evaluate_headers(heads); out+=evaluate_cookies(heads.get_all('Set-Cookie') or [])
 except (urllib.error.URLError,TimeoutError,OSError,ValueError) as e: out.append(Finding('https.response','HTTPS availability','FAIL','HIGH',f'HTTPS request failed: {type(e).__name__}.','Check DNS, network and TLS.',str(e)[:160]))
 return out+tls_check(h)
