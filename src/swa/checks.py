from dataclasses import dataclass
@dataclass
class Finding:
 check_id:str; title:str; status:str; severity:str; description:str; recommendation:str; evidence:str=''
HEADERS={'strict-transport-security':('HSTS','HIGH','Configure Strict-Transport-Security.'),'content-security-policy':('Content Security Policy','MEDIUM','Define a restrictive Content-Security-Policy.'),'x-content-type-options':('MIME sniffing protection','LOW','Set X-Content-Type-Options: nosniff.'),'referrer-policy':('Referrer policy','LOW','Set a privacy-conscious Referrer-Policy.'),'permissions-policy':('Permissions Policy','LOW','Disable unneeded browser features.'),'x-frame-options':('Clickjacking protection','MEDIUM','Use CSP frame-ancestors and legacy X-Frame-Options where appropriate.')}
def evaluate_headers(headers):
 h={str(k).lower():str(v) for k,v in headers.items()}; out=[]
 for k,(title,sev,advice) in HEADERS.items():
  val=h.get(k); out.append(Finding('header.'+k,title,'PASS' if val else 'WARN','INFO' if val else sev,'Header is present.' if val else 'Header is missing.','Review policy periodically.' if val else advice,(val or '')[:200]))
 return out
def evaluate_cookies(values):
 if not values:return [Finding('cookies','Cookie attributes','PASS','INFO','No Set-Cookie header observed.','Assess authenticated routes separately.')]
 out=[]
 for i,raw in enumerate(values,1):
  p=[x.strip() for x in raw.split(';')]; name=p[0].split('=')[0][:40]; a={x.split('=')[0].lower() for x in p[1:] if x}; missing=[n for n,ok in [('Secure','secure' in a),('HttpOnly','httponly' in a),('SameSite',any(x.startswith('samesite') for x in a))] if not ok]
  out.append(Finding(f'cookie.{i}',f'Cookie: {name}','WARN' if missing else 'PASS','MEDIUM' if missing else 'INFO','Missing: '+', '.join(missing) if missing else 'Recommended attributes present.','Set Secure, HttpOnly where appropriate, and a suitable SameSite value.','Cookie value redacted.'))
 return out
