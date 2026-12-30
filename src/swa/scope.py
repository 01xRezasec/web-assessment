import ipaddress,socket
from urllib.parse import urlsplit,urlunsplit
class ScopeError(ValueError): pass
def normalize_target(raw):
 v=raw.strip(); v=v if '://' in v else 'https://'+v
 p=urlsplit(v)
 if p.scheme not in ('http','https') or not p.hostname or p.username or p.password: raise ScopeError('Enter a valid HTTP(S) hostname without credentials.')
 try: port=p.port
 except ValueError as e: raise ScopeError('Invalid port.') from e
 if port not in (None,80,443): raise ScopeError('Only ports 80 and 443 are supported.')
 h=p.hostname.encode('idna').decode('ascii').lower()
 if h=='localhost' or h.endswith('.localhost') or '.' not in h: raise ScopeError('A public fully qualified hostname is required.')
 return urlunsplit(('https',h,p.path or '/',p.query,''))
def validate_public_target(url):
 h=urlsplit(url).hostname
 try: records=socket.getaddrinfo(h,443,type=socket.SOCK_STREAM)
 except socket.gaierror as e: raise ScopeError(f'DNS resolution failed: {e}') from e
 ips={r[4][0] for r in records}
 if not ips or any(not ipaddress.ip_address(x.split('%')[0]).is_global for x in ips): raise ScopeError('Target resolves to a non-public or unavailable address.')
