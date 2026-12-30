from swa import __version__
from swa.scope import ScopeError,normalize_target,validate_public_target
from swa.scanner import assess
from swa.reports import summary,save
def main():
 print(f'\\nScaryNet Web Assessment v{__version__}\\nThink. Build. Secure.')
 while True:
  print('\\n1. Start assessment\\n2. Safety information\\n0. Exit'); c=input('Select: ').strip()
  if c=='0': return
  if c=='2': print('Only assess systems you own or have explicit permission to test. No exploits, brute force or state-changing requests.'); continue
  if c!='1': print('Invalid option.'); continue
  try: target=normalize_target(input('Target URL or hostname: ')); validate_public_target(target)
  except ScopeError as e: print('Scope rejected:',e); continue
  print('Target:',target)
  if input('Confirm ownership or explicit authorization (yes/no): ').strip().lower() not in ('yes','y'): print('Cancelled.'); continue
  fs=assess(target)
  for f in fs: print(f'[{f.status}] [{f.severity}] {f.title}: {f.description}\\n  Fix: {f.recommendation}')
  print('Summary:',summary(fs)); print('Reports:',*save(target,fs))
if __name__=='__main__': main()
