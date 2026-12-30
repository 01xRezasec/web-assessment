# ScaryNet Web Assessment

Interactive Python CLI for low-impact web security checks on authorized public targets.

## v1.0.0 foundation
- Interactive target input and authorization confirmation
- HTTPS, security headers, cookie attributes and TLS certificate checks
- PASS/WARN/FAIL findings and JSON/HTML reports
- No exploit, brute-force, crawling, fuzzing or state-changing requests

Python 3.11+. Install with `python -m pip install -e .`, then run `swa`. Reports are saved in `reports/`. See `docs/SAFETY.md`.