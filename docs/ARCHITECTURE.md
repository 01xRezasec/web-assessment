# Architecture

`cli.py` handles interaction and authorization confirmation. `scope.py` normalizes targets and rejects non-public destinations. `scanner.py` orchestrates HTTPS and TLS checks. `checks.py` evaluates headers and cookie attributes. `reports.py` writes JSON and escaped HTML. Findings are structured data to keep checks independently testable and extensible.
