# DEVELOPMENT LOG
- Env: Ubuntu 24.04, Python 3.12.3, Node 22, no Docker/Postgres/Redis. bandit, pip-audit, semgrep installable via pip.
- Built backend slice; `python -m pytest -q` => 26 passed. pip-audit real run needed CA env passthrough (proxy cert).
