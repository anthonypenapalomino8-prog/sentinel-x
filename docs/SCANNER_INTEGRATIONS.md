# Scanner integrations

| Scanner | Category | Status | Notes |
|---|---|---|---|
| Bandit 1.9.4 | SAST (Python) | **Verified** (real run in tests) | Secret literals redacted from snippet **and** title |
| pip-audit 2.10.1 | SCA | **Verified** (real run, needs PyPI access) | No severity from tool; defaults to `medium` until CVSS intel arrives |
| Semgrep 1.190.0 | SAST | **Verified** (real run) | Bundled offline ruleset only (4 rules), `--metrics off`; slow on 1 CPU (~20-90 s) |
| Gitleaks 8.30.1 | Secrets | **Verified** (real run) | `--redact=100`; Secret/Match never read. Runs without RLIMIT_AS (Go runtime) |
| Trivy, Grype, Checkov | Container / IaC | Planned | Not installed or executed yet |
| OWASP ZAP baseline | Web | Planned | Requires scope registration module first |

Adapter contract: `command()`, `parse()`, `ok_returncodes`. A non-allowed exit code is a **failed** scan, never "clean".
Semgrep and other pip tools should live in an isolated environment (`SENTINEL_TOOLS_PATH`) to avoid dependency conflicts
(installing Semgrep next to FastAPI broke the Starlette pin during development).
