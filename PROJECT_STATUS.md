# PROJECT STATUS (v0.2.0)

## Implemented and verified (63+ backend tests passing; frontend typechecks and builds; live API/web smoke test)
- Auth (bcrypt, JWT), RBAC, org isolation, login rate limit, `/auth/me`.
- Assets, relationships, criticality propagation, audit log, scope-restricted scans.
- Scanners with REAL executions in tests: Bandit, pip-audit (needs PyPI), Semgrep (offline ruleset), Gitleaks (fully redacted).
- Normalization, fingerprint dedup (also within a scan), secret redaction, failed scan never reported as clean.
- Remediation state machine, justification + admin approval, assignment/due/overdue, history, rescan verification, before/after summary.
- CVE intelligence parsers + resilient refresh (mock-transport tests), CycloneDX 1.5 SBOM (requirements.txt, package-lock.json).
- Risk scoring v1.1 (explainable, calibrated), dashboard with observed/estimated split and trend, CSV (injection-safe) + PDF reports.
- AI analyst: demo provider, grounding guard, human-approval flags, provider-failure fallback.
- Alembic migrations 0001-0002 with drift test (SQLite).
- Frontend (Next.js 14, 9 pages) builds; all pages return 200 against the live server; CORS verified.
- Demo seed script run with real scanners.

## Implemented, NOT verified
Live NVD/EPSS/KEV calls (sandbox blocks them), Anthropic AI provider, Docker/Compose, GitHub Actions workflow, PostgreSQL,
Playwright E2E specs, visual rendering/accessibility of the UI in a real browser.

## Not implemented
Trivy/Grype/Checkov, ZAP/attack surface module, Celery/Redis queue (scans are synchronous), dependency tree view, SPDX, MFA,
project/repository entities, approvals table, container/IaC resources, risk graph visualization (React Flow), landing page, settings page.

## Bugs found by running real data (all fixed, regression-tested)
Secret echoed in Bandit titles; failed scanner treated as clean; intra-scan duplicate findings crashed inserts; Go scanner crashed under RLIMIT_AS;
scores saturated at 100 (recalibrated).
