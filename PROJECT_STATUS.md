# PROJECT STATUS (v0.5.0)

## Implemented and verified (136 backend tests on SQLite and PostgreSQL 16; 8 frontend unit tests; Next 16 production build; 0 npm vulnerabilities)
- Auth (bcrypt, JWT with revocable token versions, change-password, sign-out-everywhere), RBAC, org isolation, login rate limit, member management (last-admin protection), audit log.
- Assets, relationships, criticality propagation, risk graph API.
- Scanners with REAL executions: Bandit, pip-audit (needs PyPI), Semgrep (offline rules), Gitleaks (redacted), Checkov, Trivy `config`.
- Normalization, dedup (within scan, across scanners for SCA), redaction, failed != clean, skipped status.
- Async scan jobs (thread pool, DB state, queue limit, restart recovery).
- Authorized attack surface: scope attestation, closed port allowlist, anti-SSRF/anti-rebinding, rate limit, TLS cert analysis
  (verified against a real local TLS server), exposure diff history, derived findings.
- Remediation lifecycle with justification + admin approval, assignment, history, rescan verification.
- CVE intelligence parsers + resilient refresh (mock transport), CycloneDX 1.5 SBOM with direct/transitive flags.
- Risk scoring v1.1 (calibrated, regression-tested), dashboard observed/estimated split + trend, CSV (injection-safe) and PDF reports.
- AI analyst (demo provider, grounding guard, human-approval flags, fallback).
- Alembic 0001-0004 with drift test (SQLite). API reference generated from OpenAPI (docs/API.md).
- Web UI (Next.js 14): landing, login, overview, priorities, risk graph, findings, vulnerabilities, assets/scans, SBOM explorer,
  attack surface, AI analyst, reports, audit, settings.

- JSON structured logging with request ids, safe error responses, readiness probe, scanner reliability telemetry.
- Multi-detector fix verification; Checkov/Trivy rule merging (17 evidence-derived pairs).
- Executive PDF with all 9 required sections (visually inspected from rendered output).

- npm audit adapter (real run), Semgrep JS/TS rules, projects, evidence attachments, pagination/filters, TOTP MFA, security headers (CSP etc.).
- PostgreSQL 16: migrations 0001-0007 apply, no model drift, full suite passes.

## Implemented, NOT verified
Grype scans (DB host blocked), Trivy vulnerability mode, live NVD/EPSS/KEV, Anthropic provider, Docker/Compose, GitHub Actions,
Playwright E2E (specs and screenshot generator), visual rendering/accessibility in a real browser, public-internet surface assessment (only localhost tested).

## Known limitations
IaC merging covers only the 17 rule pairs in `scanners/iac_catalog.py`; other rules can still appear twice. Job queue is in-process (no Celery/Redis).
Scanners are process-isolated, not container-isolated. No MFA or emailed password reset.
Demo has no dependency-tree graph, SPDX export, ZAP, project/repository entities or approvals table.

## Bugs found by running real data (all fixed, regression-tested)
Secret echoed in Bandit titles; failed scanner treated as clean; intra-scan duplicates crashed inserts; Go scanners crashed under RLIMIT_AS;
scores saturated at 100; token-shaped demo file would trip GitHub push protection (now generated at runtime and purged from history).
