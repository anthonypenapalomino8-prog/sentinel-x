# PROJECT STATUS (v0.3.0)

## Implemented and verified (96 backend tests; frontend typechecks and builds 17 pages; live API smoke tests)
- Auth (bcrypt, JWT), RBAC, org isolation, login rate limit, member management (last-admin protection), audit log.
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

## Implemented, NOT verified
Grype scans (DB host blocked), Trivy vulnerability mode, live NVD/EPSS/KEV, Anthropic provider, Docker/Compose, GitHub Actions,
PostgreSQL, Playwright E2E, visual rendering/accessibility in a real browser, public-internet surface assessment (only localhost tested).

## Known limitations
IaC findings from Checkov and Trivy are not merged (same misconfiguration can appear twice). Job queue is in-process (no Celery/Redis).
Scanners are process-isolated, not container-isolated. No MFA, token revocation or password reset. Fix verification attributes a finding to its
first detector, so a CVE also reported by another scanner can be marked verified when only the first stops reporting it.
Demo has no dependency-tree graph, SPDX export, ZAP, project/repository entities or approvals table.

## Bugs found by running real data (all fixed, regression-tested)
Secret echoed in Bandit titles; failed scanner treated as clean; intra-scan duplicates crashed inserts; Go scanners crashed under RLIMIT_AS;
scores saturated at 100; token-shaped demo file would trip GitHub push protection (now generated at runtime and purged from history).
