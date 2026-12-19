# SENTINEL X

Cybersecurity intelligence and vulnerability management platform for **authorized, defensive** security work.
It collects findings from real scanners, relates them to assets and business criticality, and produces an
**explainable** remediation priority queue.

> **Status: working backend + web UI (v0.3.0).** See [PROJECT_STATUS.md](PROJECT_STATUS.md) for exactly what is verified
> and what is only planned. Nothing here is claimed to work unless a test executes it.

## What works today (verified by tests unless noted)

- **Auth and tenancy:** bcrypt + JWT with revocable sessions, TOTP two-step verification (single-use codes, recovery codes, encrypted secret), RBAC
  (admin/analyst/viewer), strict per-organization isolation, login rate limiting, member management.
- **Real scanners:** Bandit, Semgrep (Python + JS/TS rules, offline), Gitleaks, pip-audit, **npm audit**, Checkov and Trivy (IaC), plus Grype (parser only),
  run as restricted subprocesses through an async job queue; normalized, deduplicated (also across scanners), secret-redacted findings.
- **Explainable prioritization:** 0-100 heuristic score (not CVSS) with criticality propagation across asset relationships, evidence classes
  (confirmed / potential exposure / unverified) and per-factor reasoning ([docs/RISK_SCORING.md](docs/RISK_SCORING.md)).
- **Remediation lifecycle:** state machine, risk acceptance needs justification + admin, assignment, due dates, history, evidence attachments
  (type detected from bytes), and **rescan verification** that only passes when no scanner still reports the finding.
- **Authorized attack surface:** domains need an admin attestation; closed port allowlist, anti-SSRF, rate limits, TLS certificate analysis, exposure history, audited.
- **Vulnerability intelligence:** NVD / FIRST EPSS / CISA KEV parsers with per-field sources (live calls unverified); scanner-reported CVSS is used when intelligence is missing.
- **CycloneDX 1.5 SBOM** (direct vs transitive), **projects**, **risk graph**, dashboard with trend, executive PDF (9 sections) and CSV reports, audit log.
- **Operations:** JSON structured logs with request ids, safe error responses, readiness probe, per-scanner reliability telemetry.
- **AI analyst:** deterministic demo mode, answers cite real finding IDs, a grounding guard strips unknown citations, nothing is executed without human approval.
- **Web UI (Next.js 16 / React 19):** 20 pages incl. priorities with risk paths, risk graph, projects, code/dependency/infrastructure views with pagination,
  SBOM explorer, attack surface, AI analyst, reports, settings. Security headers (CSP, frame denial) verified.

## Verification status
**Verified by execution:** 136 backend tests on **SQLite and on PostgreSQL 16**, real runs of Bandit, Semgrep, Gitleaks, pip-audit, npm audit, Checkov and Trivy,
a real local TLS server for the surface module, migrations (apply, drift check, downgrade), 8 frontend unit tests, production build, `npm audit` of the frontend (0 vulnerabilities).
**Written but unverified:** Docker/Compose, GitHub Actions, Grype scans (database host blocked in the dev sandbox), Trivy vulnerability mode, live NVD/EPSS/KEV,
the Anthropic provider, Playwright E2E, and the UI in a real browser. Planned: Celery/Redis, container image scanning, ZAP, SPDX. See [PROJECT_STATUS.md](PROJECT_STATUS.md).

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt bandit==1.9.4 pip-audit==2.10.1
cd backend && python -m pytest -q          # 136 tests
SENTINEL_SCAN_ROOT=$PWD/../samples uvicorn app.main:app --reload   # http://localhost:8000/docs
cd ../frontend && npm ci && npm run dev    # http://localhost:3000   (see docs/DEMO_GUIDE.md for demo data)
```

Set `SENTINEL_JWT_SECRET` to a random 32+ byte value outside development.

## Documentation
[ARCHITECTURE](ARCHITECTURE.md) · [API](docs/API.md) · [Risk scoring](docs/RISK_SCORING.md) · [Scanners](docs/SCANNER_INTEGRATIONS.md) · [Threat model](docs/THREAT_MODEL.md) · [Data model](docs/DATA_MODEL.md) · [Demo guide](docs/DEMO_GUIDE.md) · [Deployment](DEPLOYMENT.md)

## Security notes

Scanners run as subprocesses with no shell, a scrubbed environment, timeouts and rlimits; scanned code is never
imported or executed. This is **not** a full sandbox (no container isolation yet). See [SECURITY.md](SECURITY.md).
The sample in `samples/vulnerable-python` is intentionally vulnerable demo code with fake values.
