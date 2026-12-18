# SENTINEL X

Cybersecurity intelligence and vulnerability management platform for **authorized, defensive** security work.
It collects findings from real scanners, relates them to assets and business criticality, and produces an
**explainable** remediation priority queue.

> **Status: working backend + web UI (v0.2.0).** See [PROJECT_STATUS.md](PROJECT_STATUS.md) for exactly what is verified
> and what is only planned. Nothing here is claimed to work unless a test executes it.

## What works today (verified by tests unless noted)

- **Auth and tenancy:** bcrypt + JWT, RBAC (admin/analyst/viewer), strict per-organization isolation, login rate limiting.
- **Real scanners:** Bandit, pip-audit, Semgrep (bundled offline rules) and Gitleaks, run as restricted subprocesses; normalized, deduplicated, secret-redacted findings.
- **Explainable prioritization:** 0-100 heuristic score (not CVSS) with criticality propagation across asset relationships, evidence classes
  (confirmed / potential exposure / unverified) and per-factor reasoning ([docs/RISK_SCORING.md](docs/RISK_SCORING.md)).
- **Remediation lifecycle:** state machine, risk acceptance needs justification + admin, assignment, due dates, history, **rescan verification** with before/after summary.
- **Vulnerability intelligence:** NVD / FIRST EPSS / CISA KEV parsers with per-field sources; failures never erase data or invent values (live calls unverified).
- **CycloneDX 1.5 SBOM** from `requirements.txt` and `package-lock.json`.
- **Dashboard, CSV and PDF reports**, audit log, posture trend.
- **AI analyst:** deterministic demo mode, answers cite real finding IDs, a grounding guard strips unknown citations, nothing is executed without human approval.
- **Web UI:** Next.js app (overview, priorities with risk paths, findings, assets/scans, vulnerabilities, AI analyst, reports, audit).

## Not verified / not implemented
Docker/Compose, PostgreSQL, GitHub Actions, live NVD/EPSS/KEV, Anthropic provider and Playwright E2E are written but unverified.
Trivy/Grype/Checkov, attack-surface module, async job queue, risk graph view are planned. Details in [PROJECT_STATUS.md](PROJECT_STATUS.md).

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r backend/requirements.txt bandit==1.9.4 pip-audit==2.10.1
cd backend && python -m pytest -q          # 66 tests
SENTINEL_SCAN_ROOT=$PWD/../samples uvicorn app.main:app --reload   # http://localhost:8000/docs
cd ../frontend && npm ci && npm run dev    # http://localhost:3000   (see docs/DEMO_GUIDE.md for demo data)
```

Set `SENTINEL_JWT_SECRET` to a random 32+ byte value outside development.

## Security notes

Scanners run as subprocesses with no shell, a scrubbed environment, timeouts and rlimits; scanned code is never
imported or executed. This is **not** a full sandbox (no container isolation yet). See [SECURITY.md](SECURITY.md).
The sample in `samples/vulnerable-python` is intentionally vulnerable demo code with fake values.
