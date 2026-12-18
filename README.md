# SENTINEL X

Cybersecurity intelligence and vulnerability management platform for **authorized, defensive** security work.
It collects findings from real scanners, relates them to assets and business criticality, and produces an
**explainable** remediation priority queue.

> **Status: early foundation (v0.1.0).** See [PROJECT_STATUS.md](PROJECT_STATUS.md) for exactly what is verified
> and what is only planned. Nothing here is claimed to work unless a test executes it.

## What works today (verified by tests)

- Registration/login (bcrypt + JWT), login rate limiting, role-based access (admin / analyst / viewer).
- Organization isolation: every query is scoped by `organization_id`; non-members get `404`.
- Asset inventory with criticality, environment, exposure and asset relationships.
- Scanner adapter framework with **real Bandit and pip-audit executions**, normalized findings,
  fingerprint-based deduplication, secret redaction, scanner execution metadata.
- Scan scope enforcement: scans are only allowed under a configured workspace root; denials are audited.
- Explainable risk scoring with criticality propagation across asset relationships
  ([docs/RISK_SCORING.md](docs/RISK_SCORING.md)).
- Audit log and health endpoint.

## Not implemented yet

Frontend, Semgrep/Trivy/Grype/Gitleaks/Checkov adapters, live NVD/OSV/KEV/EPSS clients, SBOM generation,
Celery/Redis jobs, Alembic migrations, remediation workflow, reports, AI analyst. Planned in [NEXT_STEPS.md](NEXT_STEPS.md).

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r backend/requirements.txt bandit pip-audit
cd backend && python -m pytest -q          # 26 tests
SENTINEL_SCAN_ROOT=$PWD/../samples uvicorn app.main:app --reload   # http://localhost:8000/docs
```

Set `SENTINEL_JWT_SECRET` to a random 32+ byte value outside development.

## Security notes

Scanners run as subprocesses with no shell, a scrubbed environment, timeouts and rlimits; scanned code is never
imported or executed. This is **not** a full sandbox (no container isolation yet). See [SECURITY.md](SECURITY.md).
The sample in `samples/vulnerable-python` is intentionally vulnerable demo code with fake values.
