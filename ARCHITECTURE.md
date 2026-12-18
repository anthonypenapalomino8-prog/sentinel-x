# Architecture

Modular monolith (FastAPI + SQLAlchemy) with a Next.js UI. No microservices: nothing here needs independent scaling yet.

```
Browser (Next.js) --JWT--> FastAPI routers (org_access: membership + role)
                              |-- services/scanning   ingest_result: dedup, reopen, rescan verification
                              |-- services/jobs       thread-pool queue, DB-backed job state, restart recovery
                              |-- scanners/*          adapters -> restricted subprocess (no shell, scrubbed env, timeouts, rlimits)
                              |-- services/surface    authorized-scope DNS/TCP/TLS checks (closed port allowlist, anti-SSRF)
                              |-- services/intel      NVD / EPSS / KEV parsers + resilient refresh
                              |-- risk/scoring        pure, explainable scoring + criticality propagation
                              |-- services/analyst    retrieval -> provider (demo|anthropic) -> grounding guard
                              `-- services/{posture,reports,sbom,remediation}
SQLite (dev/tests) / PostgreSQL (target, unverified) via Alembic migrations 0001-0004
```
Data flow for a scan: authorized analyst -> scope check -> job queued -> adapter subprocess -> normalized, redacted findings ->
fingerprint upsert (cross-scanner for SCA) -> posture snapshot -> priority queue (findings + asset graph + CVE intel).
Boundaries: scanned code is never imported or executed; the AI has fixed retrieval functions only (no SQL/shell) and cannot write;
tenant isolation is enforced in every query by `organization_id`.
Known gaps: the job queue is in-process (a Celery/Redis worker can replace `jobs.submit`); scanners are process-isolated, not container-isolated.
