# Architecture (current)

Modular monolith: `backend/app` = `api/` (routers), `services/` (scanning, prioritization, rate limit),
`scanners/` (adapter framework: `ScannerAdapter` -> `NormalizedFinding`), `risk/` (pure scoring functions), `models.py`.
Flow: authenticated analyst -> scope validation -> adapter subprocess -> normalized, redacted findings ->
fingerprint dedup upsert -> priority queue built from findings + asset graph + optional CVE intel.
Database: SQLite in dev/tests, PostgreSQL targeted (not yet verified). Tenant tables carry `organization_id`.
`cve_intel` stores per-field sources; no vulnerability data is invented.
