# Data model
Tenancy: `organizations` <- `memberships` -> `users` (role admin|analyst|viewer). Every tenant table has `organization_id` (indexed).
Core: `assets` (unique per org+name) and `asset_relationships` (directed; used for criticality propagation);
`scanner_executions` (tool, version, status, duration, before/after summary) -> `findings`
(unique `(organization_id, asset_id, fingerprint)`, lifecycle status, assignee, due date, `verified_at`);
`finding_events` (immutable history); `cve_intel` (global public data, per-field source + timestamp);
`sbom_documents` (CycloneDX 1.5 JSON); `posture_snapshots` (trend); `ai_investigations`; `audit_events`.
Migrations: `backend/migrations` (0001 baseline, 0002 posture/AI), drift-checked by `test_migrations.py`.
Not yet modelled: projects, repositories as separate entities, approvals table, reports table, containers/IaC resources.

## Added in 0.3.0
`scan_jobs` (async queue state), `authorized_scopes` (domain + attestation + who authorized), `surface_assessments` (results + exposure diff per run).
Migrations 0003 (scan jobs) and 0004 (attack surface). Surface findings are ordinary `findings` with scanner `sentinelx-surface`.
