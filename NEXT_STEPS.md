# NEXT STEPS (priority order)
1. Alembic baseline migration; verify on PostgreSQL.
2. CVE intel clients (NVD, OSV, KEV, EPSS) with recorded fixtures + `cve_intel` upsert.
3. Remediation workflow (statuses, assignment, comments, approvals, rescan comparison).
4. Semgrep and Gitleaks adapters (semgrep installable via pip; verify real execution).
5. CycloneDX SBOM from pip-audit/lockfiles.
6. Next.js frontend wired to the API (dashboard, assets, findings, priority queue).
7. Dockerfile/Compose, Celery jobs, PDF/CSV reports, AI analyst (demo mode first).
