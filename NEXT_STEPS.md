# NEXT STEPS (priority order)
1. Push to GitHub; confirm CI passes (backend + frontend). Run Playwright E2E locally and fix selectors.
2. Verify Docker/Compose (API and web images). PostgreSQL is already verified.
3. On a networked machine: verify Grype and Trivy vulnerability scans, live NVD/EPSS/KEV; add recorded real fixtures.
4. Replace the thread-pool queue with Celery + Redis (same `submit/run_job` contract).
5. IaC cross-scanner correlation (map Checkov/Trivy rule ids to a shared catalogue); fix-verification across all detectors.
6. Container image scanning (Trivy/Grype on images), dependency tree view, SPDX export, MFA/password reset, ZAP baseline behind the scope system.
8. Nonce-based CSP (remove `unsafe-inline` for scripts), Recharts v3 migration, OSV client for polyglot SCA, container image scanning.
