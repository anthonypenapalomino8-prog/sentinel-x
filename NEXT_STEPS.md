# NEXT STEPS (priority order)
1. Run CI on GitHub; fix anything environment-specific. Run Playwright E2E locally and fix selectors.
2. Verify Docker/Compose and PostgreSQL (`psycopg[binary]`), run migrations on Postgres.
3. Async scans: Celery + Redis; scan status polling in UI (Semgrep takes up to ~90 s on 1 CPU).
4. Trivy, Grype, Checkov adapters (install binaries, verify real runs, add IaC samples).
5. Risk correlation graph page (React Flow) from asset relationships + findings.
6. Verify live NVD/EPSS/KEV on a networked machine; add recorded real fixtures.
7. Attack-surface module with explicit scope registration + authorization; dependency tree; SPDX; MFA; settings and landing pages.
