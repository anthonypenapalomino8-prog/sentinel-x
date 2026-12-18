# Changelog
## 0.4.0
- Fix verification now requires that NO detector still reports a finding; Checkov/Trivy equivalent IaC rules merge (evidence-derived catalogue).
- Session hardening: token versioning, change-password, sign-out-everywhere, production secret guard.
- Observability: JSON access/error logs with request ids, safe 500s, `/health/ready`, per-organization `/ops` telemetry.
- Executive PDF covers all required sections; findings CSV includes closed findings and workflow columns.
- Fixed: failed intelligence refresh stored empty records counted as "intelligence available".
## 0.3.0
- Checkov, Trivy (config) and Grype adapters; cross-scanner deduplication for SCA; `skipped` scanner status.
- Asynchronous scan jobs with polling, queue limits and restart recovery.
- Authorized attack-surface module (scopes, DNS/TCP/TLS checks, exposure history, derived findings).
- Risk graph endpoint and page (React Flow), SBOM explorer, settings (members, integrations), landing page, API reference, MIT license.
## 0.2.0
- Remediation workflow (state machine, justification + admin approval, history, assignment, overdue), rescan verification.
- CVE intelligence (NVD/EPSS/KEV parsers + resilient refresh; live endpoints unverified), CycloneDX 1.5 SBOM.
- Semgrep (offline ruleset) and Gitleaks adapters; Alembic migrations; dashboard + trend; CSV/PDF reports; AI analyst (demo mode, grounding guard).
## 0.1.0
- Auth, RBAC, org isolation, assets, Bandit/pip-audit adapters, explainable risk scoring.
