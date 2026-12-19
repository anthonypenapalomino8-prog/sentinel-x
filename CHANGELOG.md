# Changelog
## 0.5.0
- JavaScript/TypeScript: `npm audit` adapter (real runs), Semgrep JS/TS ruleset, scanner-reported CVSS used by the score.
- Projects, evidence attachments (content sniffing, size/count limits), findings pagination and filters, dedicated code/dependency/infrastructure views.
- TOTP two-step verification with replay protection and recovery codes; session hardening already in 0.4.0.
- Verified on PostgreSQL 16 (migrations 0001-0007 and the full suite). Removed the unused `remediation_tasks` table.
- Frontend upgraded to Next.js 16 / React 19 / @xyflow/react 12 after `npm audit` found critical advisories in Next 14 (now 0 vulnerabilities); web security headers; Vitest.
- CI: PostgreSQL job, frontend tests and audit, full-history secret scan. ADRs 0001-0007.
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
