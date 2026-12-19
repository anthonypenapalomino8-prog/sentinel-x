# DEVELOPMENT LOG
- Env: Ubuntu 24.04, Python 3.12.3, Node 22, 1 CPU, no Docker/Postgres/Redis/browser; PyPI, npm, github.com reachable; NVD/EPSS/KEV/ghcr/anchore blocked.
- Tests: `cd backend && python -m pytest -q` => 96 passed (~2.5 min, Semgrep dominates). Frontend: `npx tsc --noEmit` clean, `next build` 17 static pages.
- Tools in `.tools/`: semgrep 1.190.0, checkov 3.2.334 (pip venv), gitleaks 8.30.1, trivy 0.77.0, grype 0.124.0 (binaries). Not committed.
- Lessons: isolate heavy scanners (dependency conflicts); Go binaries need RLIMIT_AS disabled; `pkill -f` can kill the invoking shell;
  real data finds bugs fixtures miss; never commit token-shaped strings (GitHub push protection) - generate at runtime.
- v0.5.0: PostgreSQL 16 installed from the Ubuntu archive and used for migrations + full suite. npm audit on our own frontend found critical Next 14 advisories -> upgraded to Next 16 / React 19.
