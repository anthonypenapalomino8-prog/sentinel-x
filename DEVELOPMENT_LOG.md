# DEVELOPMENT LOG
- Env: Ubuntu 24.04, Python 3.12.3, Node 22, 1 CPU, no Docker/Postgres/Redis/browser; PyPI, npm and github.com reachable; NVD/EPSS/KEV blocked.
- Commits: foundation; remediation+intel+SBOM; Semgrep/Gitleaks/Alembic/dashboard/reports/AI; docs+ops; frontend; calibration+CI+E2E specs.
- Tests: `cd backend && python -m pytest -q` => 66 passed (incl. real Bandit, pip-audit, Semgrep, Gitleaks runs; ~2 min because of Semgrep).
- Frontend: `npx tsc --noEmit` clean; `next build` OK (12 static pages).
- Lessons: installing semgrep beside FastAPI broke the Starlette pin (use isolated .tools venv); `pkill -f` can kill the invoking shell.
