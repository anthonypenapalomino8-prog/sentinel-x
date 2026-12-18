Continue building SENTINEL X in this repository (v0.2.0). Read PROJECT_STATUS.md, NEXT_STEPS.md, DEVELOPMENT_LOG.md, ARCHITECTURE.md and docs/.
Run `git status`/`git log`. Set up: `python3 -m venv .venv && . .venv/bin/activate && pip install -r backend/requirements.txt bandit==1.9.4 pip-audit==2.10.1`;
`python3 -m venv .tools && .tools/bin/pip install semgrep==1.190.0` and place the gitleaks 8.30.1 binary in `.tools/bin`;
`cd backend && python -m pytest -q` (expected 66 passed); `cd frontend && npm ci && npm run typecheck && npm run build`.
Resume at NEXT_STEPS item 1. Preserve existing work, keep honest verified/unverified labels, never claim an integration works without executing it,
never commit secrets, update the handoff files after each step.
