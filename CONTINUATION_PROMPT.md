Continue building SENTINEL X (v0.5.0). Read PROJECT_STATUS.md, NEXT_STEPS.md, DEVELOPMENT_LOG.md, ARCHITECTURE.md and docs/. Run `git status` and `git log`.
Setup: `python3 -m venv .venv && . .venv/bin/activate && pip install -r backend/requirements.txt -r backend/requirements-dev.txt bandit==1.9.4 pip-audit==2.10.1`;
`python3 -m venv .tools && .tools/bin/pip install semgrep==1.190.0 checkov==3.2.334`; put gitleaks 8.30.1, trivy 0.77.0 and grype 0.124.0 binaries in `.tools/bin`;
`python samples/prepare.py`; `cd backend && python -m pytest -q` (expected 136 passed); `cd frontend && npm ci && npm run typecheck && npm run build`.
Resume at NEXT_STEPS item 1. Preserve existing work, keep honest verified/unverified labels, never claim an integration works without executing it,
never commit secrets or token-shaped strings, update the handoff files after each step.
