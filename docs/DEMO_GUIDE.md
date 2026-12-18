# Demo guide
```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -r backend/requirements.txt -r backend/requirements-dev.txt bandit==1.9.4 pip-audit==2.10.1
python3 -m venv .tools && .tools/bin/pip install semgrep==1.190.0   # plus gitleaks binary in .tools/bin
export SENTINEL_DATABASE_URL=sqlite:///./demo.db SENTINEL_SCAN_ROOT=$PWD/samples SENTINEL_TOOLS_PATH=$PWD/.tools/bin
python samples/prepare.py   # generates the fake-secret demo file (not committed, avoids GitHub push protection)
python scripts/seed_demo.py && cd backend && uvicorn app.main:app
```
Login `admin@northwind.demo` / `demo-password-123456` (fictional org, local demo only). Without internet the intel
refresh reports failures and scores simply omit EPSS/KEV bonuses; nothing is invented.
