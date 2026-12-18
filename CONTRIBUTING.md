# Contributing
Run `cd backend && python -m pytest -q` before every PR. New scanner adapters must: redact secrets, treat non-zero exit codes
explicitly, ship parser unit tests with fixtures **and** a real-execution test (skipped when the tool is absent).
Never claim an integration works unless a test executed it. No secrets in commits.
