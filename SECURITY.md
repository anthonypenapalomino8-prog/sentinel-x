# Security

## Implemented (tested)
bcrypt hashing, JWT auth, RBAC, per-organization isolation, login rate limit, input validation (Pydantic),
scan path scope validation, audit events, secret redaction in findings, security headers, no shell execution.

## Known limitations (be honest)
- Scanner isolation is process-level (rlimits, scrubbed env), **not** container/network isolation. Do not scan untrusted code in production yet.
- Rate limiter is in-memory (single process). JWT has no revocation. No MFA. Default JWT secret is for development only.
- Scans run synchronously in the API request; background workers are planned.

Report vulnerabilities privately via the repository's security advisories.
