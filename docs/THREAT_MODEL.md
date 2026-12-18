# Threat model (STRIDE summary)

| Threat | Asset | Mitigation (implemented) | Residual risk |
|---|---|---|---|
| Spoofing | User sessions | bcrypt, JWT expiry, login rate limit | No MFA, no token revocation |
| Tampering | Findings, history | RBAC, immutable `finding_events`, audit log | Audit rows are not cryptographically chained |
| Repudiation | Remediation decisions | Actor + timestamp on every status/assignment, justification + admin for risk acceptance | - |
| Information disclosure | Cross-tenant data | `organization_id` on every query, 404 for non-members, tested | Single shared DB schema |
| Information disclosure | Detected secrets | Redaction in adapters, never stored | New scanners must be reviewed for the same |
| Denial of service | API / scanners | Timeouts, rlimits, scan path scope | Scans are synchronous; no queue yet |
| Elevation / RCE | Scanner host | No shell, scrubbed env, no import/exec of scanned code | Not container-isolated: **do not scan untrusted repos in production yet** |
| Prompt injection | AI analyst | Fixed retrieval functions, no SQL/shell, grounding guard, no write actions | Free text from findings is passed to the model as data |
| CSV injection | Exports | `safe_cell` neutralizes leading `= + - @` | - |
| SSRF | Intel clients | Only configured fixed URLs; no user-supplied URLs fetched | - |
