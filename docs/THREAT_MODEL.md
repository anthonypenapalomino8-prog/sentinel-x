# Threat model (STRIDE summary)

| Threat | Asset | Mitigation (implemented) | Residual risk |
|---|---|---|---|
| Spoofing | User sessions | bcrypt, JWT expiry + required claims, login rate limit, per-user token versioning (password change / sign-out-everywhere revokes all tokens), refusal to start in production with a weak secret | No MFA, no password reset by email |
| Tampering | Findings, history | RBAC, immutable `finding_events`, audit log | Audit rows are not cryptographically chained |
| Repudiation | Remediation decisions | Actor + timestamp on every status/assignment, justification + admin for risk acceptance | - |
| Information disclosure | Cross-tenant data | `organization_id` on every query, 404 for non-members, tested | Single shared DB schema |
| Information disclosure | Detected secrets | Redaction in adapters, never stored | New scanners must be reviewed for the same |
| Denial of service | API / scanners | Timeouts, rlimits, scan path scope | Scans are synchronous; no queue yet |
| Elevation / RCE | Scanner host | No shell, scrubbed env, no import/exec of scanned code | Not container-isolated: **do not scan untrusted repos in production yet** |
| Prompt injection | AI analyst | Fixed retrieval functions, no SQL/shell, grounding guard, no write actions | Free text from findings is passed to the model as data |
| CSV injection | Exports | `safe_cell` neutralizes leading `= + - @` | - |
| SSRF | Intel clients | Only configured fixed URLs; no user-supplied URLs fetched | - |
| Unauthorized scanning | Third-party hosts | Domains need an admin attestation (statement + confirmation, audited); no scope = no assessment; scopes can be deactivated | An admin can attest falsely; the audit log is the deterrent |
| SSRF / internal network probing | Assessment engine | Private, loopback, link-local and reserved addresses refused unless the scope sets `allow_private`; DNS resolved once and only those addresses are used (anti-rebinding) | `allow_private` is a deliberate admin decision |
| Abuse of port checks | Third-party hosts | Closed allowlist of 11 ports (users can only choose a subset), 1.5 s timeouts, per-scope rate limit, no payloads or banner grabbing | - |
| Information disclosure | Error responses | Unhandled errors return only a correlation id; stack traces go to structured logs; client-supplied request ids are validated | Logs must be access-controlled by the operator |
