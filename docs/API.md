# API reference

Generated from the FastAPI OpenAPI schema (`/docs` serves the interactive version). Org routes require a Bearer token and membership; the minimum role is shown. Non-members receive `404`.

| Method | Path | Min. role | Summary |
|---|---|---|---|
| POST | `/auth/change-password` | authenticated | Change password |
| POST | `/auth/login` | public | Login |
| POST | `/auth/logout-all` | authenticated | Logout all |
| GET | `/auth/me` | authenticated | Me |
| POST | `/auth/mfa/disable` | authenticated | Mfa disable |
| POST | `/auth/mfa/enable` | authenticated | Mfa enable |
| POST | `/auth/mfa/setup` | authenticated | Mfa setup |
| POST | `/auth/register` | public | Register |
| GET | `/health` | public | Health |
| GET | `/health/ready` | public | Ready |
| POST | `/orgs/{org_id}/ai/ask` | analyst | Ai ask |
| POST | `/orgs/{org_id}/assets` | analyst | Create asset |
| GET | `/orgs/{org_id}/assets` | viewer | List assets |
| PATCH | `/orgs/{org_id}/assets/{asset_id}/project` | analyst | Assign project |
| POST | `/orgs/{org_id}/assets/{asset_id}/sbom` | analyst | Generate sbom |
| GET | `/orgs/{org_id}/assets/{asset_id}/sbom` | viewer | Latest sbom |
| POST | `/orgs/{org_id}/assets/{asset_id}/scan-jobs` | analyst | Queue scan |
| POST | `/orgs/{org_id}/assets/{asset_id}/scans` | analyst | Start scan |
| GET | `/orgs/{org_id}/audit` | admin | Audit log |
| GET | `/orgs/{org_id}/dashboard` | viewer | Dashboard |
| GET | `/orgs/{org_id}/findings` | authenticated | List findings |
| GET | `/orgs/{org_id}/findings/{finding_id}` | viewer | Finding detail |
| PATCH | `/orgs/{org_id}/findings/{finding_id}/assignment` | analyst | Set assignment |
| POST | `/orgs/{org_id}/findings/{finding_id}/attachments` | authenticated | Upload attachment |
| GET | `/orgs/{org_id}/findings/{finding_id}/attachments` | viewer | List attachments |
| GET | `/orgs/{org_id}/findings/{finding_id}/attachments/{attachment_id}` | viewer | Download attachment |
| POST | `/orgs/{org_id}/findings/{finding_id}/comments` | analyst | Comment |
| PATCH | `/orgs/{org_id}/findings/{finding_id}/status` | analyst | Set status |
| GET | `/orgs/{org_id}/graph` | viewer | Risk graph |
| GET | `/orgs/{org_id}/integrations` | viewer | Integrations |
| POST | `/orgs/{org_id}/intel/refresh` | admin | Refresh intel |
| GET | `/orgs/{org_id}/members` | admin | Members |
| POST | `/orgs/{org_id}/members` | admin | Add member |
| PATCH | `/orgs/{org_id}/members/{user_id}` | admin | Change role |
| GET | `/orgs/{org_id}/ops` | viewer | Operations |
| POST | `/orgs/{org_id}/projects` | analyst | Create project |
| GET | `/orgs/{org_id}/projects` | viewer | List projects |
| POST | `/orgs/{org_id}/relationships` | analyst | Create relationship |
| GET | `/orgs/{org_id}/reports/executive.pdf` | viewer | Report pdf |
| GET | `/orgs/{org_id}/reports/findings.csv` | viewer | Report csv |
| GET | `/orgs/{org_id}/risk/priorities` | authenticated | Priorities |
| GET | `/orgs/{org_id}/scan-jobs` | viewer | List jobs |
| GET | `/orgs/{org_id}/scan-jobs/{job_id}` | viewer | Get job |
| GET | `/orgs/{org_id}/scanner-executions` | viewer | Executions |
| POST | `/orgs/{org_id}/scopes` | admin | Register scope |
| GET | `/orgs/{org_id}/scopes` | viewer | List scopes |
| POST | `/orgs/{org_id}/scopes/{scope_id}/assess` | analyst | Assess scope |
| POST | `/orgs/{org_id}/scopes/{scope_id}/deactivate` | admin | Deactivate scope |
| GET | `/orgs/{org_id}/scopes/{scope_id}/history` | viewer | Scope history |
| GET | `/orgs/{org_id}/vulnerabilities` | viewer | List vulnerabilities |
| GET | `/orgs/{org_id}/vulnerabilities/{cve_id}` | viewer | Vulnerability detail |
