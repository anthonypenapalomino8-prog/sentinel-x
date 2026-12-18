# Scanner integrations

| Scanner | Category | Status | Notes |
|---|---|---|---|
| Bandit 1.9.4 | SAST (Python) | **Verified** (real run) | Secret literals redacted from snippet and title |
| pip-audit 2.10.1 | SCA | **Verified** (real run, needs PyPI) | No tool severity; defaults to `medium` until CVSS intel arrives |
| Semgrep 1.190.0 | SAST | **Verified** (real run) | Bundled offline ruleset (4 rules), `--metrics off`; ~20-90 s on 1 CPU |
| Gitleaks 8.30.1 | Secrets | **Verified** (real run) | `--redact=100`; Secret/Match never read |
| Checkov 3.2.334 | IaC | **Verified** (real run: 37 findings on the sample) | Dockerfile/Kubernetes/Terraform; no native severity offline -> `medium` (stated in evidence) |
| Trivy 0.77.0 (`config`) | IaC | **Verified** (real run: 38 findings) | Embedded checks, offline. `fs`/image vulnerability mode: parser tested on fixtures only |
| Grype 0.124.0 | SCA | **Parser verified; scan UNVERIFIED** | Needs its DB from grype.anchore.io (blocked in the dev sandbox). The real run fails visibly, never "clean" |
| OWASP ZAP baseline | Web | Not implemented | Attack-surface module covers DNS/TCP/TLS only |

Adapter contract: `command()`, `parse()`, `ok_returncodes`, `limit_address_space`. A non-allowed exit code is a **failed** scan,
and a scanner with no matching files is **skipped**; neither can ever verify a fix.
Cross-scanner deduplication: SCA findings are identified by CVE id + package + version, so pip-audit and Grype/Trivy reporting
the same CVE become one finding (`evidence.also_detected_by`). IaC findings are NOT merged across Checkov and Trivy yet (different
rule catalogues), so the same misconfiguration can appear twice.
Install heavy tools in an isolated environment (`SENTINEL_TOOLS_PATH`): installing Semgrep next to FastAPI broke the Starlette pin.
