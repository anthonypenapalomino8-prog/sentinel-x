import json
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter

IAC_SUFFIXES = {".tf", ".yaml", ".yml", ".json"}


class CheckovAdapter(ScannerAdapter):
    """IaC misconfiguration scanning (Dockerfile, Kubernetes, Terraform). Offline; no platform API key, so no native severity."""
    name = "checkov"
    category = "iac"
    ok_returncodes = (0, 1)  # exit 1 = failed checks exist

    def applicable(self, target: Path) -> bool:
        return any(p.name == "Dockerfile" or p.suffix in IAC_SUFFIXES for p in target.rglob("*") if p.is_file() and "node_modules" not in p.parts)

    def command(self, target: Path) -> list[str]:
        return ["checkov", "-d", ".", "-o", "json", "--quiet", "--compact", "--skip-download", "--framework", "dockerfile", "kubernetes", "terraform"]

    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]:
        data = json.loads(stdout or "[]")
        reports = data if isinstance(data, list) else [data]
        out = []
        for rep in reports:
            for c in (rep.get("results") or {}).get("failed_checks", []):
                rng = c.get("file_line_range") or [None]
                sev = (c.get("severity") or "").lower()
                out.append(NormalizedFinding(
                    scanner=self.name, category=self.category, rule_id=c["check_id"], title=f"{c['check_name']} ({c.get('resource', '')})",
                    severity=sev if sev in ("critical", "high", "medium", "low") else "medium", confidence="high",
                    file_path=(c.get("file_path") or "").lstrip("./"), line=rng[0],
                    remediation=c.get("guideline") or "See the check documentation.",
                    evidence={"resource": c.get("resource"), "severity_source": "checkov" if sev else "default-medium (Checkov provides none offline)"}))
        return out
