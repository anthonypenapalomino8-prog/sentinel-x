import json
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter

# pip-audit gives no severity; severity is refined later by CVSS/EPSS/KEV intelligence. Default is explicit, not invented.
DEFAULT_SEVERITY = "medium"


class PipAuditAdapter(ScannerAdapter):
    name = "pip-audit"
    category = "sca"
    ok_returncodes = (0, 1)  # pip-audit exits 1 when vulnerabilities are found

    def applicable(self, target: Path) -> bool:
        return (target / "requirements.txt").is_file()

    def command(self, target: Path) -> list[str]:
        return ["pip-audit", "-r", "requirements.txt", "--no-deps", "--disable-pip", "-f", "json", "--progress-spinner", "off"]

    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]:
        data = json.loads(stdout or "{}")
        out: list[NormalizedFinding] = []
        for dep in data.get("dependencies", []):
            for v in dep.get("vulns", []):
                ids = [v["id"], *v.get("aliases", [])]
                cve = next((i for i in ids if i.startswith("CVE-")), None)
                fixes = v.get("fix_versions") or []
                out.append(NormalizedFinding(
                    scanner=self.name, category=self.category, rule_id=v["id"],
                    title=f"{dep['name']} {dep['version']} is affected by {v['id']}",
                    severity=DEFAULT_SEVERITY, confidence="high", file_path="requirements.txt",
                    package=dep["name"], package_version=dep["version"], cve_id=cve,
                    fixed_version=fixes[0] if fixes else None,
                    remediation=f"Upgrade {dep['name']} to {', '.join(fixes)}" if fixes else "No fixed version published; consider mitigation or replacement",
                    evidence={"advisory_ids": ids, "description": (v.get("description") or "")[:600]},
                ))
        return out
