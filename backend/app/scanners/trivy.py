import json
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter

_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "info"}


def parse_trivy(stdout: str, scanner: str) -> list[NormalizedFinding]:
    out = []
    for res in (json.loads(stdout or "{}").get("Results") or []):
        target = res.get("Target", "")
        for m in res.get("Misconfigurations") or []:
            cause = m.get("CauseMetadata") or {}
            out.append(NormalizedFinding(
                scanner=scanner, category="iac", rule_id=m.get("AVDID") or m["ID"], title=m["Title"], severity=_SEV.get(m.get("Severity"), "info"),
                confidence="high", file_path=target, line=cause.get("StartLine") or None,
                remediation=m.get("Resolution"), evidence={"message": (m.get("Message") or "")[:300], "check_id": m["ID"]}))
        for v in res.get("Vulnerabilities") or []:
            fixed = (v.get("FixedVersion") or "").split(",")[0].strip() or None
            vid = v["VulnerabilityID"]
            out.append(NormalizedFinding(
                scanner=scanner, category="sca", rule_id=vid, title=f"{v['PkgName']} {v['InstalledVersion']} is affected by {vid}",
                severity=_SEV.get(v.get("Severity"), "info"), confidence="high", file_path=target, package=v["PkgName"],
                package_version=v["InstalledVersion"], cve_id=vid if vid.startswith("CVE-") else None, fixed_version=fixed,
                remediation=f"Upgrade {v['PkgName']} to {fixed}" if fixed else "No fixed version published",
                evidence={"title": (v.get("Title") or "")[:300]}))
    return out


class TrivyConfigAdapter(ScannerAdapter):
    """Trivy IaC misconfiguration scan using its embedded checks (works offline)."""
    name = "trivy"
    category = "iac"

    def applicable(self, target: Path) -> bool:
        return any(p.name in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml") or p.suffix in (".tf", ".yaml", ".yml") for p in target.rglob("*") if p.is_file())

    def command(self, target: Path) -> list[str]:
        return ["trivy", "config", ".", "--format", "json", "--quiet", "--skip-check-update", "--disable-telemetry"]

    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]:
        return parse_trivy(stdout, self.name)
