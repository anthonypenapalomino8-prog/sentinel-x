import json
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter

_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "info", "unknown": "info"}


class GrypeAdapter(ScannerAdapter):
    """Dependency vulnerability matching. Needs its vulnerability DB (downloaded from anchore); UNVERIFIED in the dev sandbox where that host is blocked."""
    name = "grype"
    category = "sca"
    limit_address_space = False  # Go binary

    def command(self, target: Path) -> list[str]:
        return ["grype", "dir:.", "-o", "json"]

    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]:
        out = []
        for m in json.loads(stdout or "{}").get("matches", []):
            v, a = m["vulnerability"], m["artifact"]
            fixes = (v.get("fix") or {}).get("versions") or []
            loc = ((a.get("locations") or [{}])[0]).get("path", "")
            out.append(NormalizedFinding(
                scanner=self.name, category=self.category, rule_id=v["id"], title=f"{a['name']} {a['version']} is affected by {v['id']}",
                severity=_SEV.get(str(v.get("severity", "")).lower(), "info"), confidence="high", file_path=loc.lstrip("/") or None,
                package=a["name"], package_version=a["version"], cve_id=v["id"] if v["id"].startswith("CVE-") else None,
                fixed_version=fixes[0] if fixes else None,
                remediation=f"Upgrade {a['name']} to {fixes[0]}" if fixes else "No fixed version published",
                evidence={"type": a.get("type"), "fix_state": (v.get("fix") or {}).get("state")}))
        return out
