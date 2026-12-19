import json
import re
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter

_SEV = {"critical": "critical", "high": "high", "moderate": "medium", "low": "low", "info": "info"}
_ADVISORY = re.compile(r"(GHSA-[a-z0-9-]+)", re.I)


class NpmAuditAdapter(ScannerAdapter):
    """JavaScript/TypeScript dependency vulnerabilities from `npm audit` against package-lock.json (reads the lockfile only; nothing is installed or run)."""
    name = "npm-audit"
    category = "sca"
    ok_returncodes = (0, 1)  # exit 1 = vulnerabilities found
    limit_address_space = False  # Node reserves large virtual ranges

    def applicable(self, target: Path) -> bool:
        return (target / "package-lock.json").is_file() and (target / "package.json").is_file()

    def command(self, target: Path) -> list[str]:
        return ["npm", "audit", "--package-lock-only", "--json", "--no-fund", "--ignore-scripts"]

    def version(self) -> str | None:
        return super().version()

    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]:
        data = json.loads(stdout or "{}")
        if "error" in data:  # e.g. registry unreachable: must surface as a failed scan, not "0 vulnerabilities"
            err = data["error"]
            raise RuntimeError(f"npm audit error {err.get('code')}: {str(err.get('summary') or err.get('detail'))[:200]}")
        versions = {}
        lock = target / "package-lock.json"
        if lock.is_file():
            for key, meta in (json.loads(lock.read_text(encoding="utf-8", errors="replace")).get("packages") or {}).items():
                if key and meta.get("version"):
                    versions[key.rsplit("node_modules/", 1)[-1]] = meta["version"]
        out, seen = [], set()
        for pkg, v in (data.get("vulnerabilities") or {}).items():
            fix = v.get("fixAvailable")
            for via in v.get("via", []):
                if not isinstance(via, dict):  # a string is only a pointer to another vulnerable package in the chain
                    continue
                m = _ADVISORY.search(via.get("url") or "")
                adv = m.group(1).upper() if m else f"npm-{via.get('source')}"
                name = via.get("name", pkg)
                if (name, adv) in seen:
                    continue
                seen.add((name, adv))
                installed = versions.get(name)
                same_pkg_fix = fix.get("version") if isinstance(fix, dict) and fix.get("name") == name else None
                if isinstance(fix, dict) and fix.get("name") != name:
                    advice = f"Upgrade {fix['name']} to {fix['version']}, which resolves the vulnerable {name}"
                elif same_pkg_fix:
                    advice = f"Upgrade {name} to {same_pkg_fix}"
                else:
                    advice = "No automatic fix available; update or replace the dependency"
                cvss = (via.get("cvss") or {}).get("score")
                out.append(NormalizedFinding(
                    scanner=self.name, category=self.category, rule_id=adv, title=f"{name} {installed or ''} {via.get('title', 'is vulnerable')}".replace("  ", " ").strip(),
                    severity=_SEV.get(via.get("severity"), "medium"), confidence="high", file_path="package-lock.json", package=name,
                    package_version=installed, fixed_version=same_pkg_fix, remediation=advice,
                    evidence={"advisory_url": via.get("url"), "vulnerable_range": via.get("range"), "direct_dependency": v.get("isDirect"),
                              "cvss": float(cvss) if cvss else None, "cvss_source": "npm-audit advisory", "cvss_vector": (via.get("cvss") or {}).get("vectorString"),
                              "cwe": via.get("cwe")}))
        return out
