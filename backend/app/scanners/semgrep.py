import json
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter

RULES = Path(__file__).parent / "rules" / "sentinelx-python.yml"
_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


class SemgrepAdapter(ScannerAdapter):
    """Runs Semgrep with the bundled local ruleset only (offline, no metrics, no registry downloads)."""
    name = "semgrep"
    category = "sast"

    def applicable(self, target: Path) -> bool:
        return any(target.rglob("*.py"))

    def command(self, target: Path) -> list[str]:
        return ["semgrep", "scan", "--config", str(RULES), "--json", "--metrics", "off", "--disable-version-check", "--quiet", "."]

    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]:
        out = []
        for r in json.loads(stdout or "{}").get("results", []):
            meta = (r.get("extra") or {}).get("metadata") or {}
            out.append(NormalizedFinding(
                scanner=self.name, category=self.category, rule_id="sentinelx-" + r["check_id"].rsplit(".", 1)[-1],  # semgrep prefixes the config path
                title=r["extra"]["message"], severity=_SEV.get(r["extra"].get("severity"), "info"), confidence="medium",
                file_path=r["path"].lstrip("./"), line=r["start"]["line"], remediation=meta.get("fix"),
                evidence={"cwe": meta.get("cwe"), "ruleset": "sentinelx-local"}))  # code lines intentionally not stored
        return out
