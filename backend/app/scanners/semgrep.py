import json
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter

RULES_DIR = Path(__file__).parent / "rules"
RULESETS = (RULES_DIR / "sentinelx-python.yml", RULES_DIR / "sentinelx-js.yml")
_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


class SemgrepAdapter(ScannerAdapter):
    """Runs Semgrep with the bundled local ruleset only (Python + JavaScript/TypeScript; offline, no metrics, no registry downloads)."""
    name = "semgrep"
    category = "sast"

    def applicable(self, target: Path) -> bool:
        return any(p.suffix in (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs") for p in target.rglob("*") if p.is_file() and "node_modules" not in p.parts)

    def command(self, target: Path) -> list[str]:
        return ["semgrep", "scan", *[a for r in RULESETS for a in ("--config", str(r))], "--exclude", "node_modules", "--json", "--metrics", "off", "--disable-version-check", "--quiet", "."]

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
