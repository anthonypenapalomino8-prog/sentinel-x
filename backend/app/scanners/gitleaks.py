import json
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter


class GitleaksAdapter(ScannerAdapter):
    """Secret detection. Gitleaks runs with --redact and the Secret/Match fields are never read or stored."""
    name = "gitleaks"
    category = "secret"
    limit_address_space = False

    def command(self, target: Path) -> list[str]:
        return ["gitleaks", "dir", ".", "--report-format", "json", "--report-path", "-", "--redact=100",
                "--no-banner", "--log-level", "error", "--exit-code", "0"]

    def version(self) -> str | None:
        return super().version()

    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]:
        out = []
        for r in json.loads(stdout or "[]") or []:
            out.append(NormalizedFinding(
                scanner=self.name, category=self.category, rule_id=r["RuleID"], title=f"Potential secret detected: {r.get('Description') or r['RuleID']}",
                severity="high", confidence="medium", file_path=r["File"].lstrip("./"), line=r.get("StartLine"),
                remediation="Revoke and rotate the credential, remove it from the repository history, and load it from a secret manager.",
                evidence={"rule": r["RuleID"], "entropy": r.get("Entropy"), "value": "[REDACTED]"}))
        return out
