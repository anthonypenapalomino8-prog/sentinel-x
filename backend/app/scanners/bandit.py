import json
import re
from pathlib import Path

from .base import NormalizedFinding, ScannerAdapter

# Tests whose code snippet may contain a literal secret: never store the snippet.
_SECRET_TESTS = {"B105", "B106", "B107"}
_QUOTED = re.compile(r"(['\"]).*?\1")
_SEV = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


class BanditAdapter(ScannerAdapter):
    name = "bandit"
    category = "sast"

    def applicable(self, target: Path) -> bool:
        return any(target.rglob("*.py"))

    def command(self, target: Path) -> list[str]:
        return ["bandit", "-r", ".", "-f", "json", "-q", "--exit-zero"]

    def parse(self, stdout: str, target: Path) -> list[NormalizedFinding]:
        data = json.loads(stdout or "{}")
        out: list[NormalizedFinding] = []
        for r in data.get("results", []):
            tid = r["test_id"]
            evidence = {"test_name": r.get("test_name"), "more_info": r.get("more_info"), "cwe": (r.get("issue_cwe") or {}).get("id")}
            title = r["issue_text"]
            if tid in _SECRET_TESTS:
                evidence["snippet"] = "[REDACTED: potential hardcoded secret]"
                title = _QUOTED.sub("[REDACTED]", title)  # Bandit echoes the literal value in issue_text
            else:
                evidence["snippet"] = (r.get("code") or "")[:500]
            out.append(NormalizedFinding(
                scanner=self.name, category=self.category, rule_id=tid, title=title,
                severity=_SEV.get(r["issue_severity"], "info"), confidence=_SEV.get(r["issue_confidence"], "low"),
                file_path=str(Path(r["filename"]).as_posix()).lstrip("./"), line=r.get("line_number"),
                remediation=r.get("more_info"), evidence=evidence,
            ))
        return out
