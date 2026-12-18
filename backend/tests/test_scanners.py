import json
from pathlib import Path

import pytest

from app.scanners.base import ScopeError, validate_scan_path
from app.scanners.bandit import BanditAdapter
from app.scanners.pip_audit import PipAuditAdapter
from conftest import REPO_ROOT, SAMPLE

REPO_TOOLS = REPO_ROOT / ".tools" / "bin"


def test_scope_rejects_outside_root():
    with pytest.raises(ScopeError):
        validate_scan_path("/etc")
    with pytest.raises(ScopeError):
        validate_scan_path(SAMPLE + "/../../..")


def test_bandit_parser_redacts_secret_snippet():
    raw = json.dumps({"results": [{"test_id": "B105", "test_name": "hardcoded_password_string", "issue_text": "Possible hardcoded password",
                                   "issue_severity": "LOW", "issue_confidence": "MEDIUM", "filename": "./app.py", "line_number": 3,
                                   "code": "PASSWORD = 'hunter2-secret'", "more_info": "https://bandit.readthedocs.io"}]})
    f = BanditAdapter().parse(raw, Path("."))[0]
    assert "hunter2" not in json.dumps(f.evidence) and "REDACTED" in f.evidence["snippet"]


def test_pip_audit_parser_extracts_cve_and_fix():
    raw = json.dumps({"dependencies": [{"name": "pyyaml", "version": "5.3", "vulns": [
        {"id": "PYSEC-2020-96", "aliases": ["CVE-2020-14343"], "fix_versions": ["5.4"], "description": "x"}]}]})
    f = PipAuditAdapter().parse(raw, Path("."))[0]
    assert f.cve_id == "CVE-2020-14343" and f.fixed_version == "5.4" and f.category == "sca"


def test_fingerprint_is_stable():
    raw = json.dumps({"dependencies": [{"name": "a", "version": "1", "vulns": [{"id": "X-1", "aliases": [], "fix_versions": []}]}]})
    a, b = PipAuditAdapter().parse(raw, Path("."))[0], PipAuditAdapter().parse(raw, Path("."))[0]
    assert a.fingerprint == b.fingerprint


def test_bandit_real_execution_on_sample():
    """Integration: runs the real Bandit binary against the intentionally vulnerable sample."""
    res = BanditAdapter().run(validate_scan_path(SAMPLE))
    assert res.status == "success", res.error
    rules = {f.rule_id for f in res.findings}
    assert {"B602", "B324"} <= rules
    assert all("demo-not-a-real-password" not in json.dumps(f.evidence) for f in res.findings)


def test_bandit_parser_redacts_secret_in_title():
    raw = json.dumps({"results": [{"test_id": "B105", "test_name": "x", "issue_text": "Possible hardcoded password: 'hunter2-secret'",
                                   "issue_severity": "LOW", "issue_confidence": "MEDIUM", "filename": "./a.py", "line_number": 1,
                                   "code": "x", "more_info": "u"}]})
    f = BanditAdapter().parse(raw, Path("."))[0]
    assert "hunter2" not in f.title and "REDACTED" in f.title


def test_failed_scan_is_never_reported_as_clean(tmp_path, monkeypatch):
    """A scanner that crashes must yield status=failed, not 'success with 0 findings'."""
    import subprocess

    from app.scanners import base

    monkeypatch.setattr(base, "run_command", lambda cmd, cwd, timeout=None, limit_address_space=True: subprocess.CompletedProcess(cmd, 2, "", "boom"))
    (tmp_path / "requirements.txt").write_text("x==1\n")
    res = PipAuditAdapter().run(tmp_path)
    assert res.status == "failed" and "boom" in res.error and res.findings == []


def test_pip_audit_real_execution_on_sample():
    """Integration: real pip-audit; requires network access to PyPI, skipped if unavailable."""
    res = PipAuditAdapter().run(validate_scan_path(SAMPLE))
    if res.status != "success":
        pytest.skip(f"network unavailable for pip-audit: {res.error}")
    assert len(res.findings) > 0 and any(f.cve_id for f in res.findings)


def test_semgrep_parser_strips_config_path_prefix_and_code():
    from app.scanners.semgrep import SemgrepAdapter
    raw = json.dumps({"results": [{"check_id": "home.x.rules.sentinelx.python.eval-usage", "path": "./a.py", "start": {"line": 3},
                                   "extra": {"message": "m", "severity": "ERROR", "lines": "SECRET=1", "metadata": {"cwe": "CWE-95", "fix": "f"}}}]})
    f = SemgrepAdapter().parse(raw, Path("."))[0]
    assert f.rule_id == "sentinelx-eval-usage" and f.severity == "high" and "SECRET" not in json.dumps(f.evidence)


def test_semgrep_real_execution_on_sample(monkeypatch):
    """Integration: real Semgrep with the bundled offline ruleset; skipped when semgrep is not installed."""
    import shutil

    from app.config import settings
    from app.scanners.semgrep import SemgrepAdapter
    tools = REPO_TOOLS if (REPO_TOOLS / "semgrep").exists() else None
    if tools:
        monkeypatch.setattr(settings, "tools_path", str(tools))
    elif not shutil.which("semgrep"):
        pytest.skip("semgrep not installed")
    res = SemgrepAdapter().run(validate_scan_path(SAMPLE))
    assert res.status == "success", res.error
    assert {"sentinelx-sql-string-format", "sentinelx-eval-usage"} <= {f.rule_id for f in res.findings}


def test_gitleaks_parser_never_keeps_secret_material():
    from app.scanners.gitleaks import GitleaksAdapter
    raw = json.dumps([{"RuleID": "github-pat", "Description": "GitHub PAT", "File": "./c.py", "StartLine": 2,
                       "Secret": "ghp_REALLOOKINGSECRET", "Match": "TOKEN = ghp_REALLOOKINGSECRET", "Entropy": 4.9}])
    f = GitleaksAdapter().parse(raw, Path("."))[0]
    assert "REALLOOKING" not in json.dumps(f.__dict__) and f.category == "secret"
    assert GitleaksAdapter().parse("", Path(".")) == [] and GitleaksAdapter().parse("null", Path(".")) == []


def test_gitleaks_real_execution_on_sample(monkeypatch):
    """Integration: real Gitleaks binary; verifies detection AND that the fake token never reaches stored output."""
    import shutil

    from app.config import settings
    from app.scanners.gitleaks import GitleaksAdapter
    if (REPO_TOOLS / "gitleaks").exists():
        monkeypatch.setattr(settings, "tools_path", str(REPO_TOOLS))
    elif not shutil.which("gitleaks"):
        pytest.skip("gitleaks not installed")
    res = GitleaksAdapter().run(validate_scan_path(SAMPLE))
    assert res.status == "success", res.error
    assert res.findings, "expected the demo token to be detected"
    assert "x7Kq2LmN9vB4" not in json.dumps([f.__dict__ for f in res.findings])
