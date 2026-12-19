import json
import shutil
from pathlib import Path

import pytest

from app.scanners.base import validate_scan_path
from app.scanners.npm_audit import NpmAuditAdapter
from app.scanners.semgrep import SemgrepAdapter
from conftest import REPO_ROOT, make_org

NODE = str(REPO_ROOT / "samples" / "vulnerable-node")

AUDIT = {"vulnerabilities": {
    "qs": {"name": "qs", "severity": "high", "isDirect": False, "fixAvailable": {"name": "express", "version": "4.22.3", "isSemVerMajor": False},
           "via": [{"source": 1, "name": "qs", "title": "Prototype Pollution", "url": "https://github.com/advisories/GHSA-hrpp-h998-j3pp", "severity": "high", "range": "<6.7.3", "cwe": ["CWE-1321"], "cvss": {"score": 7.5, "vectorString": "CVSS:3.1/AV:N"}}]},
    "express": {"name": "express", "severity": "high", "isDirect": True, "fixAvailable": {"name": "express", "version": "4.22.3"}, "via": ["qs", {"source": 2, "name": "express", "title": "Open redirect", "url": "https://github.com/advisories/GHSA-rv95-896h-c2vc", "severity": "moderate", "range": "<4.19.2", "cvss": {"score": 6.1}}]}}}


def _lock(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"": {}, "node_modules/qs": {"version": "6.7.0"}, "node_modules/express": {"version": "4.17.1"}}}))
    return tmp_path


def test_npm_audit_parser_maps_advisories_versions_and_fixes(tmp_path):
    fs = NpmAuditAdapter().parse(json.dumps(AUDIT), _lock(tmp_path))
    assert len(fs) == 2  # the string "qs" via entry is a chain pointer, not a finding
    qs = next(f for f in fs if f.package == "qs")
    assert qs.rule_id == "GHSA-HRPP-H998-J3PP" and qs.package_version == "6.7.0" and qs.fixed_version is None
    assert "Upgrade express to 4.22.3, which resolves the vulnerable qs" in qs.remediation and qs.evidence["cvss"] == 7.5
    ex = next(f for f in fs if f.package == "express")
    assert ex.severity == "medium" and ex.fixed_version == "4.22.3" and ex.evidence["direct_dependency"] is True


def test_npm_audit_registry_error_is_failure_not_clean(tmp_path):
    raw = json.dumps({"error": {"code": "ENOTFOUND", "summary": "request to registry failed"}})
    with pytest.raises(RuntimeError, match="ENOTFOUND"):
        NpmAuditAdapter().parse(raw, _lock(tmp_path))


def test_npm_audit_skips_without_lockfile(tmp_path):
    assert NpmAuditAdapter().run(tmp_path).status == "skipped"


def test_npm_audit_real_execution(tools):
    """Integration: real `npm audit` against the intentionally vulnerable lockfile (needs registry access)."""
    if not shutil.which("npm"):
        pytest.skip("npm not installed")
    res = NpmAuditAdapter().run(validate_scan_path(NODE))
    if res.status != "success":
        pytest.skip(f"registry unavailable: {res.error}")
    pkgs = {f.package for f in res.findings}
    assert {"lodash", "express", "qs"} <= pkgs and all(f.evidence["cvss"] for f in res.findings)
    assert all(f.rule_id.startswith("GHSA-") for f in res.findings)


def test_semgrep_js_real_execution(tools):
    if not (tools / "semgrep").exists() and not shutil.which("semgrep"):
        pytest.skip("semgrep not installed")
    res = SemgrepAdapter().run(validate_scan_path(NODE))
    assert res.status == "success", res.error
    assert {"sentinelx-eval-usage", "sentinelx-command-injection", "sentinelx-innerhtml-assignment"} <= {f.rule_id for f in res.findings}


def test_scanner_reported_cvss_feeds_the_score_with_its_source(client, tmp_path):
    from app.db import SessionLocal
    from app.models import Finding
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "web", "kind": "application"}, headers=h).json()
    with SessionLocal() as db:
        db.add(Finding(organization_id=org, asset_id=a["id"], fingerprint="n1", scanner="npm-audit", category="sca", rule_id="GHSA-X", title="t", severity="high",
                       package="p", package_version="1", evidence={"cvss": 9.1, "cvss_source": "npm-audit advisory"}))
        db.commit()
    top = client.get(f"/orgs/{org}/risk/priorities", headers=h).json()[0]
    assert any("CVSS base 9.1" in r for r in top["reasons"]) and top["intel_sources"]["cvss"] == "npm-audit advisory"
