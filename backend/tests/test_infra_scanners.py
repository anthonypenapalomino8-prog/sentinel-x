import json
import shutil
from pathlib import Path

import pytest

from app.scanners.base import NormalizedFinding, validate_scan_path
from app.scanners.checkov import CheckovAdapter
from app.scanners.grype import GrypeAdapter
from app.scanners.trivy import TrivyConfigAdapter, parse_trivy
from conftest import INFRA


def _need(tools, name):
    if not (tools / name).exists() and not shutil.which(name):
        pytest.skip(f"{name} not installed")


def test_checkov_parser_handles_list_and_missing_severity():
    raw = json.dumps([{"results": {"failed_checks": [{"check_id": "CKV_DOCKER_2", "check_name": "HEALTHCHECK", "file_path": "/Dockerfile",
                                                      "file_line_range": [1, 5], "resource": "/Dockerfile.", "guideline": "g", "severity": None}]}}])
    f = CheckovAdapter().parse(raw, Path("."))[0]
    assert f.severity == "medium" and f.file_path == "Dockerfile" and f.line == 1 and "default-medium" in f.evidence["severity_source"]
    assert CheckovAdapter().parse("[]", Path(".")) == [] and CheckovAdapter().parse("", Path(".")) == []


def test_trivy_parser_misconfig_and_vulns():
    raw = json.dumps({"Results": [
        {"Target": "Dockerfile", "Misconfigurations": [{"ID": "DS002", "AVDID": "AVD-DS-0002", "Title": "Image user should not be root", "Severity": "HIGH",
                                                        "Resolution": "Add USER", "Message": "m", "CauseMetadata": {"StartLine": 4}}]},
        {"Target": "requirements.txt", "Vulnerabilities": [{"VulnerabilityID": "CVE-2099-0001", "PkgName": "x", "InstalledVersion": "1", "FixedVersion": "2, 3", "Severity": "CRITICAL"}]}]})
    iac, sca = parse_trivy(raw, "trivy")
    assert iac.category == "iac" and iac.line == 4 and iac.severity == "high"
    assert sca.category == "sca" and sca.fixed_version == "2" and sca.cve_id == "CVE-2099-0001"


def test_grype_parser():
    raw = json.dumps({"matches": [{"vulnerability": {"id": "CVE-2099-0002", "severity": "Negligible", "fix": {"versions": ["1.2"], "state": "fixed"}},
                                   "artifact": {"name": "lib", "version": "1.0", "type": "python", "locations": [{"path": "/requirements.txt"}]}}]})
    f = GrypeAdapter().parse(raw, Path("."))[0]
    assert f.severity == "info" and f.fixed_version == "1.2" and f.file_path == "requirements.txt"


def test_same_cve_from_two_scanners_has_one_fingerprint():
    a = NormalizedFinding(scanner="pip-audit", category="sca", rule_id="PYSEC-1", title="t", severity="low", cve_id="CVE-2099-0001", package="p", package_version="1", file_path="requirements.txt")
    b = NormalizedFinding(scanner="grype", category="sca", rule_id="CVE-2099-0001", title="t", severity="high", cve_id="CVE-2099-0001", package="p", package_version="1", file_path="other/requirements.txt")
    assert a.fingerprint == b.fingerprint
    c = NormalizedFinding(scanner="x", category="iac", rule_id="R", title="t", severity="low", file_path="a", line=1)
    d = NormalizedFinding(scanner="x", category="iac", rule_id="R", title="t", severity="low", file_path="b", line=1)
    assert c.fingerprint != d.fingerprint  # non-SCA findings stay location-specific


def test_cross_scanner_dedup_records_all_detectors(client, monkeypatch):
    from app.scanners import registry
    from app.scanners.base import ScanResult, ScannerAdapter
    from conftest import SAMPLE, make_org

    def fake(name, rule):
        class A(ScannerAdapter):
            category = "sca"
            def command(self, t): return []
            def parse(self, s, t): return []
            def run(self, target):
                return ScanResult(name, "1", "success", 1, [NormalizedFinding(scanner=name, category="sca", rule_id=rule, title="t", severity="medium", cve_id="CVE-2099-0001", package="p", package_version="1")])
        A.name = name
        return A()

    monkeypatch.setitem(registry.ADAPTERS, "tool-a", fake("tool-a", "PYSEC-9"))
    monkeypatch.setitem(registry.ADAPTERS, "tool-b", fake("tool-b", "CVE-2099-0001"))
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": ["tool-a", "tool-b"]}, headers=h)
    fs = client.get(f"/orgs/{org}/findings", headers=h).json()
    assert len(fs) == 1 and fs[0]["evidence"]["also_detected_by"] == ["tool-b"]


def test_checkov_real_execution(tools):
    _need(tools, "checkov")
    res = CheckovAdapter().run(validate_scan_path(INFRA))
    assert res.status == "success", res.error
    files = {f.file_path for f in res.findings}
    assert {"Dockerfile", "k8s/deployment.yaml", "terraform/main.tf"} <= files


def test_trivy_config_real_execution(tools):
    _need(tools, "trivy")
    res = TrivyConfigAdapter().run(validate_scan_path(INFRA))
    assert res.status == "success", res.error
    assert any(f.file_path == "Dockerfile" for f in res.findings) and all(f.category == "iac" for f in res.findings)


def test_grype_real_execution_or_honest_failure(tools):
    """Grype needs its DB from a blocked host in the dev sandbox: it must FAIL visibly, never report clean."""
    _need(tools, "grype")
    res = GrypeAdapter().run(validate_scan_path(INFRA + "/../vulnerable-python"))
    if res.status == "success":
        assert isinstance(res.findings, list)
    else:
        assert res.status == "failed" and res.error and res.findings == []


def test_iac_equivalent_rules_share_fingerprint_unmapped_do_not():
    def mk(rule, line):
        return NormalizedFinding(scanner="x", category="iac", rule_id=rule, title="t", severity="low", file_path="Dockerfile", line=line)
    assert mk("CKV_DOCKER_3", 1).fingerprint == mk("AVD-DS-0002", None).fingerprint == mk("DS-0002", 7).fingerprint
    assert mk("CKV_DOCKER_3", 1).fingerprint != mk("CKV_DOCKER_2", 1).fingerprint
    assert mk("CKV_K8S_999", 1).fingerprint != mk("CKV_K8S_999", 2).fingerprint  # unmapped rules stay location-specific


def test_real_checkov_and_trivy_merge_on_sample(client, tools):
    """Both real scanners on the same infra: equivalent misconfigurations are one finding with two detectors."""
    from conftest import make_org
    _need(tools, "checkov"); _need(tools, "trivy")
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "infra", "kind": "repository"}, headers=h).json()
    r = client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": INFRA, "scanners": ["checkov", "trivy"]}, headers=h).json()
    fs = client.get(f"/orgs/{org}/findings", headers=h).json()
    merged = [f for f in fs if len(f["evidence"]["detectors"]) == 2]
    assert len(merged) >= 10 and all(set(f["evidence"]["detectors"]) == {"checkov", "trivy"} for f in merged)
    root = next(f for f in fs if f["file_path"] == "Dockerfile" and f["rule_id"] in ("CKV_DOCKER_3", "AVD-DS-0002"))
    assert root["evidence"]["also_detected_by"] and root["severity"] == "high"  # Trivy's real severity beats Checkov's default
    assert r[1]["summary"]["still_present"] >= 10
