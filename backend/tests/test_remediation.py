import pytest

from conftest import SAMPLE, make_org


@pytest.fixture
def setup(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "api", "kind": "application"}, headers=h).json()
    client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h)
    fid = client.get(f"/orgs/{org}/findings", headers=h).json()[0]["id"]
    return client, org, h, a, fid


def test_valid_lifecycle_and_history(setup):
    c, org, h, a, fid = setup
    for st in ("acknowledged", "in_progress", "remediated"):
        assert c.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": st}, headers=h).status_code == 200
    detail = c.get(f"/orgs/{org}/findings/{fid}", headers=h).json()
    assert [e["to"] for e in detail["history"]] == ["acknowledged", "in_progress", "remediated"]


def test_invalid_transition_rejected(setup):
    c, org, h, a, fid = setup
    r = c.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": "reopened"}, headers=h)
    assert r.status_code == 422


def test_accept_risk_needs_justification_and_admin(setup):
    c, org, h, a, fid = setup
    assert c.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": "accepted_risk"}, headers=h).status_code == 422
    ok = c.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": "accepted_risk", "comment": "Compensating control in WAF, reviewed Q4"}, headers=h)
    assert ok.status_code == 200
    q = c.get(f"/orgs/{org}/risk/priorities", headers=h).json()
    assert fid not in [x["finding_id"] for x in q]  # suppressed findings leave the queue


def test_assignee_must_be_org_member(setup):
    c, org, h, a, fid = setup
    _, _ = make_org(c, "b@beta.io", "Beta")
    r = c.patch(f"/orgs/{org}/findings/{fid}/assignment", json={"assignee_id": 2}, headers=h)
    assert r.status_code == 422
    me = c.patch(f"/orgs/{org}/findings/{fid}/assignment", json={"assignee_id": 1, "due_date": "2020-01-01T00:00:00Z"}, headers=h)
    assert me.status_code == 200
    assert c.get(f"/orgs/{org}/findings/{fid}", headers=h).json()["overdue"] is True


def test_cross_org_finding_access_denied(setup):
    c, org, h, a, fid = setup
    org_b, h_b = make_org(c, "b@beta.io", "Beta")
    assert c.get(f"/orgs/{org_b}/findings/{fid}", headers=h_b).status_code == 404
    assert c.patch(f"/orgs/{org_b}/findings/{fid}/status", json={"status": "acknowledged"}, headers=h_b).status_code == 404


def test_rescan_reopens_unfixed_remediation(setup):
    c, org, h, a, fid = setup
    c.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": "remediated"}, headers=h)
    r = c.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h).json()
    assert r[0]["summary"]["reopened"] == 1
    assert c.get(f"/orgs/{org}/findings/{fid}", headers=h).json()["finding"]["status"] == "reopened"


def test_rescan_verifies_real_fix(setup, tmp_path, monkeypatch):
    """Fix the code, rescan, and confirm the finding is marked verified."""
    import shutil

    from app.config import settings
    c, org, h, a, fid = setup
    work = tmp_path / "ws"
    shutil.copytree(SAMPLE, work)
    monkeypatch.setattr(settings, "scan_root", str(tmp_path))
    c.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": str(work), "scanners": ["bandit"]}, headers=h)  # same fingerprints (relative paths)
    target = next(f for f in c.get(f"/orgs/{org}/findings", headers=h).json() if f["rule_id"] == "B324")
    c.patch(f"/orgs/{org}/findings/{target['id']}/status", json={"status": "remediated"}, headers=h)
    code = (work / "app.py").read_text().replace("hashlib.md5(data)", "hashlib.sha256(data)")
    (work / "app.py").write_text(code)
    r = c.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": str(work), "scanners": ["bandit"]}, headers=h).json()
    assert r[0]["summary"]["fix_verified"] >= 1
    assert c.get(f"/orgs/{org}/findings/{target['id']}", headers=h).json()["finding"]["verified_at"] is not None


def test_duplicate_findings_within_one_scan_are_deduplicated(client, monkeypatch):
    """Regression: real pip-audit output contained the same finding twice, violating the unique constraint."""
    from app.scanners import registry
    from app.scanners.base import NormalizedFinding, ScanResult, ScannerAdapter

    class Dup(ScannerAdapter):
        name, category = "dup", "sca"
        def command(self, t): return []
        def parse(self, s, t): return []
        def run(self, target):
            f = NormalizedFinding(scanner="dup", category="sca", rule_id="X-1", title="t", severity="low", package="p", package_version="1")
            return ScanResult("dup", "1", "success", 1, [f, f])

    monkeypatch.setitem(registry.ADAPTERS, "dup", Dup())
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    r = client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": ["dup"]}, headers=h)
    assert r.status_code == 201 and len(client.get(f"/orgs/{org}/findings", headers=h).json()) == 1


def _two_tool_setup(client, monkeypatch, detectors):
    """Fake scanners tool-a/tool-b whose current output can be switched between scans."""
    from app.scanners import registry
    from app.scanners.base import NormalizedFinding, ScanResult, ScannerAdapter
    state = {"a": True, "b": True}

    def make(name, key):
        class T(ScannerAdapter):
            category = "sca"
            def command(self, t): return []
            def parse(self, s, t): return []
            def run(self, target):
                fs = [NormalizedFinding(scanner=name, category="sca", rule_id="X", title="t", severity="medium", cve_id="CVE-2099-0007", package="p", package_version="1")] if state[key] else []
                return ScanResult(name, "1", "success", 1, fs)
        T.name = name
        return T()
    monkeypatch.setitem(registry.ADAPTERS, "tool-a", make("tool-a", "a"))
    monkeypatch.setitem(registry.ADAPTERS, "tool-b", make("tool-b", "b"))
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    scan = lambda names: client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": names}, headers=h).json()  # noqa: E731
    scan(["tool-a", "tool-b"])
    fid = client.get(f"/orgs/{org}/findings", headers=h).json()[0]["id"]
    client.patch(f"/orgs/{org}/findings/{fid}/status", json={"status": "remediated"}, headers=h)
    return client, org, h, fid, state, scan


def test_fix_not_verified_while_another_scanner_still_reports(client, monkeypatch):
    c, org, h, fid, state, scan = _two_tool_setup(client, monkeypatch, None)
    state["a"] = False  # tool-a goes quiet, tool-b still sees the vulnerability
    r = scan(["tool-a"])
    assert r[0]["summary"]["pending_other_detectors"] == 1 and r[0]["summary"]["fix_verified"] == 0
    f = c.get(f"/orgs/{org}/findings/{fid}", headers=h).json()
    assert f["finding"]["verified_at"] is None and "verification pending" in f["history"][-1]["comment"]
    state["b"] = False  # now tool-b also stops reporting it
    r = scan(["tool-b"])
    assert r[0]["summary"]["fix_verified"] == 1
    assert c.get(f"/orgs/{org}/findings/{fid}", headers=h).json()["finding"]["verified_at"] is not None


def test_any_detector_seeing_a_remediated_finding_reopens_it(client, monkeypatch):
    c, org, h, fid, state, scan = _two_tool_setup(client, monkeypatch, None)
    state["a"] = False
    scan(["tool-a"])
    r = scan(["tool-b"])  # tool-b still sees it
    assert r[0]["summary"]["reopened"] == 1
    assert c.get(f"/orgs/{org}/findings/{fid}", headers=h).json()["finding"]["status"] == "reopened"
