import time

from app.scanners import registry
from app.scanners.base import NormalizedFinding, ScanResult, ScannerAdapter
from conftest import SAMPLE, make_org


def _wait(client, org, h, job_id, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        j = client.get(f"/orgs/{org}/scan-jobs/{job_id}", headers=h).json()
        if j["status"] in ("done", "failed"):
            return j
        time.sleep(0.1)
    raise AssertionError("job did not finish")


def _fast(monkeypatch, delay=0.0, boom=False):
    class Fast(ScannerAdapter):
        name, category = "fast", "sast"
        def command(self, t): return []
        def parse(self, s, t): return []
        def run(self, target):
            time.sleep(delay)
            if boom:
                raise RuntimeError("kaboom")
            return ScanResult("fast", "1", "success", 1, [NormalizedFinding(scanner="fast", category="sast", rule_id="R1", title="t", severity="low", file_path="a.py", line=1)])
    monkeypatch.setitem(registry.ADAPTERS, "fast", Fast())


def test_async_scan_lifecycle(client, monkeypatch):
    _fast(monkeypatch)
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    r = client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json={"path": SAMPLE, "scanners": ["fast"]}, headers=h)
    assert r.status_code == 202
    j = _wait(client, org, h, r.json()["job_id"])
    assert j["status"] == "done" and j["result"]["executions"][0]["scanner"] == "fast" and j["finished_at"]
    assert len(client.get(f"/orgs/{org}/findings", headers=h).json()) == 1
    assert "scan.run" in [e["action"] for e in client.get(f"/orgs/{org}/audit", headers=h).json()]


def test_job_scope_denied_immediately_and_unknown_scanner(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    assert client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json={"path": "/etc"}, headers=h).status_code == 403
    assert client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json={"path": SAMPLE, "scanners": ["nope"]}, headers=h).status_code == 422


def test_job_crash_marks_failed_not_stuck(client, monkeypatch):
    _fast(monkeypatch, boom=True)
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    jid = client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json={"path": SAMPLE, "scanners": ["fast"]}, headers=h).json()["job_id"]
    j = _wait(client, org, h, jid)
    assert j["status"] == "failed" or j["result"]["executions"][0]["status"] == "failed"


def test_queue_limit_returns_429(client, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "max_queued_jobs_per_org", 1)
    _fast(monkeypatch, delay=1.5)
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    body = {"path": SAMPLE, "scanners": ["fast"]}
    first = client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json=body, headers=h)
    second = client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json=body, headers=h)
    assert first.status_code == 202 and second.status_code == 429
    _wait(client, org, h, first.json()["job_id"])


def test_jobs_are_org_isolated(client, monkeypatch):
    _fast(monkeypatch)
    org, h = make_org(client, "a@acme.io", "Acme")
    org_b, h_b = make_org(client, "b@beta.io", "Beta")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    jid = client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json={"path": SAMPLE, "scanners": ["fast"]}, headers=h).json()["job_id"]
    _wait(client, org, h, jid)
    assert client.get(f"/orgs/{org_b}/scan-jobs/{jid}", headers=h_b).status_code == 404
    assert client.get(f"/orgs/{org_b}/scan-jobs", headers=h_b).json() == []


def test_recover_interrupted_jobs(client):
    from app.db import SessionLocal
    from app.models import ScanJob
    from app.services.jobs import recover_interrupted
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    with SessionLocal() as db:
        db.add(ScanJob(organization_id=org, asset_id=a["id"], user_id=1, path=SAMPLE, status="running"))
        db.commit()
    assert recover_interrupted() == 1
    assert client.get(f"/orgs/{org}/scan-jobs", headers=h).json()[0]["status"] == "failed"
