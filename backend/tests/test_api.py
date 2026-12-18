import pytest

from conftest import SAMPLE, make_org


def test_register_login_and_bad_password(client):
    make_org(client, "a@acme.io", "Acme")
    r = client.post("/auth/login", json={"email": "a@acme.io", "password": "wrong-password-123"})
    assert r.status_code == 401


def test_weak_password_rejected(client):
    r = client.post("/auth/register", json={"email": "a@acme.io", "password": "short", "organization": "Acme"})
    assert r.status_code == 422


def test_unauthenticated_denied(client):
    assert client.get("/orgs/1/assets").status_code == 401


def test_login_rate_limited(client):
    make_org(client, "a@acme.io", "Acme")
    codes = [client.post("/auth/login", json={"email": "a@acme.io", "password": "nope-nope-nope"}).status_code for _ in range(12)]
    assert 429 in codes


def test_organization_isolation(client):
    org_a, h_a = make_org(client, "a@acme.io", "Acme")
    org_b, h_b = make_org(client, "b@beta.io", "Beta")
    r = client.post(f"/orgs/{org_a}/assets", json={"name": "api", "kind": "application"}, headers=h_a)
    assert r.status_code == 201
    assert client.get(f"/orgs/{org_a}/assets", headers=h_b).status_code == 404
    assert client.post(f"/orgs/{org_a}/assets", json={"name": "x", "kind": "application"}, headers=h_b).status_code == 404
    assert client.get(f"/orgs/{org_b}/assets", headers=h_b).json() == []


def test_scan_outside_scope_denied_and_audited(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "repo", "kind": "repository"}, headers=h).json()
    r = client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": "/etc"}, headers=h)
    assert r.status_code == 403
    actions = [e["action"] for e in client.get(f"/orgs/{org}/audit", headers=h).json()]
    assert "scan.denied_scope" in actions


def test_domain_assets_cannot_run_source_scans(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "example.com", "kind": "domain"}, headers=h).json()
    assert client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE}, headers=h).status_code == 422


def test_end_to_end_scan_dedup_and_prioritization(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    repo = client.post(f"/orgs/{org}/assets", json={"name": "shop-api", "kind": "application", "criticality": "low"}, headers=h).json()
    svc = client.post(f"/orgs/{org}/assets", json={"name": "payments", "kind": "infrastructure", "criticality": "critical", "internet_exposed": True}, headers=h).json()
    assert client.post(f"/orgs/{org}/relationships", json={"source_id": repo["id"], "target_id": svc["id"], "relation": "supports"}, headers=h).status_code == 201

    r = client.post(f"/orgs/{org}/assets/{repo['id']}/scans", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h)
    assert r.status_code == 201 and r.json()[0]["status"] == "success"
    n1 = len(client.get(f"/orgs/{org}/findings", headers=h).json())
    assert n1 >= 3
    client.post(f"/orgs/{org}/assets/{repo['id']}/scans", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h)
    assert len(client.get(f"/orgs/{org}/findings", headers=h).json()) == n1  # deduplicated

    queue = client.get(f"/orgs/{org}/risk/priorities", headers=h).json()
    assert queue[0]["rank"] == 1 and queue[0]["score"] >= queue[-1]["score"]
    top = queue[0]
    assert top["effective_criticality"] == "critical" and top["criticality_path"] == ["shop-api", "payments"]
    assert top["reasons"] and "not a CVSS" in top["notice"]
    assert "demo-not-a-real-password" not in str(client.get(f"/orgs/{org}/findings", headers=h).json())


def test_unknown_scanner_rejected(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    assert client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": ["rm -rf"]}, headers=h).status_code == 422


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_me_lists_only_own_memberships(client):
    org_a, h_a = make_org(client, "a@acme.io", "Acme")
    make_org(client, "b@beta.io", "Beta")
    me = client.get("/auth/me", headers=h_a).json()
    assert me["email"] == "a@acme.io" and me["organizations"] == [{"id": org_a, "name": "Acme", "role": "admin"}]
    assert client.get("/auth/me").status_code == 401
