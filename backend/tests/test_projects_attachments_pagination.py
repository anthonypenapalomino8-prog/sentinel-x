import io

import pytest

from conftest import SAMPLE, make_org

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
PDF = b"%PDF-1.4\n%%EOF"


@pytest.fixture
def scanned(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "api", "kind": "application", "criticality": "high"}, headers=h).json()
    client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h)
    return client, org, h, a


# ---- pagination and filters
def test_findings_pagination_total_count_and_filters(scanned):
    c, org, h, a = scanned
    full = c.get(f"/orgs/{org}/findings", headers=h)
    total = int(full.headers["X-Total-Count"])
    assert total == len(full.json()) >= 3
    page = c.get(f"/orgs/{org}/findings?limit=2&offset=1", headers=h)
    assert [f["id"] for f in page.json()] == [f["id"] for f in full.json()][1:3] and page.headers["X-Total-Count"] == str(total)
    assert all(f["category"] == "sast" for f in c.get(f"/orgs/{org}/findings?category=sast,secret", headers=h).json())
    assert c.get(f"/orgs/{org}/findings?category=iac", headers=h).json() == []
    hit = c.get(f"/orgs/{org}/findings?q=yaml", headers=h).json()
    assert hit and all("yaml" in (f["title"] + (f["file_path"] or "")).lower() for f in hit)
    assert c.get(f"/orgs/{org}/findings?q=%25", headers=h).status_code == 200  # wildcard characters are neutralised
    assert c.get(f"/orgs/{org}/findings?limit=5000", headers=h).status_code == 422
    assert c.get(f"/orgs/{org}/findings?status=remediated", headers=h).json() == []


def test_priorities_limit(scanned):
    c, org, h, a = scanned
    assert len(c.get(f"/orgs/{org}/risk/priorities?limit=2", headers=h).json()) == 2


# ---- projects
def test_projects_group_assets_and_report_risk(scanned):
    c, org, h, a = scanned
    pid = c.post(f"/orgs/{org}/projects", json={"name": "Storefront", "description": "Customer facing"}, headers=h).json()["id"]
    assert c.post(f"/orgs/{org}/projects", json={"name": "Storefront"}, headers=h).status_code == 409
    assert c.patch(f"/orgs/{org}/assets/{a['id']}/project", json={"project_id": pid}, headers=h).status_code == 200
    data = c.get(f"/orgs/{org}/projects", headers=h).json()
    p = data["projects"][0]
    assert p["name"] == "Storefront" and p["open_findings"] > 0 and p["top_score"] and [x["name"] for x in p["assets"]] == ["api"]
    assert data["unassigned"]["assets"] == [] and data["unassigned"]["open_findings"] == 0


def test_project_isolation(scanned):
    c, org, h, a = scanned
    org_b, h_b = make_org(c, "b@beta.io", "Beta")
    pid = c.post(f"/orgs/{org}/projects", json={"name": "P"}, headers=h).json()["id"]
    b_asset = c.post(f"/orgs/{org_b}/assets", json={"name": "x", "kind": "application"}, headers=h_b).json()
    assert c.patch(f"/orgs/{org_b}/assets/{b_asset['id']}/project", json={"project_id": pid}, headers=h_b).status_code == 404  # foreign project
    assert c.post(f"/orgs/{org_b}/assets", json={"name": "y", "kind": "application", "project_id": pid}, headers=h_b).status_code == 404
    assert c.get(f"/orgs/{org_b}/projects", headers=h_b).json()["projects"] == []


# ---- attachments
def _fid(c, org, h):
    return c.get(f"/orgs/{org}/findings", headers=h).json()[0]["id"]


def _up(c, org, h, fid, name, data):
    return c.post(f"/orgs/{org}/findings/{fid}/attachments", files={"file": (name, io.BytesIO(data))}, headers=h)


def test_attachment_roundtrip_with_safe_headers_and_history(scanned):
    c, org, h, a = scanned
    fid = _fid(c, org, h)
    r = _up(c, org, h, fid, "../../etc/pass wd<script>.png", PNG)
    assert r.status_code == 201 and r.json()["content_type"] == "image/png" and "/" not in r.json()["filename"] and "<" not in r.json()["filename"]
    aid = r.json()["id"]
    dl = c.get(f"/orgs/{org}/findings/{fid}/attachments/{aid}", headers=h)
    assert dl.content == PNG and dl.headers["x-content-type-options"] == "nosniff" and dl.headers["content-disposition"].startswith("attachment")
    assert "sandbox" in dl.headers["content-security-policy"]
    assert len(c.get(f"/orgs/{org}/findings/{fid}/attachments", headers=h).json()) == 1
    assert any(e["kind"] == "attachment" for e in c.get(f"/orgs/{org}/findings/{fid}", headers=h).json()["history"])
    assert "attachment.upload" in [e["action"] for e in c.get(f"/orgs/{org}/audit", headers=h).json()]


def test_attachment_type_is_detected_from_bytes_not_client(scanned):
    c, org, h, a = scanned
    fid = _fid(c, org, h)
    assert _up(c, org, h, fid, "evidence.png", b"<html><script>alert(1)</script></html>").status_code == 415  # lies about type
    assert _up(c, org, h, fid, "x.svg", b"<svg onload=alert(1)/>").status_code == 415
    assert _up(c, org, h, fid, "x.png", b"MZ\x90\x00binary-exe").status_code == 415
    assert _up(c, org, h, fid, "x.txt", b"line\x00with null").status_code == 415
    assert _up(c, org, h, fid, "log.txt", "stack trace ñ\nok".encode()).json()["content_type"] == "text/plain"
    assert _up(c, org, h, fid, "r.pdf", PDF).json()["content_type"] == "application/pdf"
    assert _up(c, org, h, fid, "empty", b"").status_code == 422


def test_attachment_size_and_count_limits(scanned, monkeypatch):
    from app.config import settings
    c, org, h, a = scanned
    fid = _fid(c, org, h)
    monkeypatch.setattr(settings, "max_attachment_bytes", 100)
    assert _up(c, org, h, fid, "big.txt", b"a" * 101).status_code == 413
    monkeypatch.setattr(settings, "max_attachments_per_finding", 2)
    assert _up(c, org, h, fid, "1.txt", b"one").status_code == 201 and _up(c, org, h, fid, "2.txt", b"two").status_code == 201
    assert _up(c, org, h, fid, "3.txt", b"three").status_code == 422


def test_attachment_authorization_and_isolation(scanned):
    c, org, h, a = scanned
    fid = _fid(c, org, h)
    aid = _up(c, org, h, fid, "e.txt", b"evidence").json()["id"]
    org_b, h_b = make_org(c, "b@beta.io", "Beta")
    assert c.get(f"/orgs/{org}/findings/{fid}/attachments/{aid}", headers=h_b).status_code == 404  # not a member
    c.post(f"/orgs/{org}/members", json={"email": "b@beta.io", "role": "viewer"}, headers=h)
    assert c.get(f"/orgs/{org}/findings/{fid}/attachments/{aid}", headers=h_b).status_code == 200  # viewers can read
    assert _up(c, org, h_b, fid, "n.txt", b"nope").status_code == 403  # but cannot upload
    assert c.get(f"/orgs/{org}/findings/{fid}/attachments/9999", headers=h).status_code == 404


# ---- advisory ids in the vulnerability view
def test_vulnerability_view_includes_ghsa_only_findings(client):
    from app.db import SessionLocal
    from app.models import Finding
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "web", "kind": "application"}, headers=h).json()
    with SessionLocal() as db:
        db.add(Finding(organization_id=org, asset_id=a["id"], fingerprint="g1", scanner="npm-audit", category="sca", rule_id="GHSA-AAAA-BBBB-CCCC", title="t",
                       severity="high", package="lodash", package_version="4.17.15"))
        db.commit()
    rows = client.get(f"/orgs/{org}/vulnerabilities", headers=h).json()
    assert rows[0]["cve_id"] == "GHSA-AAAA-BBBB-CCCC" and rows[0]["intel_status"] == "not_fetched"
    assert client.get(f"/orgs/{org}/vulnerabilities/ghsa-aaaa-bbbb-cccc", headers=h).json()["affected"][0]["package"] == "lodash"
