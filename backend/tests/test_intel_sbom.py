import json
from pathlib import Path

import httpx

from app.services import intel as intel_svc
from app.services.sbom import build_cyclonedx, parse_package_lock, parse_requirements
from conftest import SAMPLE, make_org

FIX = Path(__file__).parent / "fixtures"


def test_nvd_parser_prefers_newest_cvss_and_english():
    r = intel_svc.parse_nvd(json.loads((FIX / "nvd_synthetic.json").read_text()))
    assert r == {"cvss": 9.8, "description": "Synthetic test vulnerability."}
    assert intel_svc.parse_nvd({"vulnerabilities": []}) is None


def test_epss_and_kev_parsers_skip_malformed():
    assert intel_svc.parse_epss({"data": [{"cve": "cve-2099-0001", "epss": "0.5"}, {"cve": "x"}, {"epss": "1"}]}) == {"CVE-2099-0001": 0.5}
    assert intel_svc.parse_kev({"vulnerabilities": [{"cveID": "CVE-2099-0001"}, {}]}) == {"CVE-2099-0001"}


def _transport(fail=()):
    def handler(req: httpx.Request) -> httpx.Response:
        host = req.url.host
        if any(f in host for f in fail):
            return httpx.Response(503)
        if "nvd" in host:
            return httpx.Response(200, json=json.loads((FIX / "nvd_synthetic.json").read_text()))
        if "first.org" in host:
            return httpx.Response(200, json={"data": [{"cve": "CVE-2099-0001", "epss": "0.42"}]})
        return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2099-0001"}]})
    return httpx.MockTransport(handler)


def _seed_finding(client, org, h):
    """Create an SCA finding directly (synthetic CVE) via the DB, since the real feed is not deterministic."""
    from app.db import SessionLocal
    from app.models import Finding
    a = client.post(f"/orgs/{org}/assets", json={"name": "lib-app", "kind": "application"}, headers=h).json()
    with SessionLocal() as db:
        db.add(Finding(organization_id=org, asset_id=a["id"], fingerprint="f1", scanner="pip-audit", category="sca", rule_id="PYSEC-X",
                       title="demo", severity="medium", package="demo", package_version="1.0", cve_id="CVE-2099-0001", fixed_version="1.1"))
        db.commit()
    return a


def test_refresh_stores_sources_and_feeds_scoring(client, monkeypatch):
    org, h = make_org(client, "a@acme.io", "Acme")
    _seed_finding(client, org, h)
    monkeypatch.setattr(intel_svc, "get_intel_client", lambda: intel_svc.IntelClient(_transport(), sleep=lambda s: None))
    rep = client.post(f"/orgs/{org}/intel/refresh", headers=h).json()
    assert rep["sources"] == {"nvd": "ok", "epss": "ok", "kev": "ok"}
    v = client.get(f"/orgs/{org}/vulnerabilities/CVE-2099-0001", headers=h).json()
    assert v["intel"]["cvss"] == 9.8 and v["intel"]["in_kev"] is True
    assert v["intel"]["sources"]["epss_score"]["source"] == "FIRST-EPSS"
    top = client.get(f"/orgs/{org}/risk/priorities", headers=h).json()[0]
    assert any("KEV" in r for r in top["reasons"]) and top["intel_sources"]["cvss"] == "NVD"


def test_source_failure_is_reported_and_keeps_old_data(client, monkeypatch):
    org, h = make_org(client, "a@acme.io", "Acme")
    _seed_finding(client, org, h)
    monkeypatch.setattr(intel_svc, "get_intel_client", lambda: intel_svc.IntelClient(_transport(), sleep=lambda s: None))
    client.post(f"/orgs/{org}/intel/refresh", headers=h)
    monkeypatch.setattr(intel_svc, "get_intel_client", lambda: intel_svc.IntelClient(_transport(fail=("first.org", "cisa")), sleep=lambda s: None))
    rep = client.post(f"/orgs/{org}/intel/refresh", headers=h).json()
    assert rep["sources"]["epss"] == "failed" and rep["sources"]["kev"] == "failed"
    v = client.get(f"/orgs/{org}/vulnerabilities/CVE-2099-0001", headers=h).json()
    assert v["intel"]["epss"] == 0.42 and v["intel"]["in_kev"] is True  # earlier values preserved


def test_vulnerability_without_intel_is_flagged_not_fabricated(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    _seed_finding(client, org, h)
    row = client.get(f"/orgs/{org}/vulnerabilities", headers=h).json()[0]
    assert row["intel"] is None and row["intel_status"] == "not_fetched"
    assert client.get(f"/orgs/{org}/vulnerabilities?q=nomatch", headers=h).json() == []


def test_vulnerability_detail_is_org_scoped(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    _seed_finding(client, org, h)
    org_b, h_b = make_org(client, "b@beta.io", "Beta")
    assert client.get(f"/orgs/{org_b}/vulnerabilities/CVE-2099-0001", headers=h_b).status_code == 404


def test_requirements_parser_flags_unpinned():
    comps, unpinned = parse_requirements("Flask==2.0.1  # web\nrequests>=2\n-r other.txt\nPyYAML_x==5.3\n")
    assert [c["name"] for c in comps] == ["flask", "pyyaml-x"] and unpinned == ["requests>=2"]


def test_package_lock_parser():
    lock = json.dumps({"packages": {"": {}, "node_modules/left-pad": {"version": "1.3.0", "license": "MIT"},
                                    "node_modules/a/node_modules/@scope/b": {"version": "2.0.0"}}})
    comps = parse_package_lock(lock)
    assert comps[0]["direct"] is True and comps[1]["name"] == "@scope/b" and comps[1]["direct"] is False


def test_sbom_endpoint_valid_cyclonedx(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "api", "kind": "application"}, headers=h).json()
    r = client.post(f"/orgs/{org}/assets/{a['id']}/sbom", json={"path": SAMPLE}, headers=h)
    assert r.status_code == 201 and r.json()["components"] == 3
    doc = client.get(f"/orgs/{org}/assets/{a['id']}/sbom", headers=h).json()
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5" and doc["serialNumber"].startswith("urn:uuid:")
    assert {c["purl"] for c in doc["components"]} >= {"pkg:pypi/pyyaml@5.3"}
    assert client.post(f"/orgs/{org}/assets/{a['id']}/sbom", json={"path": "/etc"}, headers=h).status_code == 403


def test_sbom_vulnerabilities_only_from_findings():
    doc = build_cyclonedx("x", [{"ecosystem": "pypi", "name": "a", "version": "1"}], [], [], "0")
    assert "vulnerabilities" not in doc


def test_total_refresh_failure_stores_nothing_and_counts_as_missing(client, monkeypatch):
    """Regression: a refresh where every source failed created empty rows that were then counted as 'intelligence available'."""
    from app.db import SessionLocal
    from app.models import CveIntel
    org, h = make_org(client, "a@acme.io", "Acme")
    _seed_finding(client, org, h)
    monkeypatch.setattr(intel_svc, "get_intel_client", lambda: intel_svc.IntelClient(_transport(fail=("nvd", "first.org", "cisa")), sleep=lambda s: None))
    rep = client.post(f"/orgs/{org}/intel/refresh", headers=h).json()
    assert rep["sources"] == {"nvd": "partial", "epss": "failed", "kev": "failed"}
    with SessionLocal() as db:
        assert db.get(CveIntel, "CVE-2099-0001") is None
    assert client.get(f"/orgs/{org}/dashboard", headers=h).json()["observed"]["cves_without_intel"] == 1
    assert client.get(f"/orgs/{org}/vulnerabilities", headers=h).json()[0]["intel_status"] == "not_fetched"
