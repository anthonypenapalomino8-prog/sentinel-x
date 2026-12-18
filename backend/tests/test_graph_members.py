import json

from conftest import SAMPLE, make_org


def test_graph_nodes_edges_and_propagation(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    mk = lambda **k: client.post(f"/orgs/{org}/assets", json=k, headers=h).json()  # noqa: E731
    app_, svc = mk(name="shop", kind="application", criticality="low"), mk(name="pay", kind="infrastructure", criticality="critical", internet_exposed=True)
    client.post(f"/orgs/{org}/relationships", json={"source_id": app_["id"], "target_id": svc["id"], "relation": "supports"}, headers=h)
    client.post(f"/orgs/{org}/assets/{app_['id']}/scans", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h)
    g = client.get(f"/orgs/{org}/graph", headers=h).json()
    shop = next(n for n in g["nodes"] if n["name"] == "shop")
    assert shop["effective_criticality"] == "critical" and shop["inherits_from"] == [svc["id"]] and shop["open_findings"] > 0 and shop["top_score"]
    assert g["edges"] == [{"source": app_["id"], "target": svc["id"], "relation": "supports"}]
    assert next(n for n in g["nodes"] if n["name"] == "pay")["open_findings"] == 0


def test_graph_org_isolated(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    org_b, h_b = make_org(client, "b@beta.io", "Beta")
    client.post(f"/orgs/{org}/assets", json={"name": "x", "kind": "application"}, headers=h)
    assert client.get(f"/orgs/{org_b}/graph", headers=h_b).json() == {"nodes": [], "edges": []}
    assert client.get(f"/orgs/{org}/graph", headers=h_b).status_code == 404


def test_member_management_and_last_admin_protection(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    org_b, h_b = make_org(client, "b@beta.io", "Beta")
    assert client.post(f"/orgs/{org}/members", json={"email": "ghost@x.io", "role": "viewer"}, headers=h).status_code == 404
    assert client.post(f"/orgs/{org}/members", json={"email": "b@beta.io", "role": "viewer"}, headers=h).status_code == 201
    assert client.post(f"/orgs/{org}/members", json={"email": "b@beta.io", "role": "viewer"}, headers=h).status_code == 409
    # viewer cannot manage members or read audit
    assert client.get(f"/orgs/{org}/members", headers=h_b).status_code == 403
    assert client.get(f"/orgs/{org}/audit", headers=h_b).status_code == 403
    assert client.post(f"/orgs/{org}/assets", json={"name": "z", "kind": "application"}, headers=h_b).status_code == 403
    users = {m["email"]: m["user_id"] for m in client.get(f"/orgs/{org}/members", headers=h).json()}
    assert client.patch(f"/orgs/{org}/members/{users['a@acme.io']}", json={"role": "viewer"}, headers=h).status_code == 422  # last admin
    assert client.patch(f"/orgs/{org}/members/{users['b@beta.io']}", json={"role": "analyst"}, headers=h).status_code == 200
    assert client.post(f"/orgs/{org}/assets", json={"name": "z", "kind": "application"}, headers=h_b).status_code == 201


def test_integrations_report_real_installation_state(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    data = client.get(f"/orgs/{org}/integrations", headers=h).json()
    names = {s["scanner"] for s in data["scanners"]}
    assert {"bandit", "pip-audit", "semgrep", "gitleaks", "checkov", "trivy", "grype"} <= names
    assert all(isinstance(s["installed"], bool) for s in data["scanners"]) and data["ai"]["provider"] == "demo"


def test_sbom_marks_direct_vs_transitive(client, tmp_path, monkeypatch):
    from app.config import settings
    d = tmp_path / "n"
    d.mkdir()
    (d / "package-lock.json").write_text(json.dumps({"packages": {"": {}, "node_modules/a": {"version": "1.0.0"}, "node_modules/a/node_modules/b": {"version": "2.0.0"}}}))
    monkeypatch.setattr(settings, "scan_root", str(tmp_path))
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "web", "kind": "application"}, headers=h).json()
    assert client.post(f"/orgs/{org}/assets/{a['id']}/sbom", json={"path": str(d)}, headers=h).status_code == 201
    comps = client.get(f"/orgs/{org}/assets/{a['id']}/sbom", headers=h).json()["components"]
    flags = {c["name"]: c["properties"][0]["value"] for c in comps}
    assert flags == {"a": "true", "b": "false"}
