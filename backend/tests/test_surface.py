import datetime as dt
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.services import surface as sv
from conftest import make_org


def _cert(tmp_path, days):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False).sign(key, hashes.SHA256()))
    c, k = tmp_path / "c.pem", tmp_path / "k.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return str(c), str(k)


@pytest.fixture
def tls_server(tmp_path):
    def start(days=10):
        c, k = _cert(tmp_path, days)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(c, k)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        stop = threading.Event()

        def loop():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except OSError:
                    continue
                try:
                    ctx.wrap_socket(conn, server_side=True).close()
                except Exception:
                    conn.close()
        threading.Thread(target=loop, daemon=True).start()
        return srv.getsockname()[1], lambda: (stop.set(), srv.close())
    return start


def test_validate_domain_rejects_unsafe_input():
    assert sv.validate_domain(" App.Example.com. ") == "app.example.com"
    for bad in ["*.example.com", "http://example.com", "example.com:443", "10.0.0.1", "exa mple.com", "-bad.com", "", "a/b.com"]:
        with pytest.raises(ValueError):
            sv.validate_domain(bad)


def test_private_addresses_refused_unless_allowed():
    assert sv.is_public("93.184.216.34") and not sv.is_public("127.0.0.1") and not sv.is_public("10.1.2.3") and not sv.is_public("169.254.169.254")
    with pytest.raises(sv.ScopeViolation):
        sv.resolve_checked("localhost", allow_private=False)
    assert sv.resolve_checked("localhost", allow_private=True)


def test_dns_rebinding_resolver_checked_once():
    calls = []
    def resolver(host, port, type=None):
        calls.append(host)
        return [(2, 1, 6, "", ("127.0.0.1" if len(calls) > 1 else "93.184.216.34", 0))]
    ips = sv.resolve_checked("x.example.com", False, resolver)
    assert ips == ["93.184.216.34"] and len(calls) == 1  # later connections use this checked address, not a fresh lookup


def test_real_tls_and_port_checks_on_local_server(tls_server):
    port, stop = tls_server(days=10)
    try:
        res = sv.assess("localhost", True, [port], port_map={port: ("https-alt", "web")})
        assert res["open_ports"][0]["port"] == port
        t = res["tls"][0]
        assert t["verified"] is False and t["days_remaining"] in (9, 10) and t["key"] == "RSA-2048" and t["san"] == ["localhost"]
        rules = {f.rule_id for f in sv.derive_findings(res)}
        assert f"tls-untrusted-{port}" in rules and f"tls-expiring-{port}" in rules
    finally:
        stop()


def test_closed_port_and_non_allowlisted_port():
    assert sv.assess("localhost", True, [21])["open_ports"] == []
    with pytest.raises(ValueError):
        sv.assess("localhost", True, [4444])


def test_exposed_database_and_diff():
    res = {"domain": "d.example.com", "addresses": ["93.184.216.34"], "open_ports": [{"port": 5432, "service": "postgresql", "class": "database"}, {"port": 80, "service": "http", "class": "web"}], "tls": []}
    rules = {f.rule_id for f in sv.derive_findings(res)}
    assert {"exposed-postgresql-5432", "no-https"} <= rules
    prev = {"open_ports": [{"port": 80}], "addresses": ["93.184.216.34"]}
    assert sv.exposure_diff(prev, res)["opened"] == [5432] and sv.exposure_diff(None, res)["baseline"] is True


# ---- API ----
SCOPE = {"domain": "localhost", "statement": "I am authorized to assess this host as its owner.", "authorization_confirmed": True, "allow_private": True}


def test_scope_requires_confirmation_statement_and_admin(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    assert client.post(f"/orgs/{org}/scopes", json={**SCOPE, "authorization_confirmed": False}, headers=h).status_code == 422
    assert client.post(f"/orgs/{org}/scopes", json={**SCOPE, "statement": "ok"}, headers=h).status_code == 422
    assert client.post(f"/orgs/{org}/scopes", json={**SCOPE, "domain": "10.0.0.1"}, headers=h).status_code == 422
    assert client.post(f"/orgs/{org}/scopes", json=SCOPE, headers=h).status_code == 201
    assert client.post(f"/orgs/{org}/scopes", json=SCOPE, headers=h).status_code == 409


def test_assessing_without_scope_is_impossible_and_isolated(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    org_b, h_b = make_org(client, "b@beta.io", "Beta")
    sid = client.post(f"/orgs/{org}/scopes", json=SCOPE, headers=h).json()["id"]
    assert client.post(f"/orgs/{org_b}/scopes/{sid}/assess", json={}, headers=h_b).status_code == 404
    assert client.post(f"/orgs/{org}/scopes/9999/assess", json={}, headers=h).status_code == 404


def test_private_target_denied_and_audited(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    sid = client.post(f"/orgs/{org}/scopes", json={**SCOPE, "allow_private": False}, headers=h).json()["id"]
    r = client.post(f"/orgs/{org}/scopes/{sid}/assess", json={}, headers=h)
    assert r.status_code == 403 and "non-public" in r.json()["detail"]
    assert "surface.denied" in [e["action"] for e in client.get(f"/orgs/{org}/audit", headers=h).json()]


def test_assess_flow_rate_limit_history_and_deactivate(client, monkeypatch, tls_server):
    from app.config import settings
    port, stop = tls_server(days=5)
    monkeypatch.setattr(sv, "PORTS", {port: ("https-alt", "web")})
    monkeypatch.setattr(settings, "surface_min_interval_seconds", 3600)
    try:
        org, h = make_org(client, "a@acme.io", "Acme")
        sid = client.post(f"/orgs/{org}/scopes", json=SCOPE, headers=h).json()["id"]
        r = client.post(f"/orgs/{org}/scopes/{sid}/assess", json={}, headers=h)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["changes"]["baseline"] is True and body["results"]["open_ports"][0]["port"] == port and body["findings"]["new"] >= 2
        assert client.post(f"/orgs/{org}/scopes/{sid}/assess", json={}, headers=h).status_code == 429
        f = [x for x in client.get(f"/orgs/{org}/findings", headers=h).json() if x["scanner"] == "sentinelx-surface"]
        assert {x["rule_id"] for x in f} >= {f"tls-untrusted-{port}", f"tls-expiring-{port}"}
        assert len(client.get(f"/orgs/{org}/scopes/{sid}/history", headers=h).json()) == 1
        assert client.post(f"/orgs/{org}/scopes/{sid}/deactivate", headers=h).json()["active"] is False
        assert client.post(f"/orgs/{org}/scopes/{sid}/assess", json={}, headers=h).status_code == 403
        actions = [e["action"] for e in client.get(f"/orgs/{org}/audit", headers=h).json()]
        assert {"scope.register", "surface.assess", "scope.deactivate"} <= set(actions)
    finally:
        stop()


def test_non_allowlisted_port_rejected_via_api(client, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "surface_min_interval_seconds", 0)
    org, h = make_org(client, "a@acme.io", "Acme")
    sid = client.post(f"/orgs/{org}/scopes", json=SCOPE, headers=h).json()["id"]
    assert client.post(f"/orgs/{org}/scopes/{sid}/assess", json={"ports": [31337]}, headers=h).status_code == 422
