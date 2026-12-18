import json
import logging
import secrets
import pytest

from app.config import settings
from app.security import create_token, decode_token, validate_settings
from conftest import make_org


def test_password_change_revokes_old_tokens_and_returns_new(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    assert client.get("/auth/me", headers=h).status_code == 200
    bad = client.post("/auth/change-password", json={"current_password": "wrong-wrong-wrong", "new_password": "another-long-password-1"}, headers=h)
    assert bad.status_code == 401
    r = client.post("/auth/change-password", json={"current_password": "correct-horse-battery", "new_password": "another-long-password-1"}, headers=h)
    assert r.status_code == 200
    assert client.get("/auth/me", headers=h).status_code == 401  # old token revoked
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).status_code == 200
    assert client.post("/auth/login", json={"email": "a@acme.io", "password": "correct-horse-battery"}).status_code == 401
    assert client.post("/auth/login", json={"email": "a@acme.io", "password": "another-long-password-1"}).status_code == 200


def test_weak_new_password_rejected(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    assert client.post("/auth/change-password", json={"current_password": "correct-horse-battery", "new_password": "short"}, headers=h).status_code == 422


def test_logout_all_revokes_every_session(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    second = {"Authorization": "Bearer " + client.post("/auth/login", json={"email": "a@acme.io", "password": "correct-horse-battery"}).json()["access_token"]}
    assert client.post("/auth/logout-all", headers=h).status_code == 204
    assert client.get("/auth/me", headers=h).status_code == 401 and client.get("/auth/me", headers=second).status_code == 401


def test_token_validation_edge_cases():
    assert decode_token("not-a-jwt") is None
    assert decode_token(create_token(5, 3)) == (5, 3)
    import jwt
    forged = jwt.encode({"sub": "1", "tv": 0}, settings.jwt_secret, algorithm="HS256")  # no exp -> must be rejected
    assert decode_token(forged) is None
    wrong_key = jwt.encode({"sub": "1", "tv": 0, "exp": 9999999999}, "x" * 40, algorithm="HS256")
    assert decode_token(wrong_key) is None
    none_alg = jwt.encode({"sub": "1", "exp": 9999999999}, None, algorithm="none")
    assert decode_token(none_alg) is None


def test_production_refuses_weak_secret(monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    for bad in ("CHANGE-ME-IN-PRODUCTION-use-32+-random-bytes", "short", "test-secret-" + "x" * 30):
        monkeypatch.setattr(settings, "jwt_secret", bad)
        with pytest.raises(RuntimeError):
            validate_settings()
    monkeypatch.setattr(settings, "jwt_secret", secrets.token_urlsafe(32))  # generated, never a literal
    assert validate_settings() == []
    monkeypatch.setattr(settings, "environment", "development")
    monkeypatch.setattr(settings, "jwt_secret", "short")
    assert validate_settings()  # dev only warns


def test_request_id_header_and_structured_access_log(client, caplog, monkeypatch):
    from app.observability import JsonFormatter
    monkeypatch.setattr(logging.getLogger("sentinelx"), "propagate", True)  # let caplog observe the app logger
    with caplog.at_level(logging.INFO, logger="sentinelx.access"):
        r = client.get("/health", headers={"X-Request-ID": "trace-abc-12345"})
    assert r.headers["X-Request-ID"] == "trace-abc-12345"
    record = next(rec for rec in caplog.records if rec.name == "sentinelx.access")
    line = json.loads(JsonFormatter().format(record))
    assert line["request_id"] == "trace-abc-12345" and line["status"] == 200 and line["path"] == "/health" and "duration_ms" in line
    assert "authorization" not in json.dumps(line).lower()


def test_malicious_request_id_is_replaced(client):
    r = client.get("/health", headers={"X-Request-ID": "bad id\nInjected: header"})
    assert r.headers["X-Request-ID"] != "bad id" and len(r.headers["X-Request-ID"]) == 32


def test_unhandled_error_hides_internals_and_returns_correlation_id():
    from fastapi.testclient import TestClient
    from app.main import app

    def boom():
        raise RuntimeError("secret internal detail: db password=hunter2")
    app.add_api_route("/__boom", boom)
    try:
        r = TestClient(app, raise_server_exceptions=False).get("/__boom")
    finally:
        app.router.routes = [x for x in app.router.routes if getattr(x, "path", "") != "/__boom"]
    assert r.status_code == 500 and "hunter2" not in r.text and "Traceback" not in r.text and r.json()["request_id"]


def test_ready_and_ops_endpoints(client):
    assert client.get("/health/ready").json()["scan_jobs"] == {"running": 0, "queued": 0}
    org, h = make_org(client, "a@acme.io", "Acme")
    assert client.get(f"/orgs/{org}/ops", headers=h).json() == {"scanners": [], "jobs": {}, "recent_failures": []}


def test_ops_reports_scanner_reliability(client, monkeypatch):
    from app.scanners import registry
    from app.scanners.base import ScanResult, ScannerAdapter
    from conftest import SAMPLE

    class Bad(ScannerAdapter):
        name, category = "bad", "sast"
        def command(self, t): return []
        def parse(self, s, t): return []
        def run(self, target): return ScanResult("bad", "1", "failed", 50, [], "RuntimeError: exploded")
    monkeypatch.setitem(registry.ADAPTERS, "bad", Bad())
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    client.post(f"/orgs/{org}/assets/{a['id']}/scans", json={"path": SAMPLE, "scanners": ["bad", "bandit"]}, headers=h)
    ops = client.get(f"/orgs/{org}/ops", headers=h).json()
    bad = next(s for s in ops["scanners"] if s["scanner"] == "bad")
    assert bad["failed"] == 1 and bad["failure_rate"] == 1.0 and ops["recent_failures"][0]["error"] == "RuntimeError: exploded"
    assert next(s for s in ops["scanners"] if s["scanner"] == "bandit")["failure_rate"] == 0
