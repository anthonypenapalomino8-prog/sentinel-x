"""Regression tests for vulnerabilities found in the 0.5.0 security audit. A-01 was reproduced empirically (Bandit reported findings from a file outside the workspace) before the fix; A-02 to A-04 were confirmed by reading the code paths."""
import os
import time

import pytest

from app.scanners.base import ScopeError, validate_scan_path
from app.security import hash_password, verify_password
from app.services.ratelimit import RateLimiter, account_limiter, login_limiter
from conftest import REPO_ROOT, make_org


# ---- A-01: symlinks pointing outside the workspace were followed by scanners
@pytest.fixture
def ws(tmp_path, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "scan_root", str(tmp_path / "ws"))
    (tmp_path / "ws" / "repo").mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "secret.py").write_text("TOKEN = 'x'\n")
    (tmp_path / "ws" / "repo" / "ok.py").write_text("x = 1\n")
    return tmp_path


def test_symlink_to_file_outside_workspace_is_refused(ws):
    os.symlink(ws / "outside" / "secret.py", ws / "ws" / "repo" / "linked.py")
    with pytest.raises(ScopeError, match="symlink"):
        validate_scan_path(str(ws / "ws" / "repo"))


def test_symlink_to_directory_outside_workspace_is_refused_even_when_nested(ws):
    (ws / "ws" / "repo" / "deep").mkdir()
    os.symlink(ws / "outside", ws / "ws" / "repo" / "deep" / "linkdir")
    with pytest.raises(ScopeError):
        validate_scan_path(str(ws / "ws" / "repo"))


def test_symlink_staying_inside_the_workspace_is_allowed(ws):
    os.symlink(ws / "ws" / "repo" / "ok.py", ws / "ws" / "repo" / "alias.py")
    assert validate_scan_path(str(ws / "ws" / "repo")).name == "repo"


def test_escaping_symlink_blocks_scan_and_sbom_through_the_api(client, ws):
    os.symlink(ws / "outside" / "secret.py", ws / "ws" / "repo" / "linked.py")
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    body = {"path": str(ws / "ws" / "repo"), "scanners": ["bandit"]}
    assert client.post(f"/orgs/{org}/assets/{a['id']}/scans", json=body, headers=h).status_code == 403
    assert client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json=body, headers=h).status_code == 403
    assert client.post(f"/orgs/{org}/assets/{a['id']}/sbom", json={"path": body["path"]}, headers=h).status_code == 403
    assert "scan.denied_scope" in [e["action"] for e in client.get(f"/orgs/{org}/audit", headers=h).json()]


# ---- A-02: bcrypt ignored everything after 72 bytes
def test_long_passwords_differing_after_72_bytes_are_not_interchangeable():
    base = "a" * 72
    h = hash_password(base + "FIRST-SUFFIX")
    assert verify_password(base + "FIRST-SUFFIX", h)
    assert not verify_password(base + "OTHER-SUFFIX", h)
    assert not verify_password(base, h)


def test_unicode_and_max_length_passwords_work(client):
    pw = "contraseña-ñandú-" + "é" * 50
    org, h = make_org(client, "a@acme.io", "Acme", password=pw)
    assert client.post("/auth/login", json={"email": "a@acme.io", "password": pw}).status_code == 200
    assert client.post("/auth/login", json={"email": "a@acme.io", "password": pw[:-1]}).status_code == 401


# ---- A-03: unknown accounts skipped the password hash, leaking existence through response time
def test_unknown_account_still_performs_a_password_hash(client, monkeypatch):
    import app.api.auth as auth
    calls = []
    real = auth.verify_password
    monkeypatch.setattr(auth, "verify_password", lambda p, h: (calls.append(1), real(p, h))[1])
    client.post("/auth/login", json={"email": "ghost@nowhere.io", "password": "whatever-password-1"})
    assert len(calls) == 1


# ---- A-04: password/TOTP guessing was only throttled per (IP, email)
def test_per_account_throttle_applies_across_client_addresses(client, monkeypatch):
    org, h = make_org(client, "a@acme.io", "Acme")
    monkeypatch.setattr(login_limiter, "limit", 10_000)  # take the per-IP limiter out of the picture
    codes = [client.post("/auth/login", json={"email": "a@acme.io", "password": f"wrong-password-{i}"}).status_code for i in range(25)]
    assert codes.count(401) == 19 and codes[-1] == 429  # 20 allowed attempts per account (1 used by the login in make_org)
    assert account_limiter.limit == 20


def test_rate_limiter_memory_is_bounded():
    rl = RateLimiter(limit=1, window_seconds=0)
    for i in range(6000):
        rl.allow(f"k{i}")
        time.sleep(0)
    assert len(rl.hits) < 6000
