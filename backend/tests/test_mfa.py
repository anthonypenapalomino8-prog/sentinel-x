import pyotp
import pytest

from app.db import SessionLocal
from app.models import User
from app.services import mfa as svc
from conftest import make_org

PW = "correct-horse-battery"


def _enrol(client, h):
    setup = client.post("/auth/mfa/setup", headers=h).json()
    code = pyotp.TOTP(setup["secret"]).now()
    r = client.post("/auth/mfa/enable", json={"code": code}, headers=h)
    return setup["secret"], r


def test_full_mfa_lifecycle(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    setup = client.post("/auth/mfa/setup", headers=h).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/") and "SENTINEL" in setup["otpauth_uri"]
    assert client.post("/auth/mfa/enable", json={"code": "000000"}, headers=h).status_code == 422
    assert client.get("/auth/me", headers=h).json()["mfa_enabled"] is False  # not enabled until confirmed
    r = client.post("/auth/mfa/enable", json={"code": pyotp.TOTP(setup["secret"]).now()}, headers=h)
    assert r.status_code == 200 and len(r.json()["recovery_codes"]) == 8
    assert client.get("/auth/me", headers=h).json()["mfa_enabled"] is True
    assert client.post("/auth/mfa/setup", headers=h).status_code == 409


def test_login_requires_valid_unused_code(client, monkeypatch):
    org, h = make_org(client, "a@acme.io", "Acme")
    secret, _ = _enrol(client, h)
    creds = {"email": "a@acme.io", "password": PW}
    r = client.post("/auth/login", json=creds)
    assert r.status_code == 401 and r.json()["detail"] == "mfa_required"
    assert client.post("/auth/login", json={**creds, "otp": "123456"}).status_code == 401
    # the enrolment code's time step is already consumed, so a fresh step is needed (simulate the next 30s window)
    import time
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 60)
    code = pyotp.TOTP(secret).at(real() + 60)
    assert client.post("/auth/login", json={**creds, "otp": code}).status_code == 200
    assert client.post("/auth/login", json={**creds, "otp": code}).status_code == 401  # replay of the same code is refused


def test_wrong_password_never_reveals_mfa_state(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    _enrol(client, h)
    r = client.post("/auth/login", json={"email": "a@acme.io", "password": "wrong-password-123"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid credentials"


def test_recovery_codes_are_single_use(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    _, r = _enrol(client, h)
    rc = r.json()["recovery_codes"][0]
    creds = {"email": "a@acme.io", "password": PW}
    assert client.post("/auth/login", json={**creds, "otp": rc}).status_code == 200
    assert client.post("/auth/login", json={**creds, "otp": rc}).status_code == 401


def test_secret_is_encrypted_at_rest_and_recovery_codes_hashed(client):
    org, h = make_org(client, "a@acme.io", "Acme")
    secret, r = _enrol(client, h)
    with SessionLocal() as db:
        u = db.query(User).one()
        assert secret not in (u.mfa_secret_enc or "") and svc.decrypt(u.mfa_secret_enc) == secret
        assert all(c not in str(u.mfa_recovery_hashes) for c in r.json()["recovery_codes"]) and len(u.mfa_recovery_hashes) == 8


def test_disable_requires_password_and_code_and_revokes_sessions(client, monkeypatch):
    org, h = make_org(client, "a@acme.io", "Acme")
    secret, r = _enrol(client, h)
    rc = r.json()["recovery_codes"][0]
    assert client.post("/auth/mfa/disable", json={"password": "wrong-wrong-wrong", "code": rc}, headers=h).status_code == 401
    assert client.post("/auth/mfa/disable", json={"password": PW, "code": "000000"}, headers=h).status_code == 401
    assert client.post("/auth/mfa/disable", json={"password": PW, "code": rc}, headers=h).status_code == 200
    assert client.get("/auth/me", headers=h).status_code == 401  # sessions revoked
    assert client.post("/auth/login", json={"email": "a@acme.io", "password": PW}).status_code == 200  # no OTP needed any more


def test_code_drift_tolerance_is_one_step_only():
    s = pyotp.random_base32()
    now = 1_700_000_000
    t = pyotp.TOTP(s)
    assert svc.matching_step(s, t.at(now), now) == now // 30
    assert svc.matching_step(s, t.at(now - 30), now) == now // 30 - 1
    assert svc.matching_step(s, t.at(now + 30), now) == now // 30 + 1
    assert svc.matching_step(s, t.at(now - 90), now) is None and svc.matching_step(s, "abc", now) is None
