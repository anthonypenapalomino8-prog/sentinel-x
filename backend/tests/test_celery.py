"""Integration: real Redis broker + a real Celery worker process. Skipped when Redis is unreachable."""
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from app.config import settings
from conftest import SAMPLE, make_org

REDIS = os.environ.get("SENTINEL_TEST_REDIS_URL", "redis://localhost:6379/0")
BACKEND = Path(__file__).resolve().parents[1]


def _redis_up() -> bool:
    try:
        import redis
        return bool(redis.Redis.from_url(REDIS, socket_connect_timeout=1).ping())
    except Exception:
        return False


needs_redis = pytest.mark.skipif(not _redis_up(), reason="Redis not reachable")


def _wait(client, org, h, jid, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        j = client.get(f"/orgs/{org}/scan-jobs/{jid}", headers=h).json()
        if j["status"] in ("done", "failed"):
            return j
        time.sleep(0.5)
    raise AssertionError("job did not finish")


@pytest.fixture
def worker(monkeypatch):
    queue = f"test-{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr(settings, "job_backend", "celery")
    monkeypatch.setattr(settings, "redis_url", REDIS)
    monkeypatch.setattr(settings, "celery_queue", queue)
    env = {**os.environ, "SENTINEL_JOB_BACKEND": "celery", "SENTINEL_REDIS_URL": REDIS, "SENTINEL_CELERY_QUEUE": queue}
    proc = subprocess.Popen([sys.executable, "-m", "celery", "-A", "app.celery_app", "worker", "--pool=solo", "-Q", queue, "--loglevel=WARNING", "-n", f"w-{queue}@%h"],
                            cwd=BACKEND, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(4)  # worker boot
    yield queue
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


@needs_redis
def test_scan_runs_in_a_separate_celery_worker(client, worker):
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    r = client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h)
    assert r.status_code == 202
    j = _wait(client, org, h, r.json()["job_id"])
    assert j["status"] == "done", j
    assert j["result"]["executions"][0]["scanner"] == "bandit" and j["result"]["executions"][0]["status"] == "success"
    assert len(client.get(f"/orgs/{org}/findings", headers=h).json()) >= 3
    ready = client.get("/health/ready").json()
    assert ready["job_backend"] == "celery" and ready["redis"] == "ok"


@needs_redis
def test_redelivered_finished_job_is_not_rerun(client):
    from app.db import SessionLocal
    from app.models import ScanJob
    from app.services.jobs import run_job
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    with SessionLocal() as db:
        job = ScanJob(organization_id=org, asset_id=a["id"], user_id=1, path=SAMPLE, scanners=["bandit"], status="done", result={"marker": 1})
        db.add(job)
        db.commit()
        jid = job.id
    run_job(jid)
    with SessionLocal() as db:
        assert db.get(ScanJob, jid).result == {"marker": 1}


def test_broker_down_fails_the_job_visibly_with_503(client, monkeypatch):
    monkeypatch.setattr(settings, "job_backend", "celery")
    monkeypatch.setattr(settings, "redis_url", "redis://127.0.0.1:1/0")
    org, h = make_org(client, "a@acme.io", "Acme")
    a = client.post(f"/orgs/{org}/assets", json={"name": "r", "kind": "repository"}, headers=h).json()
    t = time.time()
    r = client.post(f"/orgs/{org}/assets/{a['id']}/scan-jobs", json={"path": SAMPLE, "scanners": ["bandit"]}, headers=h)
    assert r.status_code == 503 and time.time() - t < 30
    job = client.get(f"/orgs/{org}/scan-jobs", headers=h).json()[0]
    assert job["status"] == "failed" and "Queue unavailable" in job["error"]
    assert client.get("/health/ready").json()["status"] == "degraded"
