import os
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp()
REPO_ROOT = Path(__file__).resolve().parents[2]
os.environ.setdefault("SENTINEL_DATABASE_URL", f"sqlite:///{_tmp}/test.db")  # set it to a postgresql+psycopg URL to run the suite on PostgreSQL
os.environ["SENTINEL_SCAN_ROOT"] = str(REPO_ROOT / "samples")
os.environ["SENTINEL_JWT_SECRET"] = "test-secret-test-secret-test-secret-32"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.services.ratelimit import account_limiter, login_limiter  # noqa: E402

import sys  # noqa: E402

sys.path.insert(0, str(REPO_ROOT / "samples"))
from prepare import ensure_demo_secret  # noqa: E402

ensure_demo_secret()
SAMPLE = str(REPO_ROOT / "samples" / "vulnerable-python")


@pytest.fixture(autouse=True)
def fresh_db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    login_limiter.reset()
    account_limiter.reset()


@pytest.fixture
def client():
    return TestClient(app)


def make_org(client, email, org, password="correct-horse-battery"):
    r = client.post("/auth/register", json={"email": email, "password": password, "organization": org})
    assert r.status_code == 201, r.text
    tok = client.post("/auth/login", json={"email": email, "password": password}).json()["access_token"]
    return r.json()["organization_id"], {"Authorization": f"Bearer {tok}"}


INFRA = str(REPO_ROOT / "samples" / "vulnerable-infra")


@pytest.fixture
def tools(monkeypatch):
    """Points scanner processes at the isolated tools directory when present (.tools/bin)."""
    from app.config import settings
    bin_dir = REPO_ROOT / ".tools" / "bin"
    if bin_dir.exists():
        monkeypatch.setattr(settings, "tools_path", str(bin_dir))
    return bin_dir
