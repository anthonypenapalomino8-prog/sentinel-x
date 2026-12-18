import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]


def _alembic(args, db):
    env = {"PATH": "/usr/bin:/bin", "SENTINEL_DATABASE_URL": f"sqlite:///{db}"}
    return subprocess.run([sys.executable, "-m", "alembic", *args], cwd=BACKEND, env=env, capture_output=True, text=True)


def test_migrations_apply_and_match_models(tmp_path):
    db = tmp_path / "m.db"
    up = _alembic(["upgrade", "head"], db)
    assert up.returncode == 0, up.stderr
    chk = _alembic(["check"], db)  # fails if models drifted from migrations
    assert chk.returncode == 0, chk.stdout + chk.stderr


def test_downgrade_roundtrip(tmp_path):
    db = tmp_path / "m.db"
    assert _alembic(["upgrade", "head"], db).returncode == 0
    assert _alembic(["downgrade", "base"], db).returncode == 0
