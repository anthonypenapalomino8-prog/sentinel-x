import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from . import observability
from .api import auth, orgs
from .security import validate_settings
from .config import settings
from .services import jobs
from .db import Base, SessionLocal, engine

@asynccontextmanager
async def lifespan(_: FastAPI):
    for warning in validate_settings():
        logging.getLogger("sentinelx.error").warning(warning)
    Base.metadata.create_all(engine)  # dev convenience; production uses Alembic migrations
    if settings.job_backend == "thread":  # with Celery, queued jobs legitimately wait in Redis across API restarts
        jobs.recover_interrupted()
    yield


app = FastAPI(title="SENTINEL X", version="0.6.0", lifespan=lifespan,
              description="Cybersecurity intelligence & vulnerability management platform")
app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in settings.cors_origins.split(',') if o.strip()],
                   allow_methods=['GET', 'POST', 'PATCH'], allow_headers=['Authorization', 'Content-Type'])
observability.install(app)
app.include_router(auth.router)
app.include_router(orgs.router)


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/health/ready", tags=["observability"])
def ready():
    from sqlalchemy import func, select
    from .models import ScanJob
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
        running = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status == "running"))
        queued = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status == "queued"))
    out = {"status": "ready", "database": "ok", "job_backend": settings.job_backend, "scan_jobs": {"running": running, "queued": queued}}
    if settings.job_backend == "celery":
        try:
            import redis
            redis.Redis.from_url(settings.redis_url, socket_connect_timeout=2).ping()
            out["redis"] = "ok"
        except Exception:
            out["redis"], out["status"] = "unreachable", "degraded"
    return out


@app.get("/health", tags=["observability"])
def health():
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "ok"}
