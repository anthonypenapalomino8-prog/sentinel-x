"""In-process asynchronous scan queue (thread pool, DB-backed status). A Celery/Redis worker can replace `submit`
without changing the API: jobs are rows, workers only need `run_job(job_id)`."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from sqlalchemy import func, select

from ..config import settings
from ..db import SessionLocal
from ..models import Asset, AuditEvent, ScanJob
from ..scanners.base import ScopeError
from .posture import take_snapshot
from .scanning import run_scan

_executor: ThreadPoolExecutor | None = None


def executor() -> ThreadPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(max_workers=settings.scan_workers, thread_name_prefix="scan-worker")
    return _executor


def recover_interrupted() -> int:
    """Jobs left running/queued by a previous process can never finish; mark them failed instead of leaving them stuck."""
    with SessionLocal() as db:
        stuck = db.scalars(select(ScanJob).where(ScanJob.status.in_(("queued", "running")))).all()
        for j in stuck:
            j.status, j.error, j.finished_at = "failed", "Interrupted by server restart", datetime.now(timezone.utc)
        db.commit()
        return len(stuck)


class QueueFull(Exception):
    pass


class QueueUnavailable(Exception):
    pass


def submit(db, org_id: int, asset_id: int, user_id: int, path: str, scanners: list[str] | None) -> ScanJob:
    queued = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.organization_id == org_id, ScanJob.status.in_(("queued", "running"))))
    if queued >= settings.max_queued_jobs_per_org:
        raise QueueFull(f"Too many pending scans ({queued}); wait for some to finish")
    job = ScanJob(organization_id=org_id, asset_id=asset_id, user_id=user_id, path=path, scanners=scanners or [])
    db.add(job)
    db.commit()
    if settings.job_backend == "celery":
        from ..celery_app import celery_app, run_scan_job
        try:  # an explicit connection built from settings keeps the broker URL authoritative (and testable)
            with celery_app.connection_for_write(settings.redis_url, transport_options={"socket_connect_timeout": 2}) as conn:
                run_scan_job.apply_async(args=[job.id], queue=settings.celery_queue, retry=False, connection=conn)
        except Exception as e:  # broker down: fail the job visibly instead of leaving it queued forever
            job.status, job.error, job.finished_at = "failed", f"Queue unavailable: {type(e).__name__}", datetime.now(timezone.utc)
            db.commit()
            raise QueueUnavailable("The job queue is unavailable; try again shortly") from e
    else:
        executor().submit(run_job, job.id)
    return job


def run_job(job_id: int) -> None:
    with SessionLocal() as db:
        job = db.get(ScanJob, job_id)
        if not job or job.status in ("done", "failed"):  # idempotent: a redelivered message must not rerun a finished job
            return
        job.status, job.started_at = "running", datetime.now(timezone.utc)
        db.commit()
        try:
            asset = db.get(Asset, job.asset_id)
            execs = run_scan(db, job.organization_id, asset, job.path, job.scanners or None)
            take_snapshot(db, job.organization_id)
            job.result = {"executions": [{"scanner": e.scanner, "version": e.scanner_version, "status": e.status, "duration_ms": e.duration_ms,
                                          "error": e.error, "summary": e.summary} for e in execs]}
            job.status = "done"
            db.add(AuditEvent(organization_id=job.organization_id, user_id=job.user_id, action="scan.run", target=asset.name,
                              detail={"scanners": [e.scanner for e in execs], "job": job.id}))
        except ScopeError as e:
            job.status, job.error = "failed", str(e)
            db.add(AuditEvent(organization_id=job.organization_id, user_id=job.user_id, action="scan.denied_scope", target=f"asset:{job.asset_id}", detail={"path": job.path[:200]}))
        except Exception as e:  # never leave a job in 'running'
            db.rollback()
            job = db.get(ScanJob, job_id)
            job.status, job.error = "failed", f"{type(e).__name__}: {e}"[:500]
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
