"""Celery application. The worker only needs the database and the scanner tools:  celery -A app.celery_app worker -Q sentinelx"""
from celery import Celery

from .config import settings
from .services import jobs

celery_app = Celery("sentinelx", broker=settings.redis_url)
celery_app.conf.update(
    task_acks_late=True,                 # a crashed worker's message is redelivered; run_job is idempotent
    worker_prefetch_multiplier=1,        # scans are long: never hoard messages
    task_time_limit=settings.scanner_timeout_seconds * 10,
    broker_connection_retry_on_startup=True,
    broker_transport_options={"socket_connect_timeout": 2, "socket_timeout": 5},
    task_default_queue=settings.celery_queue,
    task_serializer="json",
    accept_content=["json"],             # never unpickle messages from the broker
    result_backend=None, task_ignore_result=True,
)


@celery_app.task(name="sentinelx.run_scan_job")
def run_scan_job(job_id: int) -> None:
    jobs.run_job(job_id)
