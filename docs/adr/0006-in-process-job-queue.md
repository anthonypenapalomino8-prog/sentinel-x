# 0006. In-process job queue behind a Celery-shaped contract
**Context.** Semgrep alone can take over a minute; HTTP requests must not wait. The development environment had no Redis.
**Decision.** Scan requests become `scan_jobs` rows executed by a bounded thread pool. Status lives in the database, queues are capped per organization, and jobs left running by a crashed process are marked failed on startup. A worker only needs `run_job(job_id)`, so a Celery/Redis worker can replace `submit` without API changes.
**Consequences.** Jobs do not survive a restart (they fail visibly rather than hang) and cannot scale beyond one process. This is acceptable for a single-node deployment and is the first item to replace for multi-node use.
