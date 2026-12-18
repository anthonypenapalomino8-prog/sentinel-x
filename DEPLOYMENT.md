# Deployment
`docker-compose.yml` and `backend/Dockerfile` are **unverified**. Required env: `POSTGRES_PASSWORD`, `SENTINEL_JWT_SECRET` (32+ random bytes).
PostgreSQL requires the `psycopg` driver (add `psycopg[binary]` to requirements and verify migrations on Postgres before production use).
Put the API behind TLS; restrict `SENTINEL_CORS_ORIGINS`. Run scans in isolated workers once the job queue exists.
