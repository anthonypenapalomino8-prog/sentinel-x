# Arquitectura

Monolito modular (FastAPI + SQLAlchemy) con interfaz Next.js. Diagramas en el `README.md`; decisiones en `docs/adr/`.

- `api/` rutas con `org_access(rol_mínimo)`: membresía + rol, 404 a no miembros.
- `services/` escaneo (`ingest_result`: deduplicación, reapertura, verificación multi-detector), `jobs` (hilos o Celery), `surface` (alcances autorizados), `intel`, `analyst`, `posture`, `reports`, `sbom`, `remediation`, `mfa`.
- `scanners/` adaptadores sobre subprocesos restringidos; un código de salida inesperado es fallo, nunca "limpio"; se rechazan symlinks que escapan del área de trabajo.
- `risk/` puntuación pura y explicable con propagación de criticidad.
- Cola: `JOB_BACKEND=thread` (pool en proceso, recuperación al reiniciar) o `celery` (Redis; el worker solo necesita BD y herramientas; `run_job` idempotente).
- Datos: SQLite (desarrollo/pruebas) o PostgreSQL 16; migraciones Alembic 0001-0007.
