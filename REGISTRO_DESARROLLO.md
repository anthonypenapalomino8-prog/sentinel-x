# REGISTRO DE DESARROLLO

## Fase de auditoría (0.5.0 → 0.6.0)
- Entorno: Ubuntu 24.04, Python 3.12, Node 22, 1 CPU, 4 GB. Instalados desde apt: PostgreSQL 16 y Redis 7. Bloqueados: Docker Hub, CDN de Playwright, Chrome for Testing, ghcr.io, anchore, NVD/EPSS/KEV.
- Hallazgos: A-01 symlinks (reproducido con Bandit), A-02 truncado bcrypt, A-03 tiempo de login, A-04 límite por cuenta, D-01 Next 14 crítico, D-02 redis-py/kombu.
- Celery: implementado con conexión explícita desde `settings.redis_url` (el pool cacheado de Celery ignoraba cambios de configuración); idempotencia por estado en BD.
- Lecciones: `pkill -f` puede matar la propia shell; ejecutar procesos largos con `setsid nohup`; la caída de credenciales del entorno interrumpe procesos hijos.
- Pruebas finales: ver `ESTADO_PROYECTO.md`.
