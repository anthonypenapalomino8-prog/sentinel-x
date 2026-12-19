# ESTADO DEL PROYECTO: SENTINEL X 0.6.0

## Verificado ejecutándolo
- Backend: 148 pruebas en SQLite y en PostgreSQL 16 (incluye worker Celery real con Redis real, TLS local real y escáneres reales).
- Escáneres reales: Bandit, Semgrep (Python y JS/TS), Gitleaks, pip-audit, npm audit, Checkov, Trivy `config`.
- Migraciones 0001-0007: aplican en SQLite y PostgreSQL, sin deriva, con vuelta atrás.
- Frontend: tipado limpio, 8 pruebas Vitest, compilación de producción (Next 16), `npm audit --omit=dev` = 0 vulnerabilidades, cabeceras de seguridad servidas.
- Gitleaks sobre todo el historial git: 0 hallazgos.
- Auditoría de seguridad: 4 vulnerabilidades y 3 problemas de dependencias corregidos (ver `AUDITORIA.md`).

## Escrito pero NO verificado (límite del entorno)
- Docker y Compose: registro de contenedores (registry-1.docker.io) bloqueado, no se puede construir ninguna imagen.
- GitHub Actions: nunca ejecutado (hay 4 jobs definidos).
- Playwright y capturas: la descarga de navegadores está bloqueada (cdn.playwright.dev, storage.googleapis.com). Existen specs y el script de capturas.
- Grype (descarga de su base de datos bloqueada) y Trivy en modo vulnerabilidades; NVD/EPSS/KEV en vivo; proveedor Anthropic.

## No implementado
Interfaz en español (la web está en inglés), escaneo de imágenes de contenedor, CSP con nonce (incompatible con páginas estáticas), recuperación de contraseña por correo,
cookie httpOnly, ZAP, SPDX, árbol de dependencias.

## Limitaciones conocidas
Fusión IaC Checkov/Trivy limitada a 17 pares; puntuaciones heurísticas; aislamiento por proceso; registro abierto.
