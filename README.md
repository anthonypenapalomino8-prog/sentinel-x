<div align="center">

# SENTINEL X

**Plataforma de inteligencia de ciberseguridad y gestión de vulnerabilidades para equipos defensivos.**
Reúne hallazgos de escáneres reales, los relaciona con los activos y servicios de negocio a los que afectan y prioriza la remediación con un razonamiento que puedes inspeccionar.

`FastAPI` · `Next.js 16` · `PostgreSQL 16` · `Celery + Redis` · `Bandit` · `Semgrep` · `Gitleaks` · `Checkov` · `Trivy` · `npm audit` · `pip-audit`

</div>

> **Estado: 0.6.0.** Solo se declara como funcional lo que una prueba o una ejecución real ha comprobado. La sección [Verificación](#verificación) separa lo verificado de lo escrito pero no ejecutado.
> Para uso **autorizado y defensivo**: no contiene automatización de explotación, ataques de credenciales ni evasión.

## El problema

Un equipo de seguridad recibe miles de hallazgos de herramientas distintas, con severidades incomparables y sin contexto: una librería vulnerable en una herramienta interna
no pesa igual que la misma librería en el servicio que procesa pagos. SENTINEL X no cuenta vulnerabilidades: **modela la relación entre activos, componentes y hallazgos** y explica por qué algo es prioritario.

## Funcionalidades

| Área | Qué hace |
|---|---|
| **Escáneres reales** | Bandit, Semgrep (reglas Python y JS/TS offline), Gitleaks, pip-audit, npm audit, Checkov, Trivy (IaC). Grype: analizador listo, escaneo sin verificar. |
| **Priorización explicable** | Puntuación 0-100 (nunca presentada como CVSS) con cada factor listado: severidad/CVSS, EPSS, CISA KEV, criticidad, exposición y confianza. Hereda criticidad por las relaciones entre activos. |
| **Honestidad de evidencia** | Distingue hallazgo confirmado, exposición potencial (paquete vulnerable sin alcance verificado) e hipótesis sin verificar. |
| **Remediación** | Máquina de estados, aceptar riesgo exige justificación y admin, asignación, vencimientos, historial inmutable, evidencias adjuntas y **verificación por reescaneo** (solo pasa si ningún escáner sigue reportando el hallazgo). |
| **Superficie de ataque autorizada** | Solo dominios con atestación de un admin; lista cerrada de puertos, anti-SSRF, límite de frecuencia, análisis de certificado TLS e historial de exposición. |
| **Inteligencia de vulnerabilidades** | Lectores de NVD, FIRST EPSS y CISA KEV con fuente y fecha por campo; si faltan datos se dice, no se inventan. |
| **SBOM** | CycloneDX 1.5 (dependencias directas y transitivas). |
| **Colas** | Escaneos asíncronos con pool de hilos o **Celery + Redis** (proceso worker separado). |
| **Seguridad de la cuenta** | JWT revocable, TOTP con códigos de un solo uso y de recuperación, RBAC, aislamiento estricto por organización. |
| **Analista de IA** | Modo demostración determinista (sin claves). Responde solo con hallazgos almacenados, cita IDs reales, elimina citas no fundamentadas y nunca ejecuta cambios. |
| **Informes y operación** | PDF ejecutivo (9 secciones) y CSV, auditoría, logs JSON con id de petición, telemetría de fiabilidad de escáneres. |

## Arquitectura

```mermaid
flowchart LR
  U[Navegador<br/>Next.js 16] -- JWT --> API[FastAPI<br/>RBAC + aislamiento por organización]
  API --> DB[(PostgreSQL 16<br/>o SQLite)]
  API -- encola --> R[(Redis)]
  R --> W[Worker Celery]
  API -. modo hilos .-> T[Pool de hilos]
  W & T --> S{{Escáneres<br/>subprocesos restringidos}}
  S --> N[Normalización · deduplicación · redacción de secretos]
  N --> DB
  API --> RISK[Motor de riesgo<br/>puntuación + propagación]
  API --> INTEL[NVD · EPSS · KEV]
  API --> AI[Analista IA<br/>recuperación acotada + guardia de citas]
```

```mermaid
sequenceDiagram
  participant A as Analista
  participant API as API
  participant Q as Cola
  participant S as Escáner
  A->>API: POST /scan-jobs (ruta)
  API->>API: valida alcance y symlinks
  API->>Q: encola trabajo (estado en BD)
  Q->>S: ejecuta sin shell, entorno limpio, límites
  S-->>API: resultados normalizados y redactados
  API->>API: deduplica, reabre o verifica arreglos
  A->>API: GET /risk/priorities
  API-->>A: ranking con razones y evidencia
```

Decisiones de diseño documentadas en [`docs/adr`](docs/adr/README.md) y [`ARQUITECTURA.md`](ARQUITECTURA.md); modelo de datos en [`docs/DATA_MODEL.md`](docs/DATA_MODEL.md); API en [`docs/API.md`](docs/API.md).

## Instalación y ejecución local

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r backend/requirements.txt -r backend/requirements-dev.txt bandit==1.9.4 pip-audit==2.10.1
python3 -m venv .tools && .tools/bin/pip install semgrep==1.190.0 checkov==3.2.334   # + binarios gitleaks, trivy, grype en .tools/bin
cp backend/.env.example backend/.env && cp frontend/.env.example frontend/.env.local   # ajusta SENTINEL_JWT_SECRET
python samples/prepare.py && python scripts/seed_demo.py            # organización ficticia con salida real de escáneres
cd backend && alembic upgrade head && uvicorn app.main:app          # API en :8000 (documentación interactiva en /docs)
cd ../frontend && npm ci && npm run dev                              # web en :3000
```
Credenciales de la demo (solo local): `admin@northwind.demo` / `demo-password-123456`. Más detalle en [`docs/DEMO_GUIDE.md`](docs/DEMO_GUIDE.md).

## Ejecución con Docker

```bash
export POSTGRES_PASSWORD=... SENTINEL_JWT_SECRET=$(python3 -c "import secrets;print(secrets.token_urlsafe(48))")
docker compose up --build        # db, redis, worker Celery, api y web
```
> **No verificado:** el Compose y los Dockerfile están escritos pero **no se han podido construir** (ver [Verificación](#verificación)). Pruébalos antes de confiar en ellos.

## Pruebas

```bash
cd backend && python -m pytest -q                                                    # SQLite
SENTINEL_DATABASE_URL=postgresql+psycopg://user:pass@localhost/db python -m pytest -q # PostgreSQL
SENTINEL_TEST_REDIS_URL=redis://localhost:6379/0 python -m pytest tests/test_celery.py # worker Celery real
cd ../frontend && npm test && npm run typecheck && npm run build && npm audit --omit=dev
```
Las pruebas de integración ejecutan los escáneres reales y se omiten (con motivo) si la herramienta no está instalada.

## Verificación

**Comprobado ejecutándolo en el entorno de desarrollo:** 148 pruebas del backend en SQLite y en PostgreSQL 16 reales; worker Celery real con broker Redis real; ejecuciones reales de Bandit, Semgrep,
Gitleaks, pip-audit, npm audit, Checkov y Trivy; servidor TLS local para el módulo de superficie; migraciones 0001-0007 (aplicar, deriva, bajar); 8 pruebas unitarias del frontend;
compilación de producción; `npm audit` sin vulnerabilidades; Gitleaks sin hallazgos en todo el historial.

**Escrito pero no ejecutado (por límites del entorno, no del código):** construcción de imágenes Docker y Compose (registro de contenedores bloqueado), GitHub Actions, escaneos de Grype y de
vulnerabilidades de Trivy (descarga de sus bases de datos bloqueada), NVD/EPSS/KEV en vivo, proveedor Anthropic, pruebas E2E con Playwright y capturas (descarga de navegadores bloqueada).

## Capturas de pantalla

Aún no incluidas: el entorno de desarrollo no pudo instalar un navegador. Se generan con un script que usa la interfaz real y la demo sembrada: [`docs/screenshots/README.md`](docs/screenshots/README.md).

## Seguridad

Auditoría completa en [`AUDITORIA.md`](AUDITORIA.md) (4 vulnerabilidades y 3 problemas de dependencias corregidos, con pruebas de regresión). Modelo de amenazas en [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
Los escáneres corren sin shell, con entorno limpio, límites y tiempo máximo, y se rechazan áreas de trabajo con enlaces simbólicos que salgan de ellas. No escanees código hostil en producción: el aislamiento es por proceso, no por contenedor.

## Estructura del proyecto

```
backend/app/   api/ (rutas)  services/ (escaneo, jobs, inteligencia, superficie, IA)  scanners/ (adaptadores)  risk/ (puntuación)  migrations/
frontend/src/  app/ (20 páginas)  components/  lib/
samples/       código e infraestructura intencionadamente vulnerables (datos falsos)
docs/          ADRs, API, modelo de datos, amenazas, puntuación, escáneres
e2e/           especificaciones Playwright (sin ejecutar)       scripts/  datos de demostración
```

## Hoja de ruta

Interfaz en español (hoy en inglés) · capturas y E2E reales · verificar Docker/Compose · escaneo de imágenes de contenedor (Trivy/Grype) · CSP con nonce (requiere renderizado dinámico) ·
cookie httpOnly en lugar de `sessionStorage` · recuperación de contraseña · ZAP bajo el sistema de alcances · exportación SPDX. Detalle en [`NEXT_STEPS.md`](NEXT_STEPS.md).

## Limitaciones conocidas

La interfaz web está en inglés. La fusión de reglas de IaC entre Checkov y Trivy cubre 17 pares verificados; el resto puede aparecer duplicado. Las puntuaciones son heurísticas sin calibración empírica.
Aislamiento por proceso, no por contenedor. Registro abierto. Sin recuperación de contraseña por correo.

## Contribuir

Lee [`CONTRIBUTING.md`](CONTRIBUTING.md): toda integración nueva debe redactar secretos, tratar los códigos de salida de forma explícita (un fallo nunca es "limpio") y traer pruebas con ejecución real. Licencia [MIT](LICENSE).
