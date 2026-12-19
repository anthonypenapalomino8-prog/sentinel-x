# Informe de auditoría de seguridad: SENTINEL X 0.5.0 → 0.6.0

Alcance: backend (FastAPI), frontend (Next.js), migraciones, dependencias, CI y Docker. Método: lectura del código de los flujos críticos,
reproducción empírica cuando fue posible y pruebas de regresión. Solo se listan hallazgos que se pudieron justificar.

## Vulnerabilidades corregidas
| ID | Severidad | Hallazgo | Evidencia | Corrección |
|---|---|---|---|---|
| A-01 | Alta | Los escáneres seguían enlaces simbólicos que apuntan fuera del área de trabajo autorizada. Un repositorio no confiable podía hacer que Bandit analizara (y mostrara fragmentos de) archivos ajenos. | **Reproducido**: Bandit devolvió B105/B404/B602 de un archivo externo vía symlink; `validate_scan_path` lo aceptó. | `assert_no_escaping_symlinks` rechaza cualquier árbol con un symlink cuyo destino real salga del directorio (también anidado). Aplica a escaneos, trabajos y SBOM. |
| A-02 | Media | bcrypt ignora todo lo posterior a 72 bytes: dos contraseñas largas con el mismo prefijo eran intercambiables (se permitían hasta 128 caracteres). | Comportamiento documentado de bcrypt; test que lo demuestra. | Prehash SHA-256 + base64 antes de bcrypt. |
| A-03 | Baja | Enumeración de usuarios por tiempo de respuesta: si el correo no existía no se calculaba ningún hash. | Lectura del flujo de login. | Se verifica contra un hash ficticio con el mismo coste. |
| A-04 | Media | Los intentos de contraseña/TOTP solo se limitaban por (IP, correo): un ataque distribuido por muchas IP no tenía freno por cuenta. | Lectura del limitador. | Límite adicional por cuenta (20 intentos/15 min) y memoria acotada del limitador. |
| D-01 | Alta (dependencia) | Next.js 14.2.x tenía avisos críticos (incluida ejecución remota) según `npm audit`. | `npm audit`: 1 crítica, 1 alta. | Next 16.5.3 + React 19; ahora 0 vulnerabilidades. |
| D-03 | Alta (dependencia) | Dependencias del backend con vulnerabilidades publicadas: **PyJWT 2.10.1** (autenticación), **python-multipart 0.0.20** (subida de archivos), **cryptography 43.0.3** (TLS y cifrado MFA) y pytest 8.3.4 (solo desarrollo). | `pip-audit` sobre `requirements.txt` con las herramientas del propio proyecto: 4 paquetes afectados. | PyJWT 2.15.0, python-multipart 0.0.31, cryptography 50.0.2, pytest 9.0.3. `pip-audit` = 0 paquetes vulnerables; suite completa repetida. |
| D-02 | Media | `redis-py` 5.2.1 incompatible con el `kombu` instalado (el broker no funcionaba). | Excepción reproducida. | Fijado `redis==6.4.0`. |

## Revisado sin hallazgos
Aislamiento por organización (todas las consultas filtran por `organization_id`, 404 a no miembros, pruebas cruzadas por módulo); SQL (solo ORM,
`ilike` con comodines neutralizados); adjuntos (tipo por bytes, límite de tamaño y número, nombre saneado, `nosniff` y CSP sandbox en la descarga);
TOTP (secreto cifrado, un solo uso, recuperación hash, no se revela el estado MFA con contraseña errónea); CORS (lista explícita de orígenes);
manejo de errores (500 sin trazas, con id de correlación); auditoría (acciones sensibles registradas); migraciones (aplican en SQLite y PostgreSQL 16, sin deriva).

## Bandit sobre el propio backend
2 hallazgos de severidad media (B108, uso de `/tmp`): el valor por defecto de `scan_root` (solo desarrollo; producción lo fija por entorno y Docker usa `/workspaces`) y `HOME=/tmp` para los subprocesos de escáneres. Aceptados y documentados.

## Riesgos aceptados o pendientes (no son vulnerabilidades explotables hoy)
- El token JWT vive en `sessionStorage`: un XSS lo robaría. React escapa el contenido y no se usa `dangerouslySetInnerHTML`, pero la CSP conserva `unsafe-inline` para scripts.
  Mitigación futura: cookie httpOnly + CSRF.
- **CSP con nonce no es compatible** con la arquitectura actual: exige renderizado dinámico de todas las páginas y hoy se generan estáticas. Se deja documentado.
- Los escáneres están aislados por proceso, no por contenedor: no escanear código hostil en producción hasta ejecutar workers en contenedores.
- El registro es abierto (cualquiera crea una organización) y revela si un correo existe (409). Aceptable para el alcance actual.
- Sin recuperación de contraseña por correo.
