# NEXT STEPS (por prioridad)
1. Subir a GitHub (con autorización del propietario) y comprobar que los 4 jobs de CI salen en verde.
2. En una máquina con red completa: `docker compose up --build`, Playwright (`e2e/`), generar capturas (`docs/screenshots/README.md`), Grype/Trivy con base de datos.
3. **Traducir la interfaz al español** (20 páginas en `frontend/src/app`, `components/`, `lib/`): extraer cadenas a un diccionario `lib/i18n.ts` y actualizar las pruebas Vitest/E2E que buscan texto.
4. Escaneo de imágenes de contenedor (Trivy/Grype sobre tarball) y página de seguridad de contenedores.
5. Cookie httpOnly + CSRF en lugar de `sessionStorage`; recuperación de contraseña; CSP con nonce solo si se pasa a renderizado dinámico.
6. Cobertura de pruebas del frontend más allá de utilidades (componentes con Testing Library).
