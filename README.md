# EnvGuard — Auditor `.env` y Checklist Pre-Deploy

Herramienta web estática (100% en el navegador) que analiza archivos `.env` en busca de posibles secretos expuestos, genera un `.env.example` sanitizado descargable y ofrece un checklist de seguridad pre-deploy persistido en `localStorage`.

- **Web pública (GitHub Pages):** https://luis-sullca.github.io/GitHub-Automatizacion/
- **Repositorio:** https://github.com/Luis-Sullca/GitHub-Automatizacion
- **Flujo CI/CD:** GitHub Actions (`.github/workflows/ci-cd.yml`)

## Arquitectura del pipeline CI/CD

```text
Push / Pull Request -> main
        │
        ▼
  ┌─────────────────────────┐
  │ Job: ci (Test & Build)  │
  │  1. npm ci              │
  │  2. npm test (node)     │
  │  3. npm run build       │
  │  4. npm run smoke       │
  └───────────┬─────────────┘
              │ (solo push a main)
              ▼
  ┌─────────────────────────┐
  │ Job: deploy             │
  │  OIDC -> GitHub Pages   │
  └─────────────────────────┘
```

## Decisiones técnicas y trade-offs

| Decisión | Elección | Motivo / Trade-off |
|---|---|---|
| Hosting | GitHub Pages + Actions | Costo $0, alta disponibilidad, sin tokens externos (usa OIDC nativo). |
| Stack | Vite + Vanilla JS | Cero dependencias de runtime, bundle mínimo, CI rápido y superficie de ataque mínima. |
| Testing | `node --test` nativo | Tests unitarios reales sin instalar frameworks adicionales. |
| Seguridad UI | `textContent` / `createElement` | Evita vulnerabilidades XSS incluso si se pegan etiquetas HTML en el editor. |
| Permisos CI | `permissions: {}` global | Principio de mínimo privilegio; `pages: write` e `id-token: write` solo en `deploy`. |
| Pinning Actions | Tags mayores (`@v4`, `@v3`) | Trade-off de legibilidad vs. SHA pinning estricto usado en entornos empresariales regulados. |

## Ejecución local

```bash
npm ci
npm test
npm run dev
```

Para validar el build de producción y el smoke test:

```bash
npm run build
npm run smoke
```

## Variables de entorno

El proyecto no requiere secretos ni backend. Consulta [`.env.example`](./.env.example) para ver las variables públicas ilustrativas.

## Entregables verificados (Opción 2)

- [x] Enlace al repositorio en GitHub.
- [x] Workflow en `.github/workflows/ci-cd.yml` con validación, build, smoke test y publicación automática.
- [x] Archivo `.env.example` y `.gitignore` sin credenciales expuestas.
- [x] Activar en GitHub: **Settings → Pages → Source: GitHub Actions**.
- [x] Captura de la pestaña **Actions** en verde y de la URL pública activa.
