/**
 * Pre-deploy security & CI/CD checklist items.
 */

export const CHECKLIST_ITEMS = [
  {
    id: 'sec-gitignore',
    category: 'Seguridad',
    title: '.gitignore bloquea .env, node_modules/ y dist/',
    detail: 'Creado antes del primer commit para evitar fugas en el historial de Git.',
  },
  {
    id: 'sec-env-example',
    category: 'Seguridad',
    title: '.env.example solo contiene placeholders seguros',
    detail: 'Sin contraseñas, tokens reales ni claves privadas hardcodeadas.',
  },
  {
    id: 'sec-least-privilege',
    category: 'Seguridad',
    title: 'Workflow con permissions mínimos (OIDC sin PAT)',
    detail: 'permissions: {} global y pages: write / id-token: write solo en deploy.',
  },
  {
    id: 'sec-no-xss',
    category: 'Seguridad',
    title: 'Sin innerHTML con datos del usuario',
    detail: 'Uso estricto de textContent / createElement en renderizado dinámico.',
  },
  {
    id: 'ci-npm-ci',
    category: 'CI/CD',
    title: 'Instalación determinista con npm ci',
    detail: 'Respeta package-lock.json para evitar builds irreproducibles.',
  },
  {
    id: 'ci-test-gate',
    category: 'CI/CD',
    title: 'Tests y smoke check bloquean el deploy si fallan',
    detail: 'El job deploy depende de ci (needs: ci) y solo corre en main.',
  },
  {
    id: 'ci-pages-source',
    category: 'CI/CD',
    title: 'GitHub Pages configurado con Source: GitHub Actions',
    detail: 'Ajustado en Settings -> Pages del repositorio.',
  },
  {
    id: 'ord-readme',
    category: 'Orden',
    title: 'README.md incluye enlace público y arquitectura',
    detail: 'Documenta decisiones técnicas, cómo ejecutar local y evidencias.',
  },
  {
    id: 'ord-evidence',
    category: 'Orden',
    title: 'Capturas listas (Actions en verde y web pública)',
    detail: 'Historial de ejecuciones visible para la sustentación.',
  },
];

/**
 * Calculate completion summary for checklist items.
 * @param {Record<string, boolean>} state
 * @param {typeof CHECKLIST_ITEMS} items
 */
export function calculateChecklistProgress(state, items = CHECKLIST_ITEMS) {
  const total = items.length;
  const completed = items.filter((item) => Boolean(state?.[item.id])).length;
  const percent = total === 0 ? 0 : Math.round((completed / total) * 100);
  return { completed, total, percent };
}
