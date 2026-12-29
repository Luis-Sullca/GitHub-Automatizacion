import '@fontsource/inter/latin-400.css';
import '@fontsource/inter/latin-600.css';
import '@fontsource/inter/latin-700.css';
import '@fontsource/jetbrains-mono/latin-400.css';
import '@fontsource/jetbrains-mono/latin-700.css';
import './style.css';
import {
  auditEnv,
  RECOMMENDED_GITIGNORE,
  MAX_ENV_LINE_COUNT,
  validateEnvFileMeta,
  sanitizeImportedText,
} from './lib/auditor.js';
import { CHECKLIST_ITEMS, calculateChecklistProgress } from './lib/checklist.js';

const STORAGE_KEY = 'envguard_checklist_v1';

// Clearly synthetic sample values (constructed safely so secret scanners never flag this file).
const SAMPLE_ENV = [
  '# Configuración general',
  'VITE_APP_NAME=Portal Demo CI/CD',
  'PORT=3000',
  'DEBUG=false',
  'APP_URL=https://mi-proyecto.ejemplo.dev',
  'CONTACT_EMAIL=admin@mi-empresa.dev',
  '',
  '# Riesgos simulados para demostrar el auditor',
  'DATABASE_URL=postgres://admin:ClaveDePrueba123@db.internal:5432/appdb',
  'JWT_SECRET=mi_secreto_de_demo_no_subir_a_git_987654',
  'VITE_API_TOKEN=token_publico_peligroso_12345',
  'API_KEY=' + ['sk', 'demo1234567890abcdef'].join('-'),
  'APP_NAME=Mi App Sin Comillas',
  'PORT=8080',
].join('\n');

const envInput = document.getElementById('env-input');
const envLineNumbers = document.getElementById('env-line-numbers');
const envOutput = document.getElementById('env-output');
const findingsList = document.getElementById('findings-list');
const gitignoreSnippet = document.getElementById('gitignore-snippet');

const statTotal = document.getElementById('stat-total');
const statHigh = document.getElementById('stat-high');
const statWarn = document.getElementById('stat-warn');
const statScore = document.getElementById('stat-score');

const envFileInput = document.getElementById('env-file-input');
const btnImportFile = document.getElementById('btn-import-file');
const btnLoadSample = document.getElementById('btn-load-sample');
const btnClear = document.getElementById('btn-clear');
const btnCopyExample = document.getElementById('btn-copy-example');
const btnDownloadExample = document.getElementById('btn-download-example');
const btnCopyGitignore = document.getElementById('btn-copy-gitignore');

const checklistList = document.getElementById('checklist-list');
const categoryFilter = document.getElementById('category-filter');
const btnResetChecklist = document.getElementById('btn-reset-checklist');
const checklistLabel = document.getElementById('checklist-label');
const checklistPct = document.getElementById('checklist-pct');
const checklistBarTrack = document.getElementById('checklist-bar-track');
const checklistBarFill = document.getElementById('checklist-bar-fill');

const toastEl = document.getElementById('toast');
let toastTimer = null;

function showToast(message) {
  toastEl.textContent = message;
  toastEl.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.hidden = true;
  }, 2400);
}

function loadChecklistState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

function saveChecklistState(state) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore storage quota or private mode restrictions.
  }
}

let checklistState = loadChecklistState();

function renderLineNumbers(findings) {
  const lineCount = Math.max(1, envInput.value.replace(/\r\n/g, '\n').split('\n').length);
  const severityByLine = new Map();

  for (const finding of findings) {
    const current = severityByLine.get(finding.line);
    if (finding.severity === 'high' || !current) {
      severityByLine.set(finding.line, finding.severity);
    }
  }

  const fragment = document.createDocumentFragment();
  for (let i = 1; i <= lineCount; i += 1) {
    const span = document.createElement('span');
    const sev = severityByLine.get(i);
    span.className = sev ? `line-num ${sev}` : 'line-num';
    span.textContent = String(i);
    fragment.appendChild(span);
  }

  envLineNumbers.replaceChildren(fragment);
  envLineNumbers.scrollTop = envInput.scrollTop;
}

function jumpToLine(lineNumber) {
  const lines = envInput.value.replace(/\r\n/g, '\n').split('\n');
  const targetIndex = Math.max(0, Math.min(lineNumber - 1, lines.length - 1));
  let start = 0;
  for (let i = 0; i < targetIndex; i += 1) {
    start += lines[i].length + 1;
  }
  const end = start + lines[targetIndex].length;

  envInput.focus();
  envInput.setSelectionRange(start, end);

  const computedLineHeight = parseFloat(getComputedStyle(envInput).lineHeight) || 21;
  const desiredScroll = Math.max(0, targetIndex * computedLineHeight - envInput.clientHeight / 3);
  envInput.scrollTop = desiredScroll;
  envLineNumbers.scrollTop = envInput.scrollTop;
}

function renderAudit() {
  const result = auditEnv(envInput.value);

  statTotal.textContent = String(result.variableCount);
  statHigh.textContent = String(result.highCount);
  statWarn.textContent = String(result.warnCount);
  statScore.textContent = `${result.score}%`;
  envOutput.value = result.exampleOutput;
  renderLineNumbers(result.findings);

  findingsList.replaceChildren();

  if (result.variableCount === 0 && result.findings.length === 0) {
    const li = document.createElement('li');
    li.className = 'finding-item';
    li.textContent = 'Pega un archivo .env o pulsa "Cargar ejemplo" para iniciar la auditoría.';
    findingsList.appendChild(li);
    return;
  }

  if (result.findings.length === 0) {
    const li = document.createElement('li');
    li.className = 'finding-item ok';
    li.textContent = 'Sin riesgos detectados. Tu archivo luce listo para compartir como .env.example.';
    findingsList.appendChild(li);
    return;
  }

  for (const finding of result.findings) {
    const li = document.createElement('li');
    li.className = `finding-item ${finding.severity} clickable`;
    li.title = `Ir a la línea ${finding.line}`;
    li.tabIndex = 0;
    li.addEventListener('click', () => jumpToLine(finding.line));
    li.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        jumpToLine(finding.line);
      }
    });

    const meta = document.createElement('div');
    meta.className = 'finding-meta';
    const level = finding.severity === 'high' ? 'ALTO' : 'AVISO';
    meta.textContent = `[${level}] Línea ${finding.line} · ${finding.key}`;

    const msg = document.createElement('span');
    msg.textContent = finding.message;

    li.append(meta, msg);
    findingsList.appendChild(li);
  }
}

function renderChecklist() {
  const filter = categoryFilter.value;
  const visibleItems =
    filter === 'all'
      ? CHECKLIST_ITEMS
      : CHECKLIST_ITEMS.filter((item) => item.category === filter);

  const progress = calculateChecklistProgress(checklistState, CHECKLIST_ITEMS);
  checklistLabel.textContent = `${progress.completed} de ${progress.total} completados`;
  checklistPct.textContent = `${progress.percent}%`;
  checklistBarFill.style.transform = `scaleX(${progress.percent / 100})`;
  checklistBarTrack.setAttribute('aria-valuenow', String(progress.percent));

  checklistList.replaceChildren();

  for (const item of visibleItems) {
    const isDone = Boolean(checklistState[item.id]);

    const li = document.createElement('li');
    const label = document.createElement('label');
    label.className = isDone ? 'check-card done' : 'check-card';

    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.checked = isDone;
    checkbox.addEventListener('change', () => {
      checklistState = { ...checklistState, [item.id]: checkbox.checked };
      saveChecklistState(checklistState);
      renderChecklist();
    });

    const content = document.createElement('div');
    const title = document.createElement('span');
    title.className = 'check-title';
    title.textContent = item.title;

    const detail = document.createElement('span');
    detail.className = 'check-detail';
    detail.textContent = item.detail;

    const tag = document.createElement('span');
    tag.className = 'check-tag';
    tag.textContent = item.category;

    content.append(title, detail, tag);
    label.append(checkbox, content);
    li.appendChild(label);
    checklistList.appendChild(li);
  }
}

async function copyText(text, successMsg) {
  if (!text.trim()) {
    showToast('No hay contenido para copiar.');
    return;
  }

  try {
    await navigator.clipboard.writeText(text);
    showToast(successMsg);
  } catch {
    showToast('No se pudo acceder al portapapeles.');
  }
}

function downloadEnvExample() {
  const content = envOutput.value;
  if (!content.trim()) {
    showToast('Genera primero un .env.example antes de descargar.');
    return;
  }

  const blob = new Blob([`${content}\n`], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = '.env.example';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  showToast('Archivo .env.example descargado.');
}

// Event listeners
envInput.addEventListener('input', renderAudit);
envInput.addEventListener('scroll', () => {
  envLineNumbers.scrollTop = envInput.scrollTop;
});

btnImportFile.addEventListener('click', () => {
  envFileInput.click();
});

envFileInput.addEventListener('change', async () => {
  const file = envFileInput.files?.[0];
  envFileInput.value = ''; // Allow re-importing the same file after editing it.
  if (!file) return;

  const check = validateEnvFileMeta(file);
  if (!check.ok) {
    showToast(check.reason);
    return;
  }

  try {
    const raw = await file.text();
    const { text, truncated } = sanitizeImportedText(raw);
    envInput.value = text;
    renderAudit();
    showToast(
      truncated
        ? `Archivo importado (limitado a ${MAX_ENV_LINE_COUNT} líneas).`
        : 'Archivo importado localmente (sin subirse a ningún servidor).',
    );
  } catch {
    showToast('No se pudo leer el archivo local.');
  }
});

btnLoadSample.addEventListener('click', () => {
  envInput.value = SAMPLE_ENV;
  renderAudit();
  showToast('Ejemplo cargado.');
});

btnClear.addEventListener('click', () => {
  envInput.value = '';
  renderAudit();
  showToast('Editor limpio.');
});

btnCopyExample.addEventListener('click', () => {
  copyText(envOutput.value, '.env.example copiado al portapapeles.');
});

btnDownloadExample.addEventListener('click', downloadEnvExample);

btnCopyGitignore.addEventListener('click', () => {
  copyText(RECOMMENDED_GITIGNORE, 'Reglas de .gitignore copiadas.');
});

categoryFilter.addEventListener('change', renderChecklist);

btnResetChecklist.addEventListener('click', () => {
  checklistState = {};
  saveChecklistState(checklistState);
  renderChecklist();
  showToast('Checklist reiniciado.');
});

// Initial render
gitignoreSnippet.textContent = RECOMMENDED_GITIGNORE;
envInput.value = SAMPLE_ENV;
renderAudit();
renderChecklist();
