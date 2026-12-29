/**
 * EnvGuard - Pure .env auditing and sanitization module.
 * Runs 100% client-side (or under Node for unit tests). Zero external dependencies.
 */

const SECRET_VALUE_PATTERNS = [
  {
    id: 'private-key',
    label: 'Clave privada detectada (PEM)',
    regex: /BEGIN\s+[A-Z0-9\s]*PRIVATE KEY/,
  },
  {
    id: 'aws-access-key',
    label: 'Posible AWS Access Key ID',
    regex: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    id: 'github-token',
    label: 'Posible token de GitHub',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  },
  {
    id: 'openai-key',
    label: 'Posible API key tipo sk-',
    regex: /\bsk-[A-Za-z0-9_-]{16,}\b/,
  },
  {
    id: 'google-api-key',
    label: 'Posible Google API Key',
    regex: /\bAIza[0-9A-Za-z_-]{20,}\b/,
  },
  {
    id: 'stripe-key',
    label: 'Posible clave secreta de Stripe',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b/,
  },
  {
    id: 'slack-token',
    label: 'Posible token de Slack',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/,
  },
  {
    id: 'jwt-token',
    label: 'Posible token JWT hardcodeado',
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
  },
  {
    id: 'db-url-credentials',
    label: 'URI de base de datos con contraseña embebida',
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@/i,
  },
];

const SENSITIVE_KEY_REGEX =
  /(SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_?KEY|CLIENT_?SECRET|ACCESS_?KEY|AUTH_?KEY|CREDENTIALS?)/i;

const PUBLIC_PREFIX_REGEX = /^(VITE_|NEXT_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_)/i;

const PLACEHOLDER_REGEX =
  /^(?:|your[_-]?.*|replace[_-]?.*|example.*|changeme|placeholder|<.*>|xxx+|\.\.\.|\*+)$/i;

export const RECOMMENDED_GITIGNORE = `# Environment files
.env
.env.local
.env.*.local
!.env.example`;

export const MAX_ENV_FILE_BYTES = 100 * 1024; // 100 KB
export const MAX_ENV_LINE_COUNT = 500;

/**
 * Validate metadata of an imported local .env file before reading it into memory.
 * Protects the browser against oversized/DoS inputs without trusting file extensions blindly.
 * @param {{ name?: string, size?: number }} fileMeta
 * @returns {{ ok: boolean, reason?: string }}
 */
export function validateEnvFileMeta(fileMeta) {
  if (!fileMeta || typeof fileMeta.size !== 'number') {
    return { ok: false, reason: 'No se pudo leer el archivo seleccionado.' };
  }

  if (fileMeta.size === 0) {
    return { ok: false, reason: 'El archivo está vacío.' };
  }

  if (fileMeta.size > MAX_ENV_FILE_BYTES) {
    const kb = Math.round(MAX_ENV_FILE_BYTES / 1024);
    return {
      ok: false,
      reason: `Archivo demasiado grande (${Math.ceil(fileMeta.size / 1024)} KB). Límite seguro: ${kb} KB.`,
    };
  }

  return { ok: true };
}

/**
 * Normalize line endings and cap line count to avoid UI freezes or ReDoS-like pressure.
 * @param {string} rawText
 * @returns {{ text: string, truncated: boolean }}
 */
export function sanitizeImportedText(rawText) {
  const normalized = String(rawText ?? '').replace(/\u0000/g, '').replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (lines.length <= MAX_ENV_LINE_COUNT) {
    return { text: normalized, truncated: false };
  }
  return {
    text: lines.slice(0, MAX_ENV_LINE_COUNT).join('\n'),
    truncated: true,
  };
}

/**
 * Strip surrounding single or double quotes from a value.
 * @param {string} raw
 * @returns {string}
 */
export function unquoteValue(raw) {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Check whether a value looks like a safe placeholder instead of a real credential.
 * @param {string} value
 * @returns {boolean}
 */
export function isPlaceholderValue(value) {
  const v = value.trim();
  if (!v) return true;
  if (PLACEHOLDER_REGEX.test(v)) return true;
  if (/^https?:\/\/(?:example\.com|localhost|127\.0\.0\.1)/i.test(v)) return true;
  if (/^[^@\s]+@example\.(?:com|org|net)$/i.test(v)) return true;
  return false;
}

/**
 * Parse raw .env text into structured lines preserving comments and blank lines.
 * @param {string} rawText
 */
export function parseEnv(rawText) {
  const lines = String(rawText ?? '').replace(/\r\n/g, '\n').split('\n');
  const entries = [];

  lines.forEach((rawLine, index) => {
    const lineNumber = index + 1;
    const trimmed = rawLine.trim();

    if (!trimmed) {
      entries.push({ type: 'blank', rawLine, lineNumber });
      return;
    }

    if (trimmed.startsWith('#')) {
      entries.push({ type: 'comment', rawLine, lineNumber });
      return;
    }

    const eqIndex = rawLine.indexOf('=');
    if (eqIndex === -1) {
      entries.push({ type: 'invalid', rawLine, lineNumber });
      return;
    }

    const key = rawLine.slice(0, eqIndex).replace(/^export\s+/, '').trim();
    const rawValue = rawLine.slice(eqIndex + 1).trim();
    const value = unquoteValue(rawValue);

    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      entries.push({ type: 'invalid', rawLine, lineNumber, key });
      return;
    }

    entries.push({
      type: 'variable',
      rawLine,
      lineNumber,
      key,
      rawValue,
      value,
    });
  });

  return entries;
}

/**
 * Generate a safe placeholder value for .env.example.
 * @param {string} key
 * @param {string} value
 * @returns {string}
 */
function buildPlaceholder(key, value) {
  if (/^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis):\/\//i.test(value)) {
    const protocol = value.split('://')[0];
    return `"${protocol}://user:password@localhost:5432/dbname"`;
  }

  if (/^https?:\/\//i.test(value)) {
    return '"https://example.com"';
  }

  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
    return '"contact@example.com"';
  }

  if (SENSITIVE_KEY_REGEX.test(key) || SECRET_VALUE_PATTERNS.some((p) => p.regex.test(value))) {
    return `"YOUR_${key}_HERE"`;
  }

  if (/^(true|false)$/i.test(value)) {
    return value.toLowerCase();
  }

  if (/^\d+$/.test(value)) {
    return /PORT/i.test(key) ? value : '0';
  }

  if (isPlaceholderValue(value)) {
    return value ? `"${value}"` : '""';
  }

  return `"YOUR_${key}_HERE"`;
}

/**
 * Audit a raw .env string and produce findings, summary metrics, and a sanitized .env.example.
 * @param {string} rawText
 */
export function auditEnv(rawText) {
  const entries = parseEnv(rawText);
  const findings = [];
  const seenKeys = new Map();
  const exampleLines = [];

  let variableCount = 0;

  for (const entry of entries) {
    if (entry.type === 'blank' || entry.type === 'comment') {
      exampleLines.push(entry.rawLine);
      continue;
    }

    if (entry.type === 'invalid') {
      findings.push({
        severity: 'warn',
        line: entry.lineNumber,
        key: entry.key || '(sin clave)',
        message: 'Línea con sintaxis inválida; se esperaba CLAVE=VALOR.',
      });
      exampleLines.push(`# [Revisar línea ${entry.lineNumber}] ${entry.rawLine}`);
      continue;
    }

    variableCount += 1;
    const { key, value, rawValue, lineNumber } = entry;

    if (seenKeys.has(key)) {
      findings.push({
        severity: 'warn',
        line: lineNumber,
        key,
        message: `Variable duplicada (definida antes en línea ${seenKeys.get(key)}).`,
      });
    } else {
      seenKeys.set(key, lineNumber);
    }

    if (PUBLIC_PREFIX_REGEX.test(key) && SENSITIVE_KEY_REGEX.test(key)) {
      findings.push({
        severity: 'high',
        line: lineNumber,
        key,
        message:
          'Variable sensible expuesta al navegador por prefijo público (VITE_/NEXT_PUBLIC_/REACT_APP_). Muévela al backend.',
      });
    }

    let matchedPattern = false;
    for (const pattern of SECRET_VALUE_PATTERNS) {
      if (pattern.regex.test(value)) {
        matchedPattern = true;
        findings.push({
          severity: 'high',
          line: lineNumber,
          key,
          message: pattern.label,
        });
      }
    }

    if (!matchedPattern && SENSITIVE_KEY_REGEX.test(key) && !isPlaceholderValue(value)) {
      findings.push({
        severity: 'high',
        line: lineNumber,
        key,
        message: 'Nombre sensible con valor no genérico. No debe subirse al repositorio.',
      });
    }

    const isQuoted =
      (rawValue.startsWith('"') && rawValue.endsWith('"')) ||
      (rawValue.startsWith("'") && rawValue.endsWith("'"));

    if (!isQuoted && /\s/.test(value)) {
      findings.push({
        severity: 'warn',
        line: lineNumber,
        key,
        message: 'Valor con espacios sin comillas; podría truncarse al cargar el archivo.',
      });
    }

    exampleLines.push(`${key}=${buildPlaceholder(key, value)}`);
  }

  const highCount = findings.filter((f) => f.severity === 'high').length;
  const warnCount = findings.filter((f) => f.severity === 'warn').length;

  const penalty = highCount * 25 + warnCount * 8;
  const score = Math.max(0, 100 - penalty);

  return {
    variableCount,
    highCount,
    warnCount,
    score,
    findings,
    exampleOutput: exampleLines.join('\n').trim(),
  };
}
