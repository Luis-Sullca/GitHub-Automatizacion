import test from 'node:test';
import assert from 'node:assert/strict';

import {
  auditEnv,
  isPlaceholderValue,
  parseEnv,
  unquoteValue,
  MAX_ENV_FILE_BYTES,
  MAX_ENV_LINE_COUNT,
  validateEnvFileMeta,
  sanitizeImportedText,
} from '../src/lib/auditor.js';
import { CHECKLIST_ITEMS, calculateChecklistProgress } from '../src/lib/checklist.js';

test('unquoteValue strips matching single or double quotes', () => {
  assert.equal(unquoteValue('"hello"'), 'hello');
  assert.equal(unquoteValue("'world'"), 'world');
  assert.equal(unquoteValue('plain'), 'plain');
  assert.equal(unquoteValue('"mismatch\''), '"mismatch\'');
});

test('isPlaceholderValue recognizes safe placeholders and rejects real-looking values', () => {
  assert.equal(isPlaceholderValue(''), true);
  assert.equal(isPlaceholderValue('YOUR_API_KEY_HERE'), true);
  assert.equal(isPlaceholderValue('https://example.com'), true);
  assert.equal(isPlaceholderValue('user@example.com'), true);
  assert.equal(isPlaceholderValue('superSecretValue987654'), false);
});

test('parseEnv preserves comments, blanks, variables, and flags invalid lines', () => {
  const input = [
    '# Comment',
    '',
    'PORT=3000',
    'export APP_ENV="production"',
    'INVALID_LINE_WITHOUT_EQUALS',
  ].join('\n');

  const entries = parseEnv(input);
  assert.equal(entries[0].type, 'comment');
  assert.equal(entries[1].type, 'blank');
  assert.equal(entries[2].type, 'variable');
  assert.equal(entries[2].key, 'PORT');
  assert.equal(entries[3].key, 'APP_ENV');
  assert.equal(entries[3].value, 'production');
  assert.equal(entries[4].type, 'invalid');
});

test('auditEnv detects high-risk secrets, public prefix exposure, duplicates, and unquoted spaces', () => {
  // Synthetic test token assembled at runtime to avoid triggering secret scanners.
  const fakeSk = ['sk', 'test_synthetic_00000000000000'].join('_');
  const input = [
    'DATABASE_URL=postgres://admin:demoPass@db.local:5432/mydb',
    'VITE_SECRET_KEY=exposed_value_123',
    `API_KEY=${fakeSk}`,
    'APP_TITLE=My Unquoted App',
    'PORT=3000',
    'PORT=8080',
  ].join('\n');

  const result = auditEnv(input);
  assert.equal(result.variableCount, 6);
  assert.ok(result.highCount >= 3, `Expected at least 3 high findings, got ${result.highCount}`);
  assert.ok(result.warnCount >= 2, `Expected at least 2 warnings, got ${result.warnCount}`);
  assert.ok(result.score < 50, `Expected low hygiene score, got ${result.score}`);

  // Sanitized output must never leak the original secret values.
  assert.ok(!result.exampleOutput.includes('demoPass'));
  assert.ok(!result.exampleOutput.includes('exposed_value_123'));
  assert.ok(!result.exampleOutput.includes(fakeSk));
  assert.ok(result.exampleOutput.includes('DATABASE_URL="postgres://user:password@localhost:5432/dbname"'));
});

test('auditEnv returns 100% score for clean placeholder .env.example', () => {
  const input = [
    '# Safe config',
    'VITE_APP_NAME=""',
    'VITE_SITE_URL="https://example.com"',
    'API_SECRET="YOUR_API_SECRET_HERE"',
    'PORT=3000',
  ].join('\n');

  const result = auditEnv(input);
  assert.equal(result.highCount, 0);
  assert.equal(result.warnCount, 0);
  assert.equal(result.score, 100);
});

test('calculateChecklistProgress computes accurate completion percentage', () => {
  assert.deepEqual(calculateChecklistProgress({}), {
    completed: 0,
    total: CHECKLIST_ITEMS.length,
    percent: 0,
  });

  const partial = {
    [CHECKLIST_ITEMS[0].id]: true,
    [CHECKLIST_ITEMS[1].id]: true,
  };
  const summary = calculateChecklistProgress(partial);
  assert.equal(summary.completed, 2);
  assert.equal(summary.total, CHECKLIST_ITEMS.length);
  assert.equal(summary.percent, Math.round((2 / CHECKLIST_ITEMS.length) * 100));
});

test('validateEnvFileMeta enforces size guards for safe client-side import', () => {
  assert.equal(validateEnvFileMeta(null).ok, false);
  assert.equal(validateEnvFileMeta({ name: 'empty.env', size: 0 }).ok, false);
  assert.equal(validateEnvFileMeta({ name: 'huge.env', size: MAX_ENV_FILE_BYTES + 1 }).ok, false);
  assert.equal(validateEnvFileMeta({ name: '.env', size: 1024 }).ok, true);
});

test('sanitizeImportedText strips null bytes and caps excessive line counts', () => {
  const clean = sanitizeImportedText('A=1\0\r\nB=2');
  assert.equal(clean.text, 'A=1\nB=2');
  assert.equal(clean.truncated, false);

  const manyLines = Array.from({ length: MAX_ENV_LINE_COUNT + 20 }, (_, i) => `K${i}=v`).join('\n');
  const capped = sanitizeImportedText(manyLines);
  assert.equal(capped.truncated, true);
  assert.equal(capped.text.split('\n').length, MAX_ENV_LINE_COUNT);
});
