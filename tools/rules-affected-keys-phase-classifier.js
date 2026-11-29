'use strict';

const fs = require('node:fs');

const TITLES = Object.freeze([
  'main: allowed profile, project, and field-form edits remain available',
  'main: adding unauthorized fields is denied',
  'main: removing unauthorized fields is denied',
  'main: sparse eligible actor cannot add privilege or re-add protected fields',
  'employee-link: allowed profile, project, and field-form edits remain available',
  'employee-link: adding unauthorized fields is denied',
  'employee-link: removing unauthorized fields is denied',
  'employee-link: sparse eligible actor cannot add privilege or re-add protected fields'
]);
const CLEANUP = '# PAL_RULES_AFFECTED_KEYS_FIXTURE_CLEANUP_COMPLETE';
const PREPARATION_STAGES = Object.freeze(['MODULE_GUARD_PASS', 'BEFORE_HOOK_ENTERED', 'MAIN_INITIALIZED',
  'MAIN_SEEDED', 'EMPLOYEE_LINK_INITIALIZED', 'EMPLOYEE_LINK_SEEDED', 'BEFORE_HOOK_COMPLETE']);
const AFTER_STAGES = Object.freeze(['AFTER_HOOK_ENTERED', 'AFTER_HOOK_COMPLETE']);
const STAGES = Object.freeze([...PREPARATION_STAGES, ...AFTER_STAGES]);
const POSITIVE_STEPS = Object.freeze(Array.from({ length: 24 }, (_, index) => String(index + 1)));
const RUN_DIAGNOSTICS = Object.freeze(['NONE', 'EXPRESSION_BUDGET', 'DOCUMENT_ACCESS_ERROR',
  'MISSING_FIELD', 'ORDINARY_DENIAL', 'UNCLASSIFIED']);

function classifyRunDiagnostic(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > 4194304 || text.includes('\0')) return 'UNCLASSIFIED';
  const specific = new Set();
  // Firebase documents the 1,000-expression limit; this is the emitted emulator diagnostic wording.
  if (/Unable to evaluate the expression as the maximum of 1000 expressions to evaluate has been reached\. for 'update' @ L\d+/.test(text)) {
    specific.add('EXPRESSION_BUDGET');
  }
  // Actual firebase-tools emulator diagnostic form (get/exists/getAfter/existsAfter); this does not claim the cause was a call-count limit.
  if (/Service call error\. Function: \[(?:get|exists|getAfter|existsAfter)\], Argument: \[path_value \{[^\r\n]{0,8192}\}\]\. for 'update' @ L\d+/.test(text)) {
    specific.add('DOCUMENT_ACCESS_ERROR');
  }
  // Actual firebase-tools emulator diagnostic form for a missing map property.
  if (/Property [A-Za-z_][A-Za-z0-9_]* is undefined on object\. for 'update' @ L\d+/.test(text)) {
    specific.add('MISSING_FIELD');
  }
  if (specific.size === 1) return [...specific][0];
  if (specific.size > 1) return 'UNCLASSIFIED';
  if (/false for 'update' @ L\d+/.test(text)) return 'ORDINARY_DENIAL';
  return 'UNCLASSIFIED';
}

function invalid() {
  return Object.freeze({ phase: 'INVALID', complete: false, valid: false, failed: 'UNKNOWN',
    positive: 'UNKNOWN', setup: 'UNKNOWN', cleanup: false, diagnostic: 'UNCLASSIFIED' });
}

function classify(text, exitCode) {
  const lines = String(text).split(/\r?\n/);
  const titles = lines.filter(line => line.startsWith('# Subtest: ')).map(line => line.slice(11));
  const outcomes = lines.filter(line => /^(?:not )?ok \d+ - /.test(line));
  const hasAnyNotOk = lines.some(line => /^not ok\b/.test(line));
  const cleanupCount = lines.filter(line => line === CLEANUP).length;
  const stagePrefix = '# PAL_RULES_AFFECTED_KEYS_STAGE=';
  const stages = lines.filter(line => line.startsWith(stagePrefix)).map(line => line.slice(stagePrefix.length));
  const preparationStages = stages.filter(stage => PREPARATION_STAGES.includes(stage));
  const afterStages = stages.filter(stage => AFTER_STAGES.includes(stage));
  const orderedStages = [...preparationStages, ...afterStages];
  const stageValid = stages.length <= STAGES.length && stages.length === orderedStages.length &&
    stages.every((stage, index) => stage === orderedStages[index]) &&
    preparationStages.every((stage, index) => stage === PREPARATION_STAGES[index]) &&
    afterStages.every((stage, index) => stage === AFTER_STAGES[index]);
  const positivePrefix = '# PAL_RULES_AFFECTED_KEYS_POSITIVE=';
  const positive = lines.filter(line => line.startsWith(positivePrefix)).map(line => line.slice(positivePrefix.length));
  const positiveIndices = positive.map(value => POSITIVE_STEPS.indexOf(value));
  const positiveValid = positive.length <= POSITIVE_STEPS.length && positiveIndices.every(index => index >= 0) &&
    positiveIndices.every((index, position) => position === 0 || index > positiveIndices[position - 1]);
  if (!stageValid || !positiveValid || cleanupCount > 1) return invalid();
  const failedRows = lines.filter(line => /^not ok\b/.test(line));
  const failed = [];
  for (const row of failedRows) {
    const match = /^not ok ([1-8]) - (.+)$/.exec(row);
    if (!match || match[2] !== TITLES[Number(match[1]) - 1]) return invalid();
    failed.push(Number(match[1]));
  }
  if (new Set(failed).size !== failed.length) return invalid();
  const exactTitles = titles.length === TITLES.length && titles.every((title, index) => title === TITLES[index]);
  const exactOutcomes = outcomes.length === TITLES.length &&
    outcomes.every((line, index) => line === `ok ${index + 1} - ${TITLES[index]}`);
  const expectedSummary = ['1..8', '# tests 8', '# suites 0', '# pass 8', '# fail 0',
    '# cancelled 0', '# skipped 0', '# todo 0'];
  const summaryFamily = lines.filter(line => /^\d+\.\.\d+$/.test(line) ||
    /^# (?:tests|suites|pass|fail|cancelled|skipped|todo)\b/.test(line));
  const summaryKeys = summaryFamily.map(line => /^\d+\.\.\d+$/.test(line) ? 'plan' : line.split(' ')[1]);
  const summaryMalformed = new Set(summaryKeys).size !== summaryKeys.length || summaryFamily.some(line =>
    !/^\d+\.\.\d+$/.test(line) && !/^# (?:tests|suites|pass|fail|cancelled|skipped|todo) [0-8]$/.test(line));
  if (summaryMalformed) return invalid();
  const summary = summaryFamily.length === expectedSummary.length &&
    summaryFamily.every((line, index) => line === expectedSummary[index]);
  const success = exactTitles && exactOutcomes && !hasAnyNotOk && cleanupCount === 1 && summary &&
    preparationStages.length === PREPARATION_STAGES.length && afterStages.length === AFTER_STAGES.length &&
    positive.length === POSITIVE_STEPS.length;
  const setup = preparationStages.length === 0 ? 'NONE' : preparationStages.at(-1);
  const positiveRecord = positive.length === 0 ? 'NONE' : positive.join(',');
  if (success && Number(exitCode) === 0) return Object.freeze({ phase: 'PASS', complete: true, valid: true,
    failed: 'NONE', positive: positiveRecord, setup, cleanup: true, diagnostic: 'NONE' });
  if (success) return Object.freeze({ phase: 'CHILD_NONZERO', complete: true, valid: true,
    failed: 'NONE', positive: positiveRecord, setup, cleanup: true, diagnostic: classifyRunDiagnostic(String(text)) });
  return Object.freeze({ phase: 'MATRIX_FAILED', complete: false, valid: true,
    failed: failed.length === 0 ? 'NONE' : failed.sort((a, b) => a - b).join(','),
    positive: positiveRecord, setup, cleanup: cleanupCount === 1, diagnostic: classifyRunDiagnostic(String(text)) });
}

if (require.main === module) {
  if (process.argv.length !== 5 || !/^-?\d+$/.test(process.argv[2])) process.exit(64);
  let text;
  try { text = fs.readFileSync(process.argv[3], 'utf8') + '\n' + fs.readFileSync(process.argv[4], 'utf8'); }
  catch { process.exit(65); }
  const result = classify(text, Number(process.argv[2]));
  process.stdout.write(`PHASE=${result.phase};COMPLETE=${result.complete ? 1 : 0};VALID=${result.valid ? 1 : 0};FAILED=${result.failed};POSITIVE=${result.positive};SETUP=${result.setup};CLEANUP=${result.cleanup ? 1 : 0};RUN_DIAGNOSTIC=${result.diagnostic}\n`);
}

module.exports = { TITLES, CLEANUP, PREPARATION_STAGES, AFTER_STAGES, STAGES, POSITIVE_STEPS, RUN_DIAGNOSTICS,
  classifyRunDiagnostic, classify };
