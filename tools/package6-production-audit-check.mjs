import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PROJECT = 'pal-safety-hub';
const RUN = 'PAL-SYNTHETIC-P6-PROD-352ba6495370';
const SCANNER_PRINCIPAL = 'pal-prod-malware-scanner@pal-safety-hub.iam.gserviceaccount.com';
const REQUIRED_IDS = Object.freeze([`${RUN}-CERT`, `${RUN}-IDENTITY`, `${RUN}-MANUAL`]);
const expected = Object.freeze({
  CERT: { count: 2, actions: ['scan-result', 'vault-download'], decisions: ['allowed', 'clean'] },
  IDENTITY: { count: 3, actions: ['scan-result', 'vault-download', 'vault-download'], decisions: ['allowed', 'clean', 'denied'] },
  MANUAL: { count: 1, actions: ['scan-result'], decisions: ['manual-review'] }
});

export function validateIds(ids) {
  if (ids.length !== REQUIRED_IDS.length || new Set(ids).size !== REQUIRED_IDS.length || REQUIRED_IDS.some(id => !ids.includes(id))) {
    throw new Error('The three exact Package 6 Production synthetic intake IDs are required');
  }
}

function fromValue(value = {}) {
  if ('stringValue' in value) return value.stringValue;
  if ('booleanValue' in value) return value.booleanValue;
  if ('timestampValue' in value) return value.timestampValue;
  if ('integerValue' in value) return Number(value.integerValue);
  if ('mapValue' in value) return Object.fromEntries(Object.entries(value.mapValue.fields || {}).map(([key, item]) => [key, fromValue(item)]));
  if ('arrayValue' in value) return (value.arrayValue.values || []).map(fromValue);
  return null;
}
function fields(document) { return Object.fromEntries(Object.entries(document.fields || {}).map(([key, value]) => [key, fromValue(value)])); }

function rejectForbiddenEvidence(value, fieldPath = '', event = {}) {
  const key = fieldPath.split('.').at(-1);
  const allowedMaskedField = fieldPath === 'actorEmailMasked';
  if (!allowedMaskedField && /(email|password|token|grant|url|content|bytes|payload)/i.test(key)) {
    throw new Error('Synthetic audit contains a forbidden field');
  }
  if (typeof value === 'string' && !allowedMaskedField && /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i.test(value)) {
    const allowedMachinePrincipal = fieldPath === 'actorUid' && event.action === 'scan-result' && value === SCANNER_PRINCIPAL && !event.actorEmailMasked;
    if (!allowedMachinePrincipal) throw new Error('Synthetic audit contains an unmasked email value');
  }
  if (Array.isArray(value)) value.forEach((item, index) => rejectForbiddenEvidence(item, `${fieldPath}[${index}]`, event));
  else if (value && typeof value === 'object') {
    Object.entries(value).forEach(([childKey, child]) => rejectForbiddenEvidence(child, fieldPath ? `${fieldPath}.${childKey}` : childKey, event));
  }
}

export function validateEvent(event, intakeId) {
  if (event.intakeId !== intakeId || !event.action || !event.decision || !event.correlationId || !event.eventHash) {
    throw new Error('Synthetic audit evidence is incomplete');
  }
  rejectForbiddenEvidence(event, '', event);
  if (event.actorEmailMasked && !/^[^@]{1,2}\*{3}@[A-Za-z0-9.-]+$/.test(event.actorEmailMasked)) {
    throw new Error('Synthetic audit email is not safely masked');
  }
  if (!/^[a-f0-9]{64}$/.test(event.eventHash) || typeof event.correlationId !== 'string' ||
      event.correlationId.length < 1 || event.correlationId.length > 180 ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(event.occurredAt || '')) {
    throw new Error('Synthetic audit evidence shape is invalid');
  }
}

async function main(ids) {
  validateIds(ids);
  const token = execFileSync('gcloud', ['auth', 'print-access-token'], { encoding: 'utf8' }).trim();
  const endpoint = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents:runQuery`;
  const result = [];
  for (const intakeId of ids) {
    const response = await fetch(endpoint, {
      method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ structuredQuery: {
        from: [{ collectionId: 'sensitiveVaultAuditEvents' }], limit: 25,
        where: { fieldFilter: { field: { fieldPath: 'intakeId' }, op: 'EQUAL', value: { stringValue: intakeId } } }
      } })
    });
    if (!response.ok) throw new Error(`Exact synthetic audit query failed (${response.status})`);
    const rows = await response.json();
    const events = rows.filter(row => row.document).map(row => fields(row.document));
    if (!events.length) throw new Error('Synthetic audit correlation failed');
    events.forEach(event => validateEvent(event, intakeId));
    const kind = intakeId.split('-').at(-1);
    const actions = events.map(event => event.action).sort();
    const decisions = events.map(event => event.decision).sort();
    const wanted = expected[kind];
    if (events.length !== wanted.count || JSON.stringify(actions) !== JSON.stringify([...wanted.actions].sort()) ||
        JSON.stringify(decisions) !== JSON.stringify([...wanted.decisions].sort())) {
      throw new Error(`Unexpected bounded synthetic audit evidence for ${kind}`);
    }
    result.push({ intakeId, count: events.length, actions, decisions, redaction: 'passed', correlation: 'passed' });
  }
  console.log(JSON.stringify({ status: 'PASS', exactQueries: 3, globalChainRecomputed: false,
    limitation: 'Global chain was not recomputed because unrelated audit events were intentionally not queried.', result }, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main(process.argv.slice(2));
