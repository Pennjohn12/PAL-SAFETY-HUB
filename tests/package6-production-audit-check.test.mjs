import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { validateEvent, validateIds } from '../tools/package6-production-audit-check.mjs';

const source = fs.readFileSync(new URL('../tools/package6-production-audit-check.mjs', import.meta.url), 'utf8');
const run = 'PAL-SYNTHETIC-P6-PROD-352ba6495370';
const ids = [`${run}-CERT`, `${run}-IDENTITY`, `${run}-MANUAL`];
const validEvent = { intakeId: ids[0], action: 'scan-result', decision: 'clean', correlationId: 'synthetic-correlation',
  eventHash: 'a'.repeat(64), occurredAt: '2026-08-30T12:34:56.789Z', actorEmailMasked: 'pa***@example.invalid' };

test('Production audit verifier hard-pins one complete exact synthetic run', () => {
  assert.doesNotThrow(() => validateIds(ids));
  assert.throws(() => validateIds([ids[0], ids[0], ids[2]]));
  assert.throws(() => validateIds([ids[0], ids[1], 'PAL-SYNTHETIC-P6-PROD-aaaaaaaaaaaa-MANUAL']));
});

test('Production audit verifier uses only exact intake equality queries', () => {
  assert.match(source, /collectionId: 'sensitiveVaultAuditEvents'/);
  assert.match(source, /fieldPath: 'intakeId'.*op: 'EQUAL'.*stringValue: intakeId/s);
  assert.doesNotMatch(source, /listDocuments|gcloud firestore|collectionGroup/);
});

test('Production audit verifier rejects raw email fields and alternate email keys', () => {
  assert.throws(() => validateEvent({ ...validEvent, actorEmail: 'scanner@pal-safety-hub.iam.gserviceaccount.com' }, ids[0]));
  assert.throws(() => validateEvent({ ...validEvent, reviewerContact: 'reviewer@example.com' }, ids[0]));
  assert.doesNotThrow(() => validateEvent(validEvent, ids[0]));
});

test('Production audit verifier permits only the exact scan-result machine principal', () => {
  const scanner = 'pal-prod-malware-scanner@pal-safety-hub.iam.gserviceaccount.com';
  assert.doesNotThrow(() => validateEvent({ ...validEvent, actorEmailMasked: '', actorUid: scanner }, ids[0]));
  assert.throws(() => validateEvent({ ...validEvent, actorEmailMasked: '', actorUid: 'other@pal-safety-hub.iam.gserviceaccount.com' }, ids[0]));
  assert.throws(() => validateEvent({ ...validEvent, action: 'vault-download', actorEmailMasked: '', actorUid: scanner }, ids[0]));
  assert.throws(() => validateEvent({ ...validEvent, actorEmailMasked: 'pa***@example.invalid', actorUid: scanner }, ids[0]));
  assert.throws(() => validateEvent({ ...validEvent, metadata: { actorUid: scanner } }, ids[0]));
  assert.throws(() => validateEvent({ ...validEvent, actorEmailMasked: '', metadata: { actorEmailMasked: 'pa***@example.invalid' } }, ids[0]));
});

test('Production audit verifier checks strict stored evidence shape', () => {
  assert.throws(() => validateEvent({ ...validEvent, eventHash: 'ABC' }, ids[0]));
  assert.throws(() => validateEvent({ ...validEvent, occurredAt: '2026-08-30' }, ids[0]));
  assert.throws(() => validateEvent({ ...validEvent, correlationId: '' }, ids[0]));
  assert.match(source, /globalChainRecomputed: false/);
});

test('Production audit verifier requires the bounded six-event direct-path matrix', () => {
  assert.match(source, /CERT: \{ count: 2/);
  assert.match(source, /IDENTITY: \{ count: 3/);
  assert.match(source, /MANUAL: \{ count: 1/);
  assert.match(source, /Unexpected bounded synthetic audit evidence/);
});
