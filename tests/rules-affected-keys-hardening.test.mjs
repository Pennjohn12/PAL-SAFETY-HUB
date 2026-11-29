import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import test from 'node:test';
import { cleanupOwnedManifest } from './rules-affected-keys-fixture-ownership.mjs';

const ruleFiles = ['firestore.rules', 'firestore.employee-link.staging.rules'];
const sha = filename => crypto.createHash('sha256').update(fs.readFileSync(new URL(`../${filename}`, import.meta.url))).digest('hex');
const pins = Object.freeze({
  'firestore.rules': '1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7',
  'firestore.employee-link.staging.rules': '5e5b73552c414da54f6ebd0531f486f9b161fc9102633b95e48cd7e4780bce2e',
  'firebase.rules-affected-keys-emulator.json': '88334d0686f5ec11ab66746c30aea867ad201ad79067503391f20e68f87f21d7',
  'tests/security-emulator/rules-affected-keys.emulator.test.mjs': '3ea813d85190f6225b3f3772fb80cb35d6d334e3ab29404c611154cb8d776216',
  'tests/rules-affected-keys-fixture-ownership.mjs': '44e2435df69db5abb405718da605f39bc62050f256ba968fd288ca49fe328b1e'
});
const expectedAllowlists = [
  "affectedKeys().hasOnly(['name', 'phone', 'updatedAt'])",
  "affectedKeys().hasOnly([\n            'documents',\n            'photos',\n            'extraTickets',\n            'warehouseItems',\n            'updatedAt',\n            'notes',\n            'notesUpdatedAt',\n            'notesUpdatedBy'\n          ])",
  "affectedKeys().hasOnly([\n            'documentData',\n            'updatedAt',\n            'updatedBy',\n            'updatedByName'\n          ])"
];

test('all restricted profile, project, and field-form updates use affectedKeys with unchanged allowlists', () => {
  for (const filename of ruleFiles) {
    const rules = fs.readFileSync(new URL(`../${filename}`, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
    assert.equal((rules.match(/changedKeys\(\)/g) || []).length, 0, `${filename} still uses changedKeys`);
    for (const allowlist of expectedAllowlists) assert.ok(rules.includes(allowlist), `${filename} changed an approved allowlist`);
  }
});

test('emulator preparation covers both exact rule variants and add, remove, re-add, and allowed edits', () => {
  const matrix = fs.readFileSync(new URL('./security-emulator/rules-affected-keys.emulator.test.mjs', import.meta.url), 'utf8');
  const ownership = fs.readFileSync(new URL('./rules-affected-keys-fixture-ownership.mjs', import.meta.url), 'utf8');
  const config = fs.readFileSync(new URL('../firebase.rules-affected-keys-emulator.json', import.meta.url), 'utf8');
  for (const filename of ruleFiles) assert.match(matrix, new RegExp(filename.replaceAll('.', '\\.')));
  assert.match(matrix, /adding unauthorized fields is denied/);
  assert.match(matrix, /removing unauthorized fields is denied/);
  assert.match(matrix, /sparse eligible actor cannot add privilege or re-add protected fields/);
  assert.match(matrix, /allowed profile, project, and field-form edits remain available/);
  assert.match(matrix, /PAL_RULES_AFFECTED_KEYS_POSITIVE=/);
  assert.match(matrix, /allowedProfile: 1, allowedProjectRead: 2, allowedProjectNotes: 3/);
  assert.match(matrix, /allowedProjectUpdatedAt: 4, allowedProjectCombined: 5, allowedFieldForm: 6/);
  assert.match(matrix, /sparseProfile: 7, sparseProjectRead: 8, sparseProjectNotes: 9/);
  assert.match(matrix, /sparseProjectUpdatedAt: 10, sparseProjectCombined: 11, sparseFieldForm: 12/);
  assert.match(matrix, /allowedProfile: 13, allowedProjectRead: 14, allowedProjectNotes: 15/);
  assert.match(matrix, /allowedProjectUpdatedAt: 16, allowedProjectCombined: 17, allowedFieldForm: 18/);
  assert.match(matrix, /sparseProfile: 19, sparseProjectRead: 20, sparseProjectNotes: 21/);
  assert.match(matrix, /sparseProjectUpdatedAt: 22, sparseProjectCombined: 23, sparseFieldForm: 24/);
  assert.match(matrix, /admin: true/);
  assert.match(matrix, /isAdmin: true/);
  assert.match(matrix, /role: deleteField\(\)/);
  assert.match(matrix, /accessLevel: deleteField\(\)/);
  assert.match(matrix, /disabled: deleteField\(\)/);
  assert.match(matrix, /memberUids: deleteField\(\)/);
  assert.match(matrix, /memberUids: \[uid, sparseUid\],[\s\S]*memberEmails: \[\],[\s\S]*foremanUids: \[\],[\s\S]*foremanEmails: \[\]/);
  assert.match(matrix, /delete sparseProfile\.admin;\s*delete sparseProfile\.isAdmin;/);
  assert.match(matrix, /MISSING-MEMBERSHIP/);
  assert.match(matrix, /MALFORMED-MEMBERSHIP/);
  assert.match(matrix, /memberUids: uid,[\s\S]*memberEmails: `\$\{uid\}@example\.invalid`,[\s\S]*foremanUids: uid,[\s\S]*foremanEmails: `\$\{uid\}@example\.invalid`/);
  assert.match(matrix, /projectId: deleteField\(\)/);
  assert.match(matrix, /FORM-SPARSE'[\s\S]*projectId: ids\.projectId/);
  assert.match(matrix, /securityOverride: true/);
  assert.match(matrix, /runTransaction/);
  assert.match(matrix, /Affected-keys fixture path already exists/);
  assert.match(matrix, /removeExactFixture/);
  assert.match(matrix, /cleanupOwnedManifest/);
  assert.match(matrix, /fixtureOwner/);
  assert.equal((matrix.match(/markPositive\(variant\.label, /g) || []).length, 12);
  assert.match(ownership, /Promise\.allSettled/);
  assert.match(ownership, /FIXTURE_OWNER_MISMATCH/);
  assert.doesNotMatch(matrix, /clearFirestore|clearFirestoreData|recursiveDelete|listCollections/);
  assert.match(matrix, /demo-pal-rules-affected-keys/);
  assert.match(matrix, /process\.env\.GCLOUD_PROJECT/);
  assert.match(matrix, /process\.env\.FIRESTORE_EMULATOR_HOST/);
  assert.ok(matrix.indexOf('process.env.GCLOUD_PROJECT') < matrix.indexOf('const environment = await initializeTestEnvironment'));
  assert.match(config, /"port": 8093/);
  assert.match(config, /"enabled": false/);
});

test('local hardening boundary pins both rules and the unexecuted emulator artifacts', () => {
  for (const [filename, digest] of Object.entries(pins)) assert.equal(sha(filename), digest, filename);
});

test('fixture cleanup preserves every record when any exact path is pre-existing and unowned', async () => {
  const rows = new Map([
    ['users/owned', { fixtureOwner: 'run-owner' }],
    ['projects/collision', { fixtureOwner: 'someone-else' }]
  ]);
  await assert.rejects(cleanupOwnedManifest({
    manifest: [...rows.keys()], owner: 'run-owner',
    read: async documentPath => rows.get(documentPath) ?? null,
    remove: async documentPath => rows.delete(documentPath)
  }), /FIXTURE_OWNER_MISMATCH/);
  assert.deepEqual([...rows.keys()], ['users/owned', 'projects/collision']);
});

test('fixture cleanup adopts an ambiguous committed write only through the exact run owner', async () => {
  const manifest = ['users/owned', 'projects/owned', 'projects/owned/fieldForms/owned'];
  const rows = new Map(manifest.map(documentPath => [documentPath, { fixtureOwner: 'run-owner' }]));
  const removed = [];
  await cleanupOwnedManifest({
    manifest, owner: 'run-owner',
    read: async documentPath => rows.get(documentPath) ?? null,
    remove: async documentPath => { removed.push(documentPath); rows.delete(documentPath); }
  });
  assert.deepEqual(removed, manifest);
  assert.equal(rows.size, 0);
});
