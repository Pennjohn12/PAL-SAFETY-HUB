import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import test, { after, before } from 'node:test';
import { fileURLToPath } from 'node:url';
import { assertFails, assertSucceeds, initializeTestEnvironment } from '@firebase/rules-unit-testing';
import { deleteDoc, deleteField, doc, getDoc, runTransaction, updateDoc } from 'firebase/firestore';
import { cleanupOwnedManifest } from '../rules-affected-keys-fixture-ownership.mjs';

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const firestoreHost = '127.0.0.1';
const firestorePort = 8093;
const reviewedEmulatorHost = `${firestoreHost}:${firestorePort}`;
const runnerProjectId = 'demo-pal-rules-affected-keys';
if (process.env.GCLOUD_PROJECT !== runnerProjectId || process.env.FIRESTORE_EMULATOR_HOST !== reviewedEmulatorHost) {
  throw new Error('Affected-keys matrix refuses an unexpected project or Firestore host.');
}
process.stdout.write('PAL_RULES_AFFECTED_KEYS_STAGE=MODULE_GUARD_PASS\n');
const variants = [
  { label: 'main', projectId: 'demo-pal-affected-keys-main', rules: 'firestore.rules' },
  { label: 'employee-link', projectId: 'demo-pal-affected-keys-employee-link', rules: 'firestore.employee-link.staging.rules' }
];
const environments = [];
const positiveStep = Object.freeze({
  main: Object.freeze({ allowedProfile: 1, allowedProjectRead: 2, allowedProjectNotes: 3,
    allowedProjectUpdatedAt: 4, allowedProjectCombined: 5, allowedFieldForm: 6,
    sparseProfile: 7, sparseProjectRead: 8, sparseProjectNotes: 9,
    sparseProjectUpdatedAt: 10, sparseProjectCombined: 11, sparseFieldForm: 12 }),
  'employee-link': Object.freeze({ allowedProfile: 13, allowedProjectRead: 14, allowedProjectNotes: 15,
    allowedProjectUpdatedAt: 16, allowedProjectCombined: 17, allowedFieldForm: 18,
    sparseProfile: 19, sparseProjectRead: 20, sparseProjectNotes: 21,
    sparseProjectUpdatedAt: 22, sparseProjectCombined: 23, sparseFieldForm: 24 })
});

function markPositive(label, step) {
  const index = positiveStep[label]?.[step];
  if (!Number.isInteger(index)) throw new Error('Unknown affected-keys positive step.');
  process.stdout.write(`PAL_RULES_AFFECTED_KEYS_POSITIVE=${index}\n`);
}

function claims(uid) {
  return { email: `${uid}@example.invalid`, email_verified: true };
}

function profile(uid, overrides = {}) {
  return {
    uid,
    email: `${uid}@example.invalid`,
    name: 'PAL SYNTHETIC AFFECTED KEYS USER',
    role: 'employee',
    accessLevel: 'employee',
    admin: false,
    isAdmin: false,
    disabled: false,
    accountState: 'active',
    ...overrides
  };
}

function fixture(label) {
  const owner = randomUUID();
  const uid = `pal-affected-${label}`;
  const sparseUid = `pal-affected-${label}-sparse`;
  const projectId = `PAL-AFFECTED-${label.toUpperCase()}-PROJECT`;
  const sparseProfile = profile(sparseUid);
  delete sparseProfile.admin;
  delete sparseProfile.isAdmin;
  const records = [
    [`users/${uid}`, profile(uid)],
    [`users/${sparseUid}`, sparseProfile],
    [`projects/${projectId}`, {
      name: 'PAL SYNTHETIC AFFECTED KEYS PROJECT',
      createdBy: 'pal-synthetic-office',
      memberUids: [uid, sparseUid],
      memberEmails: [],
      foremanUids: [],
      foremanEmails: [],
      notes: 'before'
    }],
    [`projects/${projectId}-MISSING-MEMBERSHIP`, {
      name: 'PAL SYNTHETIC MISSING MEMBERSHIP PROJECT',
      createdBy: 'pal-synthetic-other',
      notes: 'before'
    }],
    [`projects/${projectId}-MALFORMED-MEMBERSHIP`, {
      name: 'PAL SYNTHETIC MALFORMED MEMBERSHIP PROJECT',
      createdBy: 'pal-synthetic-other',
      memberUids: uid,
      memberEmails: `${uid}@example.invalid`,
      foremanUids: uid,
      foremanEmails: `${uid}@example.invalid`,
      notes: 'before'
    }],
    [`projects/${projectId}/fieldForms/FORM-EXISTING`, {
      projectId, documentData: { value: 'before' }, updatedBy: uid
    }],
    [`projects/${projectId}/fieldForms/FORM-SPARSE`, {
      documentData: { value: 'before' }, updatedBy: sparseUid
    }]
  ].map(([documentPath, data]) => [documentPath, { ...data, fixtureOwner: owner }]);
  return { uid, sparseUid, projectId, owner, records, manifest: records.map(([documentPath]) => documentPath) };
}

async function seedCreateOnly(environment, ids) {
  await environment.withSecurityRulesDisabled(async context => {
    const db = context.firestore();
    await runTransaction(db, async transaction => {
      const refs = ids.records.map(([documentPath]) => doc(db, documentPath));
      const existing = await Promise.all(refs.map(ref => transaction.get(ref)));
      if (existing.some(snapshot => snapshot.exists())) throw new Error('Affected-keys fixture path already exists.');
      ids.records.forEach(([, data], index) => transaction.set(refs[index], data));
    });
  });
}

async function removeExactFixture(environment, ids) {
  await environment.withSecurityRulesDisabled(async context => {
    const db = context.firestore();
    await cleanupOwnedManifest({
      manifest: [...ids.manifest].reverse(),
      owner: ids.owner,
      read: async documentPath => {
        const snapshot = await getDoc(doc(db, documentPath));
        return snapshot.exists() ? snapshot.data() : null;
      },
      remove: documentPath => deleteDoc(doc(db, documentPath))
    });
  });
}

before(async () => {
  process.stdout.write('PAL_RULES_AFFECTED_KEYS_STAGE=BEFORE_HOOK_ENTERED\n');
  for (const variant of variants) {
    const environment = await initializeTestEnvironment({
      projectId: variant.projectId,
      firestore: {
        host: firestoreHost,
        port: firestorePort,
        rules: fs.readFileSync(path.join(repositoryRoot, variant.rules), 'utf8')
      }
    });
    process.stdout.write(`PAL_RULES_AFFECTED_KEYS_STAGE=${variant.label === 'main' ? 'MAIN_INITIALIZED' : 'EMPLOYEE_LINK_INITIALIZED'}\n`);
    const entry = { ...variant, environment, ids: fixture(variant.label) };
    environments.push(entry);
    await seedCreateOnly(environment, entry.ids);
    process.stdout.write(`PAL_RULES_AFFECTED_KEYS_STAGE=${variant.label === 'main' ? 'MAIN_SEEDED' : 'EMPLOYEE_LINK_SEEDED'}\n`);
  }
  process.stdout.write('PAL_RULES_AFFECTED_KEYS_STAGE=BEFORE_HOOK_COMPLETE\n');
});

after(async () => {
  process.stdout.write('PAL_RULES_AFFECTED_KEYS_STAGE=AFTER_HOOK_ENTERED\n');
  const failures = [];
  for (const { environment, ids } of environments) {
    try { await removeExactFixture(environment, ids); } catch { failures.push('fixture'); }
    try { await environment.cleanup(); } catch { failures.push('environment'); }
  }
  if (failures.length > 0) throw new Error('Affected-keys cleanup failed.');
  process.stdout.write('PAL_RULES_AFFECTED_KEYS_STAGE=AFTER_HOOK_COMPLETE\n');
  process.stdout.write('PAL_RULES_AFFECTED_KEYS_FIXTURE_CLEANUP_COMPLETE\n');
});

for (const variant of variants) {
  test(`${variant.label}: allowed profile, project, and field-form edits remain available`, async () => {
    const { environment, ids } = environments.find(item => item.label === variant.label);
    const db = environment.authenticatedContext(ids.uid, claims(ids.uid)).firestore();
    await assertSucceeds(updateDoc(doc(db, 'users', ids.uid), {
      name: 'PAL SYNTHETIC UPDATED USER', phone: '555-0100', updatedAt: 'synthetic-update'
    }));
    markPositive(variant.label, 'allowedProfile');
    await assertSucceeds(getDoc(doc(db, 'projects', ids.projectId)));
    markPositive(variant.label, 'allowedProjectRead');
    await assertSucceeds(updateDoc(doc(db, 'projects', ids.projectId), { notes: 'after' }));
    markPositive(variant.label, 'allowedProjectNotes');
    await assertSucceeds(updateDoc(doc(db, 'projects', ids.projectId), { updatedAt: 'synthetic-update' }));
    markPositive(variant.label, 'allowedProjectUpdatedAt');
    await assertSucceeds(updateDoc(doc(db, 'projects', ids.projectId), {
      notes: 'after-combined', updatedAt: 'synthetic-update-combined'
    }));
    markPositive(variant.label, 'allowedProjectCombined');
    await assertSucceeds(updateDoc(doc(db, 'projects', ids.projectId, 'fieldForms', 'FORM-EXISTING'), {
      documentData: { value: 'after' }, updatedBy: ids.uid, updatedByName: 'Synthetic User'
    }));
    markPositive(variant.label, 'allowedFieldForm');
  });

  test(`${variant.label}: adding unauthorized fields is denied`, async () => {
    const { environment, ids } = environments.find(item => item.label === variant.label);
    const db = environment.authenticatedContext(ids.uid, claims(ids.uid)).firestore();
    await assertFails(updateDoc(doc(db, 'users', ids.uid), { securityOverride: true }));
    await assertFails(updateDoc(doc(db, 'projects', ids.projectId), { securityOverride: true }));
    await assertFails(updateDoc(doc(db, 'projects', ids.projectId, 'fieldForms', 'FORM-EXISTING'), { securityOverride: true }));
  });

  test(`${variant.label}: removing unauthorized fields is denied`, async () => {
    const { environment, ids } = environments.find(item => item.label === variant.label);
    const db = environment.authenticatedContext(ids.uid, claims(ids.uid)).firestore();
    await assertFails(updateDoc(doc(db, 'users', ids.uid), { role: deleteField() }));
    await assertFails(updateDoc(doc(db, 'users', ids.uid), { accessLevel: deleteField() }));
    await assertFails(updateDoc(doc(db, 'users', ids.uid), { disabled: deleteField() }));
    await assertFails(updateDoc(doc(db, 'projects', ids.projectId), { memberUids: deleteField() }));
    await assertFails(updateDoc(doc(db, 'projects', ids.projectId, 'fieldForms', 'FORM-EXISTING'), { projectId: deleteField() }));
    await assertFails(getDoc(doc(db, 'projects', `${ids.projectId}-MISSING-MEMBERSHIP`)));
    await assertFails(updateDoc(doc(db, 'projects', `${ids.projectId}-MISSING-MEMBERSHIP`), { notes: 'denied' }));
    await assertFails(getDoc(doc(db, 'projects', `${ids.projectId}-MALFORMED-MEMBERSHIP`)));
    await assertFails(updateDoc(doc(db, 'projects', `${ids.projectId}-MALFORMED-MEMBERSHIP`), { notes: 'denied' }));
  });

  test(`${variant.label}: sparse eligible actor cannot add privilege or re-add protected fields`, async () => {
    const { environment, ids } = environments.find(item => item.label === variant.label);
    const db = environment.authenticatedContext(ids.sparseUid, claims(ids.sparseUid)).firestore();
    await assertSucceeds(updateDoc(doc(db, 'users', ids.sparseUid), { name: 'PAL SYNTHETIC SPARSE USER' }));
    markPositive(variant.label, 'sparseProfile');
    await assertSucceeds(getDoc(doc(db, 'projects', ids.projectId)));
    markPositive(variant.label, 'sparseProjectRead');
    await assertSucceeds(updateDoc(doc(db, 'projects', ids.projectId), { notes: 'sparse actor allowed' }));
    markPositive(variant.label, 'sparseProjectNotes');
    await assertSucceeds(updateDoc(doc(db, 'projects', ids.projectId), { updatedAt: 'sparse-update' }));
    markPositive(variant.label, 'sparseProjectUpdatedAt');
    await assertSucceeds(updateDoc(doc(db, 'projects', ids.projectId), {
      notes: 'sparse actor combined', updatedAt: 'sparse-update-combined'
    }));
    markPositive(variant.label, 'sparseProjectCombined');
    await assertSucceeds(updateDoc(doc(db, 'projects', ids.projectId, 'fieldForms', 'FORM-SPARSE'), {
      documentData: { value: 'sparse actor allowed' }
    }));
    markPositive(variant.label, 'sparseFieldForm');
    await assertFails(updateDoc(doc(db, 'users', ids.sparseUid), { admin: true }));
    await assertFails(updateDoc(doc(db, 'users', ids.sparseUid), { isAdmin: true }));
    await assertFails(updateDoc(doc(db, 'projects', ids.projectId), { memberEmails: [`${ids.sparseUid}@example.invalid`] }));
    await assertFails(updateDoc(doc(db, 'projects', ids.projectId, 'fieldForms', 'FORM-SPARSE'), { projectId: ids.projectId }));
  });
}
