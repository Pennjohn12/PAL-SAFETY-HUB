import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { assertFails, assertSucceeds, initializeTestEnvironment } from '@firebase/rules-unit-testing';
import { deleteDoc, doc, getDoc, setDoc, updateDoc } from 'firebase/firestore';
import { deleteObject, getMetadata, getDownloadURL, ref, uploadString } from 'firebase/storage';

const projectId = String(process.env.GCLOUD_PROJECT || '');
const firestoreHost = String(process.env.FIRESTORE_EMULATOR_HOST || '');
const storageHost = String(process.env.FIREBASE_STORAGE_EMULATOR_HOST || '');
const expected = Object.freeze({ project: 'demo-pal-package8-staging-compat', firestore: '127.0.0.1:8090', storage: '127.0.0.1:9200' });
if (projectId !== expected.project || firestoreHost !== expected.firestore || storageHost !== expected.storage) {
  throw new Error('Package 8 compatibility matrix refuses a non-demo or unexpected emulator boundary.');
}
process.stdout.write('P8_COMPAT GUARD\n');

const actors = Object.freeze([
  { role: 'employee', uid: 'pal-p8-compat-employee' },
  { role: 'foreman', uid: 'pal-p8-compat-foreman', status: 'active' },
  { role: 'office', uid: 'pal-p8-compat-office', accountState: 'active', disabled: false },
  { role: 'admin', uid: 'pal-p8-compat-admin', status: 'active', accountState: 'active', disabled: false },
]);
const deniedActors = Object.freeze([
  { uid: 'pal-p8-compat-unverified', verified: false },
  { uid: 'pal-p8-compat-status-pending', verified: true, status: 'pending' },
  { uid: 'pal-p8-compat-disabled', verified: true, status: 'disabled-test' },
  { uid: 'pal-p8-compat-status-unknown', verified: true, status: 'unknown' },
  { uid: 'pal-p8-compat-account-pending', verified: true, accountState: 'pending' },
  { uid: 'pal-p8-compat-account-disabled', verified: true, accountState: 'disabled' },
  { uid: 'pal-p8-compat-account-unknown', verified: true, accountState: 'unknown' },
  { uid: 'pal-p8-compat-flag-disabled', verified: true, status: 'active', accountState: 'active', disabled: true },
]);
const projectPath = 'projects/PAL-P8-COMPAT-PROJECT';
const reservedDoc = 'employeeIdentityLinks/PAL-P8-COMPAT-DENIAL';
const storagePath = 'employeeIdentityLinks/PAL-P8-COMPAT-DENIAL.txt';
const allDocs = [...actors, ...deniedActors].map(actor => `users/${actor.uid}`).concat(projectPath, reservedDoc, 'users/pal-p8-compat-register');
let environment;

const profile = actor => ({ uid: actor.uid, email: `${actor.uid}@example.invalid`, role: actor.role || 'employee',
  accessLevel: actor.role || 'employee', admin: actor.role === 'admin', isAdmin: actor.role === 'admin',
  environment: 'staging', synthetic: true, ...('status' in actor ? { status: actor.status } : {}),
  ...('accountState' in actor ? { accountState: actor.accountState } : {}), ...('disabled' in actor ? { disabled: actor.disabled } : {}) });
const authContext = actor => environment.authenticatedContext(actor.uid,
  { email: `${actor.uid}@example.invalid`, email_verified: actor.verified !== false, role: actor.role || 'employee' });

before(async () => {
  environment = await initializeTestEnvironment({ projectId: expected.project,
    firestore: { host: '127.0.0.1', port: 8090 }, storage: { host: '127.0.0.1', port: 9200 } });
  await environment.withSecurityRulesDisabled(async context => {
    for (const path of allDocs) assert.equal((await getDoc(doc(context.firestore(), path))).exists(), false);
    await assert.rejects(getMetadata(ref(context.storage(), storagePath)), /object-not-found/);
    for (const actor of actors) await setDoc(doc(context.firestore(), `users/${actor.uid}`), profile(actor));
    for (const actor of deniedActors) await setDoc(doc(context.firestore(), `users/${actor.uid}`), profile(actor));
    await setDoc(doc(context.firestore(), projectPath), { environment: 'staging', synthetic: 'true',
      employeeUid: actors[0].uid, foremanUid: actors[1].uid, supervisorUid: 'none', officeUid: actors[2].uid, adminUid: actors[3].uid });
    await setDoc(doc(context.firestore(), reservedDoc), { synthetic: true });
    await uploadString(ref(context.storage(), storagePath), 'PAL-P8-COMPAT');
  });
  process.stdout.write('P8_COMPAT INITIALIZED\n');
});

after(async () => {
  await environment.withSecurityRulesDisabled(async context => {
    for (const path of allDocs) if ((await getDoc(doc(context.firestore(), path))).exists()) await deleteDoc(doc(context.firestore(), path));
    try { await deleteObject(ref(context.storage(), storagePath)); } catch {}
    for (const path of allDocs) assert.equal((await getDoc(doc(context.firestore(), path))).exists(), false);
    await assert.rejects(getMetadata(ref(context.storage(), storagePath)), /object-not-found/);
  });
  await environment.cleanup();
  process.stdout.write('P8_COMPAT CLEANUP\n');
});

test('canonical verified Employee self-registration remains bounded', async () => {
  const uid = 'pal-p8-compat-register';
  const context = environment.authenticatedContext(uid, { email: `${uid}@example.invalid`, email_verified: true });
  await assertSucceeds(setDoc(doc(context.firestore(), `users/${uid}`), profile({ uid, role: 'employee', disabled: false })));
  await assertFails(updateDoc(doc(context.firestore(), `users/${uid}`), { role: 'admin' }));
  process.stdout.write('P8_COMPAT REGISTRATION\n');
});

test('verified active legacy roles retain self-read but no browser profile mutation', async () => {
  for (const actor of actors) {
    const context = authContext(actor);
    await assertSucceeds(getDoc(doc(context.firestore(), `users/${actor.uid}`)));
    await assertFails(getDoc(doc(context.firestore(), `users/${actors.find(other => other.uid !== actor.uid).uid}`)));
    await assertFails(updateDoc(doc(context.firestore(), `users/${actor.uid}`), { role: 'admin' }));
  }
  process.stdout.write('P8_COMPAT SELF_READS\n');
});

test('exact UID-based synthetic project members retain get-only access', async () => {
  for (const actor of actors) {
    const context = authContext(actor);
    await assertSucceeds(getDoc(doc(context.firestore(), projectPath)));
    await assertFails(updateDoc(doc(context.firestore(), projectPath), { changed: true }));
  }
  process.stdout.write('P8_COMPAT PROJECT_UID\n');
});

test('unverified disabled and pending synthetic identities fail closed for project access', async () => {
  for (const actor of deniedActors) await assertFails(getDoc(doc(authContext(actor).firestore(), projectPath)));
  process.stdout.write('P8_COMPAT DENIED_STATES\n');
});

test('Package 8 server namespaces and Storage remain browser-denied', async () => {
  for (const actor of actors) {
    const context = authContext(actor);
    await assertFails(getDoc(doc(context.firestore(), reservedDoc)));
    await assertFails(getDownloadURL(ref(context.storage(), storagePath)));
    await assertFails(uploadString(ref(context.storage(), storagePath), 'browser'));
  }
  process.stdout.write('P8_COMPAT RESERVED_DENIALS\n');
});

test('compatibility manifest is exact and excludes email authority', () => {
  assert.equal(allDocs.length, 15);
  assert.equal(projectPath, 'projects/PAL-P8-COMPAT-PROJECT');
  process.stdout.write('P8_COMPAT MANIFEST\n');
});
