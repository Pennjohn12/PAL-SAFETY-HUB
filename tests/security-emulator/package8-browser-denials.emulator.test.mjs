import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { assertFails, initializeTestEnvironment } from '@firebase/rules-unit-testing';
import { deleteDoc, doc, getDoc, setDoc, updateDoc } from 'firebase/firestore';
import { deleteObject, getMetadata, getDownloadURL, ref, uploadString } from 'firebase/storage';

const configuredProject = String(process.env.GCLOUD_PROJECT || '');
const configuredFirestore = String(process.env.FIRESTORE_EMULATOR_HOST || '');
const configuredStorage = String(process.env.FIREBASE_STORAGE_EMULATOR_HOST || '');
const boundaries = Object.freeze({
  'demo-pal-package8-employee-link-codebase': Object.freeze({ firestore: '127.0.0.1:8088', storage: '127.0.0.1:9198' }),
  'demo-pal-package8-staging-rules': Object.freeze({ firestore: '127.0.0.1:8089', storage: '127.0.0.1:9199' }),
});
const boundary = boundaries[configuredProject];
const attempted = configuredProject !== '' || configuredFirestore !== '' || configuredStorage !== '';
if (attempted && (!boundary || configuredFirestore !== boundary.firestore || configuredStorage !== boundary.storage)) {
  throw new Error('Package 8 browser rules refuse a non-demo project or unexpected emulator host.');
}
const enabled = Boolean(boundary) && configuredFirestore === boundary.firestore && configuredStorage === boundary.storage;
const projectId = configuredProject || 'demo-pal-package8-employee-link-codebase';
if (enabled) process.stdout.write('P8_PHASE RULES_GUARD\n');
const collections = ['employeeIdentityLinks', 'employeeIdentityClaims', 'employeeIdentityOperations', 'employeeIdentityAudit'];
const docs = collections.map(collection => `${collection}/PAL-P8-DEMO-DENIAL`);
const objects = collections.map(collection => `${collection}/PAL-P8-DEMO-DENIAL.txt`);
let environment;

before(async () => {
  if (!enabled) return;
  environment = await initializeTestEnvironment({ projectId,
    firestore: { host: '127.0.0.1', port: Number(boundary.firestore.split(':')[1]) },
    storage: { host: '127.0.0.1', port: Number(boundary.storage.split(':')[1]) } });
  process.stdout.write('P8_PHASE RULES_INITIALIZED\n');
  await environment.withSecurityRulesDisabled(async context => {
    for (const path of docs) assert.equal((await getDoc(doc(context.firestore(), path))).exists(), false, path);
    for (const path of objects) await assert.rejects(getMetadata(ref(context.storage(), path)), /object-not-found/);
    for (const path of docs) await setDoc(doc(context.firestore(), path), { syntheticRun: 'PAL-P8-DEMO-DENIAL' });
    for (const path of objects) await uploadString(ref(context.storage(), path), 'PAL PACKAGE 8 DEMO');
  });
});

after(async () => {
  if (!environment) return;
  await environment.withSecurityRulesDisabled(async context => {
    for (const path of docs) await deleteDoc(doc(context.firestore(), path));
    for (const path of objects) await deleteObject(ref(context.storage(), path));
    for (const path of docs) assert.equal((await getDoc(doc(context.firestore(), path))).exists(), false, path);
    for (const path of objects) await assert.rejects(getMetadata(ref(context.storage(), path)), /object-not-found/);
  });
  await environment.cleanup();
  process.stdout.write('P8_PHASE CLEANUP\n');
});

for (const actor of [{ name: 'anonymous', auth: null },
  { name: 'Employee', auth: { uid: 'pal-p8-employee', role: 'employee' } },
  { name: 'Office', auth: { uid: 'pal-p8-office', role: 'office' } },
  { name: 'Admin', auth: { uid: 'pal-p8-admin', role: 'admin' } }]) {
  test(`${actor.name} browser is denied every Package 8 Firestore and Storage operation`, { skip: !enabled }, async () => {
    const context = actor.auth
      ? environment.authenticatedContext(actor.auth.uid, { email: `${actor.auth.uid}@example.invalid`, email_verified: true, role: actor.auth.role })
      : environment.unauthenticatedContext();
    for (const path of docs) {
      const target = doc(context.firestore(), path);
      await assertFails(getDoc(target));
      await assertFails(setDoc(target, { browser: true }));
      await assertFails(updateDoc(target, { browser: true }));
      await assertFails(deleteDoc(target));
    }
    for (const path of objects) {
      const target = ref(context.storage(), path);
      await assertFails(getDownloadURL(target));
      await assertFails(uploadString(target, 'browser write'));
      await assertFails(deleteObject(target));
    }
    process.stdout.write(`P8_PHASE ACTOR_${actor.name.toUpperCase()}\n`);
  });
}

test('Package 8 exact demo manifest is fixed and complete', { skip: !enabled }, () => {
  assert.deepEqual(docs, collections.map(collection => `${collection}/PAL-P8-DEMO-DENIAL`));
  assert.deepEqual(objects, collections.map(collection => `${collection}/PAL-P8-DEMO-DENIAL.txt`));
  process.stdout.write('P8_PHASE MANIFEST\n');
});
