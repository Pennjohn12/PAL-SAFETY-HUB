import test, { before, after } from 'node:test';
import { assertFails, assertSucceeds, initializeTestEnvironment } from '@firebase/rules-unit-testing';
import { doc, getDoc, setDoc, updateDoc, deleteDoc } from 'firebase/firestore';
import { ref, uploadString, getMetadata, deleteObject } from 'firebase/storage';

const projectId = 'demo-pal-package8-preservation';
if (process.env.GCLOUD_PROJECT !== projectId || process.env.FIRESTORE_EMULATOR_HOST !== '127.0.0.1:8091'
    || process.env.FIREBASE_STORAGE_EMULATOR_HOST !== '127.0.0.1:9201') {
  throw new Error('Exact local Package 8 preservation emulator boundary required');
}
const namespaces = ['employeeIdentityLinks', 'employeeIdentityClaims', 'employeeIdentityOperations', 'employeeIdentityAudit'];
let env;
const actors = ['employee', 'office', 'admin', 'disabled'];
const claims = (role, verified = true) => ({ email: `p8-${role}@example.invalid`, email_verified: verified });
before(async () => {
  env = await initializeTestEnvironment({ projectId, firestore: { host: '127.0.0.1', port: 8091 }, storage: { host: '127.0.0.1', port: 9201 } });
  await env.withSecurityRulesDisabled(async context => {
    for (const role of actors) await setDoc(doc(context.firestore(), 'users', `p8-${role}`), {
      uid: `p8-${role}`, email: `p8-${role}@example.invalid`, name: 'P8 SYNTHETIC', role,
      accessLevel: role, disabled: role === 'disabled', admin: role === 'admin', isAdmin: role === 'admin', accountState: 'active',
    });
    for (const name of namespaces) {
      await setDoc(doc(context.firestore(), name, 'P8-SYNTHETIC'), { synthetic: true });
      await uploadString(ref(context.storage(), `${name}/P8-SYNTHETIC.txt`), 'P8 SYNTHETIC');
    }
    await uploadString(ref(context.storage(), 'quarantine/newHireIntakes/P8-SYNTHETIC/docs/test.txt'), 'P8 SYNTHETIC');
  });
});
after(async () => { await env?.cleanup(); });

for (const role of ['anonymous', ...actors]) {
  test(`${role} denied all Package 8 source and object operations`, async () => {
    const context = role === 'anonymous' ? env.unauthenticatedContext() : env.authenticatedContext(`p8-${role}`, claims(role));
    for (const name of namespaces) {
      const target = doc(context.firestore(), name, 'P8-SYNTHETIC');
      await assertFails(getDoc(target));
      await assertFails(setDoc(target, { synthetic: true }));
      await assertFails(updateDoc(target, { synthetic: false }));
      await assertFails(deleteDoc(target));
      const object = ref(context.storage(), `${name}/P8-SYNTHETIC.txt`);
      await assertFails(getMetadata(object));
      await assertFails(uploadString(object, 'P8 SYNTHETIC'));
      await assertFails(deleteObject(object));
    }
  });
}
test('active verified self read and Office read survive; disabled and unverified self read remain denied', async () => {
  for (const role of ['employee', 'office', 'admin']) {
    const context = env.authenticatedContext(`p8-${role}`, claims(role));
    await assertSucceeds(getDoc(doc(context.firestore(), 'users', 'p8-employee')));
  }
  await assertFails(getDoc(doc(env.authenticatedContext('p8-disabled', claims('disabled')).firestore(), 'users', 'p8-disabled')));
  await assertFails(getDoc(doc(env.authenticatedContext('p8-employee', claims('employee', false)).firestore(), 'users', 'p8-employee')));
});
test('Office certification upload survives; Package 6 quarantine remains denied', async () => {
  const context = env.authenticatedContext('p8-office', claims('office'));
  await assertSucceeds(uploadString(ref(context.storage(), 'employees/P8-SYNTHETIC/certifications/test.txt'), 'P8 SYNTHETIC', 'raw', { contentType: 'text/plain' }));
  await assertFails(getMetadata(ref(context.storage(), 'quarantine/newHireIntakes/P8-SYNTHETIC/docs/test.txt')));
});
