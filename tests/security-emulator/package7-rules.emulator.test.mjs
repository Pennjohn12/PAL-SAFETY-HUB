import fs from 'node:fs';
import path from 'node:path';
import test, { after, before } from 'node:test';
import { fileURLToPath } from 'node:url';
import { assertFails, assertSucceeds, initializeTestEnvironment } from '@firebase/rules-unit-testing';
import { doc, getDoc, setDoc } from 'firebase/firestore';
import { getDownloadURL, ref, uploadString } from 'firebase/storage';

const projectId = 'demo-pal-package7-rules-emulator';

if (!projectId.startsWith('demo-')) {
  throw new Error('Package 7 emulator project must use the Firebase demo namespace.');
}
const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const projectDocId = 'PAL-SYNTHETIC-P7-PROJECT';
let environment;

function claims(uid, verified = true) {
  return { email: `${uid}@example.com`, email_verified: verified };
}

function registration(uid, overrides = {}) {
  return {
    uid,
    email: `${uid}@example.com`,
    name: 'PAL SYNTHETIC PACKAGE 7 USER',
    role: 'employee',
    accessLevel: 'employee',
    admin: false,
    isAdmin: false,
    disabled: false,
    registrationProvenance: 'self-service-v1',
    ...overrides
  };
}

before(async () => {
  environment = await initializeTestEnvironment({
    projectId,
    firestore: { host: '127.0.0.1', port: 8085, rules: fs.readFileSync(path.join(repositoryRoot, 'firestore.rules'), 'utf8') },
    storage: { host: '127.0.0.1', port: 9195, rules: fs.readFileSync(path.join(repositoryRoot, 'storage.rules'), 'utf8') }
  });
  await environment.withSecurityRulesDisabled(async context => {
    const db = context.firestore();
    const profiles = [
      ['pal-p7-active', 'employee', false],
      ['pal-p7-disabled', 'employee', true],
      ['pal-p7-state-disabled', 'admin', false],
      ['pal-p7-role-pending', 'admin', false],
      ['pal-p7-foreman', 'foreman', false],
      ['pal-p7-office', 'office', false],
      ['pal-p7-bootstrap', 'employee', false]
    ];
    for (const [uid, role, disabled] of profiles) {
      const legacyProfile = { ...registration(uid), role, accessLevel: role, disabled };
      if (uid === 'pal-p7-state-disabled') legacyProfile.accountState = 'disabled';
      if (uid === 'pal-p7-role-pending') legacyProfile.accountState = 'role-change-pending';
      delete legacyProfile.registrationProvenance;
      await setDoc(doc(db, 'users', uid), legacyProfile);
    }
    await setDoc(doc(db, 'projects', projectDocId), {
      name: 'PAL SYNTHETIC PACKAGE 7 PROJECT', createdBy: 'pal-p7-admin',
      memberUids: ['pal-p7-active', 'pal-p7-disabled'], memberEmails: [],
      foremanUids: ['pal-p7-foreman'], foremanEmails: []
    });
    await setDoc(doc(db, 'userAccessGrants', 'jvpanettiere@gmail.com'), {
      email: 'jvpanettiere@gmail.com', role: 'admin', accessLevel: 'admin', admin: true, isAdmin: true, disabled: false
    });
    await uploadString(ref(context.storage(), `projects/${projectDocId}/docs/synthetic.pdf`), 'PAL SYNTHETIC PACKAGE 7');
  });
});

after(async () => environment?.cleanup());

test('only the exact bounded Employee registration shape is accepted', async () => {
  const uid = 'pal-p7-register';
  const db = environment.authenticatedContext(uid, claims(uid, false)).firestore();
  await assertSucceeds(setDoc(doc(db, 'users', uid), registration(uid)));
});

test('registration rejects mismatched identity, provenance, privilege, synthetic markers, and extra fields', async () => {
  for (const [suffix, overrides] of [
    ['email', { email: 'someone-else@example.com' }],
    ['provenance', { registrationProvenance: 'trusted-admin' }],
    ['role', { role: 'foreman', accessLevel: 'foreman' }],
    ['synthetic', { environment: 'staging', synthetic: true }],
    ['extra', { sensitiveVaultAccess: true }]
  ]) {
    const uid = `pal-p7-${suffix}`;
    const db = environment.authenticatedContext(uid, claims(uid, false)).firestore();
    await assertFails(setDoc(doc(db, 'users', uid), registration(uid, overrides)));
  }
  const missingUid = 'pal-p7-missing-provenance';
  const missing = registration(missingUid);
  delete missing.registrationProvenance;
  await assertFails(setDoc(doc(environment.authenticatedContext(missingUid, claims(missingUid, false)).firestore(), 'users', missingUid), missing));
});

test('registration binds the exact canonical Auth email', async () => {
  const uid = 'pal-p7-canonical';
  const canonical = environment.authenticatedContext(uid, { email: 'pal.case@example.com', email_verified: false }).firestore();
  await assertSucceeds(setDoc(doc(canonical, 'users', uid), registration(uid, { email: 'pal.case@example.com' })));
  const mismatchUid = 'pal-p7-case-mismatch';
  const mismatch = environment.authenticatedContext(mismatchUid, { email: 'pal.case2@example.com', email_verified: false }).firestore();
  await assertFails(setDoc(doc(mismatch, 'users', mismatchUid), registration(mismatchUid, { email: 'PAL.CASE2@EXAMPLE.COM' })));
});

test('verified active member keeps project and Storage compatibility', async () => {
  const uid = 'pal-p7-active';
  const context = environment.authenticatedContext(uid, claims(uid, true));
  await assertSucceeds(getDoc(doc(context.firestore(), 'projects', projectDocId)));
  await assertSucceeds(getDownloadURL(ref(context.storage(), `projects/${projectDocId}/docs/synthetic.pdf`)));
});

test('legacy verified Employee, Foreman, Office, and bootstrap Admin profiles remain compatible', async () => {
  for (const uid of ['pal-p7-active', 'pal-p7-foreman', 'pal-p7-office']) {
    const context = environment.authenticatedContext(uid, claims(uid, true));
    await assertSucceeds(getDoc(doc(context.firestore(), 'users', uid)));
    await assertSucceeds(getDoc(doc(context.firestore(), 'projects', projectDocId)));
  }
  const bootstrap = environment.authenticatedContext('pal-p7-bootstrap', {
    email: 'jvpanettiere@gmail.com', email_verified: true
  });
  await assertSucceeds(getDoc(doc(bootstrap.firestore(), 'userAccessGrants', 'jvpanettiere@gmail.com')));
});

test('unverified and disabled members are denied project and Storage access', async () => {
  for (const [uid, verified] of [
    ['pal-p7-active', false], ['pal-p7-disabled', true], ['pal-p7-state-disabled', true], ['pal-p7-role-pending', true]
  ]) {
    const context = environment.authenticatedContext(uid, claims(uid, verified));
    await assertFails(getDoc(doc(context.firestore(), 'projects', projectDocId)));
    await assertFails(getDownloadURL(ref(context.storage(), `projects/${projectDocId}/docs/synthetic.pdf`)));
  }
});

test('disabled and role-change-pending users cannot read or edit their own profile', async () => {
  for (const uid of ['pal-p7-disabled', 'pal-p7-state-disabled', 'pal-p7-role-pending']) {
    const context = environment.authenticatedContext(uid, claims(uid, true));
    const own = doc(context.firestore(), 'users', uid);
    await assertFails(getDoc(own));
    await assertFails(setDoc(own, { name: 'blocked pending edit' }, { merge: true }));
  }
});

test('even a verified bootstrap Admin cannot write account security state from the browser', async () => {
  const context = environment.authenticatedContext('pal-p7-bootstrap', {
    email: 'jvpanettiere@gmail.com', email_verified: true
  });
  const db = context.firestore();
  await assertFails(setDoc(doc(db, 'users', 'pal-p7-active'), { role: 'admin', accessLevel: 'admin', admin: true }, { merge: true }));
  await assertFails(setDoc(doc(db, 'userAccessGrants', 'synthetic@example.invalid'), { email: 'synthetic@example.invalid', role: 'admin' }));
  await assertFails(setDoc(doc(db, 'accountAdminOperations', 'PAL-SYNTHETIC-P7-OP'), { status: 'complete' }));
  await assertFails(setDoc(doc(db, 'accountAdminAudit', 'PAL-SYNTHETIC-P7-AUDIT'), { action: 'assign-role' }));
});
