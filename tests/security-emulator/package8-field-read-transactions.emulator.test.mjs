import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';

// Preparation only. No launcher or previous run approval authorizes this test.
const projectId = 'demo-pal-package8-field-read-transactions';
const host = String(process.env.FIRESTORE_EMULATOR_HOST || '');
const enabled = host !== '';
if (enabled && (host !== '127.0.0.1:8095' || process.env.GCLOUD_PROJECT !== projectId
  || (process.env.GOOGLE_CLOUD_PROJECT && process.env.GOOGLE_CLOUD_PROJECT !== projectId))) {
  throw new Error('P8_FIELD_READ_DEMO_GUARD_DENIED');
}
const hashes = {
  'linked-field-snapshot-providers.js':'c40f921824174d5e1c0f2e30ae9a046cf8891a89cc87c7082f25cb70f432ae57',
  'linked-field-production-read-binding.js':'b0ae1eae034e93cf4f43a89b5e511f346121fb2f3d40d1e442cf3fd32437d315',
  'linked-field-firestore-authorization.js':'0329d25228c7859b8669111eb46c20281f098b7920714ffcbcc5c2ef18f89a66',
  'linked-field-facts-reader.js':'0ce4b82076617bd14ec5b25962c1aa57b57ad6a4b38fb50354b46045d0445ad8',
  'linked-identity-pair-projection.js':'227373e2b3519e4aacb215a08c6d539092245a182533a814ad813ccda819486e',
  'linked-field-authorization.js':'1aefedb6affd42ec78fc6127825a43c6a90fcdd2dbd5431c39671732c20c9156',
  'linked-field-request-contract.js':'1c1cf2eb1a0a4d5552201e648fb87d584e4461436550a36f70e06211b64af55c',
  'linked-field-form-payload.js':'66dfe5a5d605914be954bab584f73b15a99304f2d5e9154bb3b1a5ab54435a96',
  'linked-field-form-catalog.json':'8c2a5a6d4002249c2dd60e956fe01a932d6e8b65cee85b1ee04a92a99f0d7906',
  'employee-link-policy.js':'13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f',
  'linked-project-policy.js':'b8a5045c1468460387d25c9769371bf77eeb52136a827a42dd87991ea7f97bcd',
  'linked-field-submission-binding.js':'a989de651afc37b75ad27e523fa6a76edf1fd738623eab1d2c5a6e3ea21bb174'
};

test('exact field authorization uses real local Firestore transaction reads and rechecks on retry',
  { skip: !enabled, timeout: 60000 }, async () => {
    for (const [name, expected] of Object.entries(hashes)) {
      const bytes = fs.readFileSync(new URL('../../functions/'+name, import.meta.url));
      assert.equal(createHash('sha256').update(bytes).digest('hex'), expected);
    }
    // Explicit Oct20 successful strict-policy SDK; no discovery or fallback.
    const workspace = 'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-script-policy-3139c79-r03';
    const sdkRoot = workspace+'/candidate';
    const sdkRequire = createRequire(sdkRoot+'/package.json');
    assert.equal(JSON.parse(fs.readFileSync(sdkRoot+'/node_modules/firebase-admin/package.json', 'utf8')).version, '14.5.0');
    for (const [name, expected] of [
      ['firebase-admin/app','8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b'],
      ['firebase-admin/firestore','6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98']]) {
      const resolved = fs.realpathSync(sdkRequire.resolve(name));
      assert.ok(resolved.startsWith(fs.realpathSync(workspace)+'/') || resolved.startsWith(fs.realpathSync(workspace)+'\\'));
      assert.equal(createHash('sha256').update(fs.readFileSync(resolved)).digest('hex'), expected);
    }
    const { initializeApp, deleteApp } = sdkRequire('firebase-admin/app');
    const { getFirestore } = sdkRequire('firebase-admin/firestore');
    const require = createRequire(import.meta.url);
    const { createLinkedFieldProductionReadBinding } = require('../../functions/linked-field-production-read-binding');
    const { snapshotLinkedFieldAuth, snapshotLinkedFieldEmployee } = require('../../functions/linked-field-snapshot-providers');
    const app = initializeApp({ projectId }, 'pal-p8-field-read-demo');
    const db = getFirestore(app);
    const uid = 'p8-field-auth-1', employeeId = 'p8-field-employee-1', intakeId = 'p8-field-intake-1';
    const project = 'p8-field-project-1', email = 'field@example.invalid';
    const auth = {uid,email,emailVerified:true,disabled:false};
    const employee = {id:employeeId,emailCanonical:email,identityVersion:1};
    const link = { authUid:uid, authEmailCanonical:email, employeeId, intakeId, state:'active', version:2,
      authSnapshotHash:snapshotLinkedFieldAuth(auth), employeeSnapshotHash:snapshotLinkedFieldEmployee(employee),
      creatorUid:'p8-field-office-1', approvingUid:'p8-field-admin-2', lockVersion:2 };
    const claim = Object.fromEntries(['employeeId','authUid','creatorUid','approvingUid','state','version','lockVersion'].map(key => [key,link[key]]));
    const projectRow = { active:true, memberUids:[uid], foremanUids:[], demoCommit:0 };
    const seed = new Map([
      ['users/'+uid,{uid,email,accountState:'active',disabled:false}], ['employeeIdentityLinks/'+uid,link],
      ['employeeIdentityClaims/'+employeeId,claim], ['employees/'+employeeId,employee],
      ['newHireIntakes/'+intakeId,{id:intakeId,emailCanonical:email}], ['projects/'+project,projectRow]
    ]);
    const extras = ['employees/p8-field-duplicate-1','newHireIntakes/p8-field-duplicate-1',
      'employeeIdentityLinks/p8-field-duplicate-1'];
    const manifest = [...seed.keys(),...extras];
    const owned = new Set();
    let authReads = 0;
    const binding = createLinkedFieldProductionReadBinding({ db,
      authApi:{getUser:async requested => { assert.equal(requested,uid); authReads++; return {...auth}; }},
      normalizeProject:(row,id) => ({id,active:row.active,memberUids:row.memberUids,foremanUids:row.foremanUids}) });
    const body = {projectId:project,formType:'harness-checklist',boundedFormPayload:{manufacturer_name:'Synthetic'},
      correlationId:'p8-field-correlation-1',idempotencyKey:'p8-field-idempotency-1'};
    const projectRef = db.doc('projects/'+project);
    async function commitIfAllowed(value) {
      return db.runTransaction(async tx => {
        const result = await binding.authorizeInTransaction(tx,body,uid);
        if (result.allowed) tx.update(projectRef,{demoCommit:value});
        return result.allowed;
      },{maxAttempts:3});
    }
    async function markerIs(value) { assert.equal((await projectRef.get()).data().demoCommit,value); }
    try {
      assert.ok((await db.getAll(...manifest.map(path => db.doc(path)))).every(snap => !snap.exists));
      const batch = db.batch();
      for (const [path,row] of seed) batch.create(db.doc(path),row);
      await batch.commit();
      for (const path of seed.keys()) owned.add(path);
      assert.equal(await commitIfAllowed(1),true); await markerIs(1);
      for (const path of extras) {
        const row = path.startsWith('employeeIdentityLinks/') ? {...link} : {id:'p8-field-duplicate-1',emailCanonical:email};
        await db.doc(path).create(row); owned.add(path);
        assert.equal(await commitIfAllowed(99),false); await markerIs(1);
        await db.doc(path).delete(); owned.delete(path);
      }
      await db.doc('employees/'+employeeId).update({identityVersion:2});
      assert.equal(await commitIfAllowed(99),false); await markerIs(1);
      await db.doc('employees/'+employeeId).update({identityVersion:1});
      await db.doc('employeeIdentityLinks/'+uid).update({authSnapshotHash:'b'.repeat(64)});
      assert.equal(await commitIfAllowed(99),false); await markerIs(1);
      await db.doc('employeeIdentityLinks/'+uid).set(link);
      await projectRef.update({memberUids:[]});
      assert.equal(await commitIfAllowed(99),false); await markerIs(1);
      await projectRef.update({memberUids:[uid]});
      await db.doc('employeeIdentityLinks/'+uid).update({operationLock:{operationId:'p8-field-pending',lockVersion:3}});
      assert.equal(await commitIfAllowed(99),false); await markerIs(1);
      await db.doc('employeeIdentityLinks/'+uid).set(link);

      // Deliberately inject gRPC ABORTED after reads; this tests actual SDK retry
      // invocation, NOT a natural predicate phantom/conflict or live Auth race.
      let attempts = 0;
      const readsBefore = authReads;
      const retriedAllow = await db.runTransaction(async tx => {
        attempts++;
        const result = await binding.authorizeInTransaction(tx,body,uid);
        if (attempts === 1) {
          assert.equal(result.allowed,true); auth.disabled = true;
          throw Object.assign(new Error('P8_DEMO_INJECTED_ABORT'),{code:10});
        }
        if (result.allowed) tx.update(projectRef,{demoCommit:99});
        return result.allowed;
      },{maxAttempts:3});
      assert.equal(attempts,2); assert.equal(authReads-readsBefore,2);
      assert.equal(retriedAllow,false); await markerIs(1);
      process.stdout.write('P8_FIELD_READ_MATRIX_PASS\n');
    } finally {
      try {
        // Never delete an unowned pre-existing path, even on preflight failure.
        for (const path of owned) await db.doc(path).delete();
        assert.ok((await db.getAll(...manifest.map(path => db.doc(path)))).every(snap => !snap.exists));
        process.stdout.write('P8_FIELD_READ_FIXTURE_CLEANUP_PASS\n');
      } finally { await deleteApp(app); }
    }
  });
