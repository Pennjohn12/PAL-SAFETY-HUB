import test from 'node:test';
import assert from 'node:assert/strict';
import {payrollReviewRuntimeQualificationFixture} from '../tools/package6-payroll-review-runtime-qualification.mjs';
import {createPayrollReviewQualificationJournal,preparePayrollReviewOwnedRuntime} from '../tools/package6-payroll-review-owned-runtime.mjs';
import {buildPayrollReviewRuntimeSource} from '../tools/package6-payroll-review-runtime-source.mjs';
const fixture=()=>payrollReviewRuntimeQualificationFixture('p6review-'+'a'.repeat(32));
const id=i=>'sensitiveVaultAuditEvents/'+i.repeat(8)+'-'+i.repeat(4)+'-'+i.repeat(4)+'-'+i.repeat(4)+'-'+i.repeat(12);
test('owned journal durably plans only exact fixed paths and caps distinct audit admissions before writes',()=>{
  const rows=[],f=fixture(),admit=createPayrollReviewQualificationJournal(f,{create:s=>{rows.push(s);return true;},append:s=>{rows.push(s);return true;}});
  assert.deepEqual(JSON.parse(rows[0]),{version:1,project:f.project,owner:f.owner,paths:f.fixedPaths,maxAuditPaths:2});
  assert.throws(()=>admit('sensitivePayrollForms/other'));assert.throws(()=>admit('sensitiveVaultAuditEvents/'+'-'.repeat(36)));
  admit(id('a'));assert.throws(()=>admit(id('a')));admit(id('b'));assert.throws(()=>admit(id('c')));assert.equal(rows.length,3);
  const changed=fixture();changed.seeds.get('users/reviewer-1').role='admin';assert.throws(()=>createPayrollReviewQualificationJournal(changed,{create(){assert.fail();},append(){assert.fail();}}));
  const failing=createPayrollReviewQualificationJournal(f,{create(){return true;},append(){throw Error('SYNTHETIC_PERSIST_FAILURE');}});
  assert.throws(()=>failing(id('a')),/SYNTHETIC_PERSIST_FAILURE/);
  assert.throws(()=>createPayrollReviewQualificationJournal(f,{create:()=>Promise.resolve(true),append:()=>true}));
  const asynchronous=createPayrollReviewQualificationJournal(f,{create:()=>true,append:()=>Promise.resolve(true)});assert.throws(()=>asynchronous(id('a')));
});
function options(){
  const f=fixture(),app={options:{projectId:f.project}},journal=[];let terminated=0,closed=0,deletes=0,exercises=0;
  const unexpected={exists:true,data:()=>({fixtureOwner:'UNOWNED PRIVATE',private:'MUST NOT LOG'}),updateTime:null};
  const db={projectId:f.project,doc:()=>({get:async()=>unexpected,delete:async()=>{deletes++;}}),getAll:async(...refs)=>refs.map(()=>unexpected),batch:()=>assert.fail('unexpected write'),runTransaction:()=>assert.fail('unexpected transaction')};
  return {f,journal,counts:()=>({terminated,closed,deletes,exercises}),actions:{exercise:async()=>{exercises++;},terminate:async()=>{terminated++;},deleteApp:async()=>{closed++;}},
    value:{env:{GCLOUD_PROJECT:f.project,GOOGLE_CLOUD_PROJECT:f.project,FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',
      PAL_APPROVED_P6_REVIEW_RUNTIME:'CONTROL_ROOM_ONE_RUN',PAL_P6_REVIEW_CREDENTIAL_MODE:'MEMORY_ONLY_SYNTHETIC'},fixture:f,db,
      witness:{begin(){},take(){return null;},cancel(){}},ledgerPorts:{isServerTimestamp:()=>false,isIncrement:()=>false,isTimestamp:()=>false,readTimestamp:()=>assert.fail(),earliestMillis:0},
      journal:{create:s=>{journal.push(s);return true;},append:s=>{journal.push(s);return true;}},runtimeOptions:{bundle:buildPayrollReviewRuntimeSource(),app,getFirestore:()=>db,onCall:(_,handler)=>handler,
        HttpsError:class extends Error {},serverTimestamp:()=>({synthetic:true}),readActivationMode:()=> 'enabled'}}};
}
test('owned assembly refuses mismatched projects and modified scope before journal or native operations',()=>{
  for(const mutate of [p=>p.value.db.projectId='demo-pal-package6-payroll-flow',p=>{p.value.fixture={...p.value.fixture,fixedPaths:['other/path',...p.value.fixture.fixedPaths.slice(1)]};},p=>p.value.env.FIRESTORE_EMULATOR_HOST='127.0.0.1:443']){
    const p=options();mutate(p);
    assert.throws(()=>preparePayrollReviewOwnedRuntime(p.value));assert.equal(p.journal.length,0);assert.deepEqual(p.counts(),{terminated:0,closed:0,deletes:0,exercises:0});
  }
});
test('owned lifecycle preserves primary and cleanup failures on unexpected state without deletes and consumes its invocation',async()=>{
  const p=options(),owned=preparePayrollReviewOwnedRuntime(p.value);assert.equal(owned.executionReady,false);assert.equal(p.journal.length,1);
  assert.deepEqual(p.counts(),{terminated:0,closed:0,deletes:0,exercises:0});
  await assert.rejects(owned.run(p.actions),error=>{
    assert.match(error.message,/P6_FLOW_PRIMARY_ASSERTION/);assert.match(error.message,/P6_FLOW_CLEANUP_ASSERTION/);
    assert.doesNotMatch(error.message,/UNOWNED|PRIVATE|MUST NOT LOG/);return true;
  });
  assert.deepEqual(p.counts(),{terminated:1,closed:1,deletes:0,exercises:0});
  await assert.rejects(owned.run(p.actions),/P6_REVIEW_OWNED_RUNTIME_DENIED/);
  assert.deepEqual(p.counts(),{terminated:1,closed:1,deletes:0,exercises:0});
});
