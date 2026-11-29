import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildPayrollFlowSource,loadPayrollFlowSource,PAYROLL_FLOW_PINS} from '../tools/package6-payroll-flow-source.mjs';
import {payrollFlowFixture,payrollCrewFixture,flowCandidate} from './helpers/package6-payroll-flow-fixture.mjs';
import {createSensitivePayrollReview} from '../assets/js/security/sensitive-payroll-review.js';
import {buildSensitiveSeparationCandidate} from '../tools/package6-sensitive-separation-candidate.mjs';
function assertSeparated(f){
  const ordinary=[...f.docs].filter(([p])=>!p.startsWith('sensitive')&&!p.startsWith('users/'));
  assert.doesNotMatch(JSON.stringify(ordinary),/last4Ssn|ssnLast4|0000|requestSecret|bankAccount|routingNumber/);
  assert.equal(f.docs.get('sensitivePayrollForms/payroll-1').documentData.rows.length,1);
  assert.equal([...f.docs.keys()].filter(p=>p.startsWith('sensitiveDailyAccessVaults/')).length,1);
  assert.equal(f.docs.get(f.sessionPath).submissionCount,1);
}
test('actual generated writer and protected reviewer share one store and expose only projected ordinary attendance',async()=>{
  const f=payrollFlowFixture(),flow=f.make();assert.deepEqual(await flow.submitDailyAccess(f.submit()),{confirmation:f.confirmation,status:'saved'});
  assertSeparated(f);const review=await flow.getSensitivePayrollReviewV1(f.request());
  assert.equal(review.record.documentData.rows[0].ssnLast4,'0000');assert.equal(review.record.documentData.rows[0].dailyAccessSubmissionId,f.confirmation);
  assert.equal(f.audits().length,1);assert.equal(f.audits()[0].decision,'allowed');
  assert.doesNotMatch(JSON.stringify(f.audits()),/0000|Synthetic Worker|requestSecret|Synthetic payroll processing/);
});
test('interrupted writes at every atomic stage leave no partial records or saved result; explicit retry commits exactly once',async()=>{
  for(const stage of [1,2,3,4]){
    const f=payrollFlowFixture();f.failAt(stage);
    await assert.rejects(f.make().submitDailyAccess(f.submit()),{code:'unavailable',message:'Protected payroll is unavailable.'});
    assert.equal(f.writes(),0);assert.equal(f.docs.get(f.sessionPath).submissionCount,0);assert.equal(f.docs.get('sensitivePayrollForms/payroll-1').documentData.rows.length,0);
    assert.equal(f.docs.has(f.sessionPath+'/submissions/'+f.confirmation),false);
    f.failAt(0);await f.make().submitDailyAccess(f.submit());assertSeparated(f);
  }
});
test('lost acknowledgement and fresh server retry confirm exact prior commit without another row receipt or counter increment',async()=>{
  const f=payrollFlowFixture();f.loseAck();await assert.rejects(f.make().submitDailyAccess(f.submit()),{code:'unavailable'});
  assertSeparated(f);const count=f.writes();assert.deepEqual(await f.make().submitDailyAccess(f.submit()),{confirmation:f.confirmation,status:'saved'});
  assert.equal(f.writes(),count);assertSeparated(f);
  f.payload.last4Ssn='9999';await assert.rejects(f.make().submitDailyAccess(f.submit()),{code:'already-exists'});assert.equal(f.writes(),count);
});
test('transaction callback retry commits once and corrupt partial replay is held without repair or false success',async()=>{
  const f=payrollFlowFixture();f.retryOnce();await f.make().submitDailyAccess(f.submit());assertSeparated(f);assert.equal(f.commits(),1);
  for(const mutate of [q=>q.docs.delete(q.sessionPath+'/submissions/'+q.confirmation),q=>q.docs.get('sensitivePayrollForms/payroll-1').documentData.rows=[],
    q=>q.docs.get(q.sessionPath+'/submissions/'+q.confirmation).last4Ssn='0000',q=>q.docs.get('sensitivePayrollForms/payroll-1').documentData.rows[0].luNumber='wrong-local']){
    const q=payrollFlowFixture();await q.make().submitDailyAccess(q.submit());mutate(q);const count=q.writes();
    await assert.rejects(q.make().submitDailyAccess(q.submit()),{code:'failed-precondition'});assert.equal(q.writes(),count);
  }
});
test('writer rejects malformed cross-project and reviewer-incompatible private sources before ordinary or private writes',async()=>{
  for(const mutate of [p=>p.projectId='another-project',p=>p.workDate='2026-10-30',p=>p.documentData.bankAccountNumber='private',p=>p.formKey='weekly-payroll']){
    const f=payrollFlowFixture();mutate(f.docs.get('sensitivePayrollForms/payroll-1'));
    await assert.rejects(f.make().submitDailyAccess(f.submit()));assert.equal(f.writes(),0);
  }
});
test('new exact private-master helper survives callback retry and lost acknowledgement without random-ID duplicates',async()=>{
  const f=payrollCrewFixture();f.retryOnce();f.loseAck();
  await assert.rejects(f.make().createPayrollCrewSessionV1(f.createRequest()));const count=f.writes();
  const {payrollId:id}=await f.make().createPayrollCrewSessionV1(f.createRequest());
  assert.match(id,/^[a-f0-9]{64}$/);assert.equal(f.writes(),count);assert.equal([...f.docs.keys()].filter(p=>p.startsWith('sensitivePayrollForms/')).length,1);
  assert.equal(f.docs.get('sensitivePayrollForms/'+id).documentData.rows.length,0);
});
test('newly written payroll is denied to ordinary Office and revoked reviewer while fresh approved reviewer can still work',async()=>{
  const f=payrollFlowFixture();await f.make().submitDailyAccess(f.submit());const rows=f.docs.get('sensitivePayrollForms/payroll-1').documentData.rows;
  f.profile.sensitiveVaultAccess=false;await assert.rejects(f.make().getSensitivePayrollReviewV1(f.request()),{code:'permission-denied'});
  f.profile.sensitiveVaultAccess=true;f.user.disabled=true;await assert.rejects(f.make().getSensitivePayrollReviewV1(f.request()),{code:'permission-denied'});
  f.user.disabled=false;assert.equal((await f.make().getSensitivePayrollReviewV1(f.request())).status,'payroll-review-ready');assert.deepEqual(f.docs.get('sensitivePayrollForms/payroll-1').documentData.rows,rows);
});
test('actual memory-only reviewer invalidates a pending new-payroll response across A logout B A without automatic refresh',async()=>{
  const f=payrollFlowFixture();await f.make().submitDailyAccess(f.submit());let observe,release,calls=0;const shown=[],auth={currentUser:{uid:f.uid}};
  const client=createSensitivePayrollReview({auth,onIdTokenChanged:(a,next)=>{observe=next;next(a.currentUser);return()=>{};},
    readPayroll:async data=>{calls++;const reply=await f.make().getSensitivePayrollReviewV1({auth:f.auth,data});await new Promise(r=>release=r);return reply;},
    view:{clear:()=>{shown.length=0;return true;},render:r=>{shown.push(r);return true;},setStatus:()=>{}},readActivationMode:()=> 'enabled'});
  client.selectPayroll({payrollId:'payroll-1',projectId:'project-1'});const pending=client.open({purpose:f.request().data.purpose,correlationId:f.request().data.correlationId});
  // Drain actual policy promises until the synthetic transport is holding reply.
  for(let i=0;i<100&&!release;i++)await Promise.resolve();assert.equal(typeof release,'function');
  for(const uid of [null,'other-reviewer',f.uid]){auth.currentUser=uid?{uid}:null;observe(auth.currentUser);}
  release();assert.deepEqual(await pending,{status:'unavailable'});assert.equal(shown.length,0);assert.equal(calls,1);client.close();
});
test('inactive flow refuses writer before data getters and preserves the exact previously qualified candidate rules',async()=>{
  const f=payrollFlowFixture();f.setMode('disabled');let touches=0;
  await assert.rejects(f.make().submitDailyAccess(Object.defineProperty({},'data',{get(){touches++;throw Error();}})),{code:'failed-precondition'});
  assert.equal(touches,0);assert.equal(f.writes(),0);assert.equal(flowCandidate.rules,buildSensitiveSeparationCandidate().rules);
  assert.equal(flowCandidate.state,'INACTIVE_SOURCE_ONLY_NO_ENDPOINT_SDK_OR_DEPLOYMENT');
});

test('exact source closure contains the factory and every local JS/JSON dependency with no SDK or default entry',()=>{
  const bundle=buildPayrollFlowSource();assert.equal(bundle.manifest.files.length,33);assert.equal(Object.keys(PAYROLL_FLOW_PINS).length,32);
  assert.deepEqual(bundle.manifest.operations,['createPayrollCrewSessionV1','getSensitivePayrollReviewV1','recordPayrollCheckoutV1','submitDailyAccess']);
  for(const row of bundle.manifest.files){assert.equal(Buffer.byteLength(bundle.files[row.path]),row.bytes);assert.equal(createHash('sha256').update(bundle.files[row.path]).digest('hex'),row.sha256);}
  assert.ok(!Object.keys(bundle.files).includes('functions/index.js'));assert.ok(!Object.keys(bundle.files).some(p=>p.includes('node_modules')));
  assert.ok(bundle.files['functions/linked-field-form-catalog.json']);
  const read=name=>fs.readFileSync(new URL('../'+name,import.meta.url));
  for(const target of ['functions/sensitive-payroll-review-service.js','functions/linked-field-form-catalog.json'])
    assert.throws(()=>buildPayrollFlowSource(name=>name===target?Buffer.concat([read(name),Buffer.from(' ')]):read(name)),{message:'P6_FLOW_CLOSURE_DENIED'});
  const changed=structuredClone(bundle);changed.files[changed.manifest.entry]+='\n';
  assert.throws(()=>loadPayrollFlowSource(changed),{message:'P6_FLOW_CLOSURE_DENIED'});
});

test('same semantic attendance record with reordered fields still confirms without duplicate writes',async()=>{
  const f=payrollFlowFixture();await f.make().submitDailyAccess(f.submit());const path=f.sessionPath+'/submissions/'+f.confirmation;
  f.docs.set(path,Object.fromEntries(Object.entries(f.docs.get(path)).reverse()));const count=f.writes();
  assert.equal((await f.make().submitDailyAccess(f.submit())).status,'saved');assert.equal(f.writes(),count);
});

test('revocation during review of freshly written payroll releases no contents and leaves source receipts unchanged',async()=>{
  const f=payrollFlowFixture();await f.make().submitDailyAccess(f.submit());const count=f.writes();
  f.onRead(path=>{if(path==='sensitivePayrollForms/payroll-1')f.profile.sensitiveVaultAccess=false;});
  await assert.rejects(f.make().getSensitivePayrollReviewV1(f.request()),{code:'permission-denied'});
  assertSeparated(f);assert.equal(f.writes(),count+2);assert.ok(f.audits().every(row=>row.decision==='denied'));
});

test('activation withdrawal after committed writer response is held; fresh explicit retry confirms only after re-enabled',async()=>{
  const f=payrollFlowFixture(),flow=f.make(),run=f.db.runTransaction;
  f.db.runTransaction=async(...args)=>{const value=await run(...args);f.setMode('disabled');return value;};
  await assert.rejects(flow.submitDailyAccess(f.submit()),{code:'failed-precondition'});assertSeparated(f);const count=f.writes();
  f.db.runTransaction=run;f.setMode('enabled');assert.equal((await f.make().submitDailyAccess(f.submit())).status,'saved');assert.equal(f.writes(),count);
});
