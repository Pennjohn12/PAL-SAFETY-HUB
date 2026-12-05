import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {payrollCrewFixture} from './helpers/package6-payroll-flow-fixture.mjs';
const sha=s=>createHash('sha256').update(s).digest('hex');
const denied={code:'permission-denied',message:'Protected crew operation is unavailable.'};
async function checkedIn(f){const c=await f.start(),reply=await f.make().submitDailyAccess({data:c.payload});return {...c,confirmation:reply.confirmation};}
function checkout(f,c,uid='crew-foreman'){return {auth:structuredClone(f.auths.get(uid)),data:{token:c.token,submissionId:c.confirmation,timeIn:'07:30',timeOut:'15:30',expectedVersion:0,idempotencyKey:'checkout-1',correlationId:'checkout-correlation-1'}};}
test('assigned Foreman creates master and session atomically; checkout and correction keep SSN private and audit actor before after time',async()=>{
  const f=payrollCrewFixture(),c=await checkedIn(f),q=checkout(f,c);
  assert.deepEqual(await f.make().recordPayrollCheckoutV1(q),{status:'checkout-recorded',version:1});
  const correction=structuredClone(q);Object.assign(correction.data,{timeOut:'16:30',expectedVersion:1,idempotencyKey:'correction-1',correlationId:'correction-correlation-1'});
  assert.deepEqual(await f.make().recordPayrollCheckoutV1(correction),{status:'checkout-recorded',version:2});
  const payroll=f.docs.get('sensitivePayrollForms/'+c.payrollId);assert.equal(payroll.documentData.rows[0].ssnLast4,'0000');assert.equal(payroll.documentData.rows[0].overtimeHours,'1.00');
  const ordinary=f.docs.get('dailyAccessSessions/'+c.token+'/submissions/'+c.confirmation);assert.equal(ordinary.totalHours,'9.00');assert.doesNotMatch(JSON.stringify(ordinary),/ssn|Ssn|0000|checkoutVersion/);
  const audits=[...f.docs].filter(([p])=>p.startsWith('sensitiveDailyAccessVaults/crewaudit_')).map(([,r])=>r);assert.equal(audits.length,3);
  assert.ok(audits.every(r=>r.actorUid==='crew-foreman'&&r.occurredAt.syntheticSentinel===true));
  const a=audits.find(r=>r.details.correlationId==='correction-correlation-1');assert.equal(a.details.changes.before.timeOut,'15:30');assert.equal(a.details.changes.after.timeOut,'16:30');
  assert.doesNotMatch(JSON.stringify(audits),/0000|creationSecret|Synthetic Worker/);
  const review=await f.make().getSensitivePayrollReviewV1({...f.request(),data:{...f.request().data,payrollId:c.payrollId}});assert.equal(review.record.documentData.rows[0].totalHours,'9.00');
  await assert.rejects(f.make().getSensitivePayrollReviewV1({auth:f.auths.get('crew-foreman'),data:{...f.request().data,payrollId:c.payrollId}}),{code:'permission-denied'});
});
test('unassigned Foreman email matches ordinary Office Admin and Employee do not grant crew writes',async()=>{
  for(const uid of ['crew-office','crew-admin','crew-employee','reviewer-1']){const f=payrollCrewFixture();await assert.rejects(f.make().createPayrollCrewSessionV1(f.createRequest(uid)),denied);assert.equal(f.writes(),0);}
  const f=payrollCrewFixture(),p=f.docs.get('projects/project-1');p.foremanUids=[];p.foremanEmails=['foreman@example.invalid'];p.memberUids=['crew-foreman'];
  await assert.rejects(f.make().createPayrollCrewSessionV1(f.createRequest()),denied);assert.equal(f.writes(),0);
});
test('explicit approved UID grant permits Office Admin cross-project writes but neither creates payroll review entitlement nor self-grants',async()=>{
  for(const uid of ['crew-office','crew-admin']){
    const f=payrollCrewFixture();f.grant(uid);const c=await f.make().createPayrollCrewSessionV1(f.createRequest(uid));
    assert.equal(c.status,'crew-created');assert.equal(f.docs.get('sensitiveCrewWriteGrants/'+uid).approvedByUid,'synthetic-approver');
    const audit=[...f.docs].find(([p])=>p.startsWith('sensitiveDailyAccessVaults/crewaudit_'))[1];assert.equal(audit.approvalId,'synthetic-approval-1');assert.equal(audit.approvedByUid,'synthetic-approver');
    if(uid==='crew-office')await assert.rejects(f.make().getSensitivePayrollReviewV1({auth:f.auths.get(uid),data:{...f.request().data,payrollId:c.payrollId}}),{code:'permission-denied'});
  }
  for(const mutate of [g=>g.uid='another-user',g=>g.enabled=false,g=>g.approvedByUid='crew-office',g=>g.permission='vault-read']){
    const f=payrollCrewFixture();f.grant('crew-office');mutate(f.docs.get('sensitiveCrewWriteGrants/crew-office'));
    await assert.rejects(f.make().createPayrollCrewSessionV1(f.createRequest('crew-office')),denied);assert.equal(f.writes(),0);
  }
});
test('role account grant revocation and project disable are checked again before writes and before replay',async()=>{
  for(const mutate of [f=>f.users.get('crew-office').disabled=true,f=>f.users.get('crew-office').tokensValidAfterTime=new Date(999000).toISOString(),
    f=>f.docs.get('sensitiveCrewWriteGrants/crew-office').enabled=false,f=>f.docs.get('projects/project-1').status='inactive']){
    const f=payrollCrewFixture();f.grant('crew-office');let once=false;
    f.onRead(p=>{if(p.startsWith('sensitivePayrollForms/')&&!once){once=true;mutate(f);}});
    await assert.rejects(f.make().createPayrollCrewSessionV1(f.createRequest('crew-office')),denied);assert.equal(f.writes(),0);
  }
  const f=payrollCrewFixture();await f.start();f.users.get('crew-foreman').disabled=true;await assert.rejects(f.make().createPayrollCrewSessionV1(f.createRequest()),denied);
});
test('creation and checkout audit failures are atomic; lost acknowledgement exact replay adds no duplicate writes or audit',async()=>{
  for(const stage of [1,2,3,4]){const f=payrollCrewFixture();f.failAt(stage);await assert.rejects(f.make().createPayrollCrewSessionV1(f.createRequest()),denied);assert.equal(f.writes(),0);}
  for(const stage of [1,2,3,4,5]){const f=payrollCrewFixture(),c=await checkedIn(f),count=f.writes();f.failAt(stage);await assert.rejects(f.make().recordPayrollCheckoutV1(checkout(f,c)),denied);assert.equal(f.writes(),count);assert.equal(f.docs.get('sensitivePayrollForms/'+c.payrollId).documentData.rows[0].timeOut,'');}
  const f=payrollCrewFixture(),c=await checkedIn(f),q=checkout(f,c);f.loseAck();await assert.rejects(f.make().recordPayrollCheckoutV1(q),denied);const count=f.writes();
  assert.deepEqual(await f.make().recordPayrollCheckoutV1(q),{status:'checkout-recorded',version:1});assert.equal(f.writes(),count);
  q.data.timeOut='16:30';await assert.rejects(f.make().recordPayrollCheckoutV1(q),denied);assert.equal(f.writes(),count);
});
test('checkout refuses foreign project identity missing companion mismatched version and missing audit without repair',async()=>{
  for(const mutate of [(f,c,q)=>q.data.expectedVersion=2,(f,c)=>f.docs.delete('dailyAccessSessions/'+c.token+'/submissions/'+c.confirmation),
    (f,c)=>f.docs.get('sensitivePayrollForms/'+c.payrollId).projectId='foreign-project']){
    const f=payrollCrewFixture(),c=await checkedIn(f),q=checkout(f,c);mutate(f,c,q);const count=f.writes();await assert.rejects(f.make().recordPayrollCheckoutV1(q),denied);assert.equal(f.writes(),count);
  }
  const f=payrollCrewFixture(),c=await checkedIn(f),q=checkout(f,c);await f.make().recordPayrollCheckoutV1(q);
  const id=sha(JSON.stringify(['crew-write-v1','checkout','crew-foreman','checkout-1']));f.docs.delete('sensitiveDailyAccessVaults/crewaudit_'+id);
  const count=f.writes();await assert.rejects(f.make().recordPayrollCheckoutV1(q),denied);assert.equal(f.writes(),count);
});

test('a previously committed checkout cannot confirm partial missing attendance and a later correction does not duplicate the earlier operation',async()=>{
  const f=payrollCrewFixture(),c=await checkedIn(f),q=checkout(f,c);await f.make().recordPayrollCheckoutV1(q);
  const correction=structuredClone(q);Object.assign(correction.data,{timeOut:'16:30',expectedVersion:1,idempotencyKey:'second-checkout',correlationId:'second-correlation'});
  await f.make().recordPayrollCheckoutV1(correction);const count=f.writes();assert.deepEqual(await f.make().recordPayrollCheckoutV1(q),{status:'checkout-recorded',version:1});assert.equal(f.writes(),count);
  f.docs.delete('dailyAccessSessions/'+c.token+'/submissions/'+c.confirmation);
  await assert.rejects(f.make().recordPayrollCheckoutV1(q),denied);assert.equal(f.writes(),count);
});

test('checkout rechecks Foreman assignment and exact Office grant approval before committing any time changes',async()=>{
  for(const kind of ['foreman-assignment','office-revoke','office-replaced']){
    const f=payrollCrewFixture(),c=await checkedIn(f),uid=kind==='foreman-assignment'?'crew-foreman':'crew-office';if(uid==='crew-office')f.grant(uid);
    const q=checkout(f,c,uid),count=f.writes();let changed=false;
    f.onRead(path=>{if(!changed&&path==='sensitivePayrollForms/'+c.payrollId){changed=true;
      if(kind==='foreman-assignment')f.docs.get('projects/project-1').foremanUids=[];
      else if(kind==='office-revoke')f.docs.get('sensitiveCrewWriteGrants/'+uid).enabled=false;
      else f.docs.get('sensitiveCrewWriteGrants/'+uid).approvalId='different-approval';
    }});
    await assert.rejects(f.make().recordPayrollCheckoutV1(q),denied);assert.equal(f.writes(),count);assert.equal(f.docs.get('sensitivePayrollForms/'+c.payrollId).documentData.rows[0].timeOut,'');
  }
});

test('post-commit disable withholds creation or checkout response without denying the committed audit or duplicating on later authorized confirmation',async()=>{
  for(const kind of ['create','checkout']){
    const f=payrollCrewFixture(),c=kind==='checkout'?await checkedIn(f):null,body=c?checkout(f,c):f.createRequest(),method=c?'recordPayrollCheckoutV1':'createPayrollCrewSessionV1';
    const run=f.db.runTransaction,count=f.writes();f.db.runTransaction=async(...args)=>{const value=await run(...args);f.users.get('crew-foreman').disabled=true;return value;};
    await assert.rejects(f.make()[method](body),denied);assert.ok(f.writes()>count);
    const committed=f.writes();f.db.runTransaction=run;f.users.get('crew-foreman').disabled=false;
    assert.equal((await f.make()[method](body)).status,c?'checkout-recorded':'crew-created');assert.equal(f.writes(),committed);
  }
});
