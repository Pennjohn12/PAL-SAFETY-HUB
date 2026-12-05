import test from 'node:test';
import assert from 'node:assert/strict';
import {completionFixture} from './helpers/daily-revision-completion-fixture.mjs';
const denied={code:'permission-denied',message:'Daily safety completion is unavailable.'};
test('explicit assigned Foreman completion creates one immutable atomic overlay trio and preserves original revision and signatures',async()=>{
  const f=await completionFixture(),before=structuredClone([...f.docs]),result=await f.make().finalizeRevision(f.request());
  assert.equal(result.status,'revision-completed');assert.equal(f.completions().length,3);assert.equal(f.counts().commits,5);assert.equal(f.writes(),17);
  for(const [p,row]of before)assert.deepEqual(f.docs.get(p),row);
  const overlay=f.docs.get('dailySafetyRevisionCompletions/'+result.completionId);
  assert.deepEqual(overlay.signatures.map(s=>s.slotId),['supervisor','attendee:0']);assert.ok(overlay.signatures.every(s=>!Object.hasOwn(s,'signature')));
  assert.equal(new Set(f.completions().map(([,r])=>JSON.stringify(r.createdAt))).size,1);
  assert.equal(f.docs.get(f.f.groups[0][0]).state,'awaiting-fresh-signoff');
});
test('explicit current project Admin or Office requires current enrolled fresh MFA',async()=>{
  for(const role of ['admin','office']){
    const f=await completionFixture(),profile=f.docs.get('users/'+f.f.admin);Object.assign(profile,{role,accessLevel:role});
    const request=f.request();request.auth=f.f.auth(f.f.admin);
    assert.equal((await f.make().finalizeRevision(request)).status,'revision-completed');
  }
});
test('employee unassigned Foreman expired MFA missing enrollment revoked session and missing project access deny finalizer',async()=>{
  for(const mutate of [f=>f.requestAuth=f.f.auth(f.f.attendee),f=>f.docs.get('projects/'+f.f.project).foremanUids=[],
    f=>{f.requestAuth=f.f.auth(f.f.admin);delete f.requestAuth.token.firebase;},
    f=>{f.requestAuth=f.f.auth(f.f.admin);f.requestAuth.token.auth_time=600;},
    f=>{f.requestAuth=f.f.auth(f.f.admin);f.f.auths.get(f.f.admin).multiFactor.enrolledFactors=[];},
    f=>f.f.auths.get(f.f.author).tokensValidAfterTime=new Date(999000).toISOString(),
    f=>{f.requestAuth=f.f.auth(f.f.admin);f.docs.get('projects/'+f.f.project).memberUids=f.docs.get('projects/'+f.f.project).memberUids.filter(uid=>uid!==f.f.admin);}]){
    const f=await completionFixture();mutate(f);const request=f.request();if(f.requestAuth)request.auth=f.requestAuth;
    await assert.rejects(f.make().finalizeRevision(request),denied);assert.equal(f.completions().length,0);
  }
});
test('each missing required signature remains held with no completion write or automatic finalization',async()=>{
  for(const group of [1,3]){
    const f=await completionFixture();f.docs.delete(f.f.groups[group][0]);
    assert.deepEqual(await f.make().finalizeRevision(f.request()),{status:'held-incomplete-signoff'});assert.equal(f.completions().length,0);assert.equal(f.writes(),14);
  }
});
test('current signer disabled unverified revoked profile project and exact link version changes prevent completion',async()=>{
  for(const mutate of [f=>f.f.auths.get(f.f.attendee).disabled=true,f=>f.f.auths.get(f.f.attendee).emailVerified=false,
    f=>f.f.auths.get(f.f.attendee).tokensValidAfterTime=new Date(1001000).toISOString(),
    f=>f.docs.get('users/'+f.f.attendee).accountState='disabled',f=>f.docs.get('users/'+f.f.attendee).operationLock='busy',
    f=>f.docs.get('projects/'+f.f.project).memberUids=f.docs.get('projects/'+f.f.project).memberUids.filter(uid=>uid!==f.f.attendee),
    f=>{const link=f.docs.get('employeeIdentityLinks/'+f.f.attendee),claim=f.docs.get('employeeIdentityClaims/'+f.f.attendee+'-employee');
      Object.assign(link,{version:4,lockVersion:4});Object.assign(claim,{version:4,lockVersion:4});}]){
    const f=await completionFixture();mutate(f);await assert.rejects(f.make().finalizeRevision(f.request()),denied);assert.equal(f.completions().length,0);
  }
});
test('tampered signature operation audit assignment provenance and atomic timestamps never become completion evidence',async()=>{
  for(const mutate of [f=>f.docs.get(f.f.groups[3][0]).signature='changed payload',f=>f.docs.get(f.f.groups[3][0]).revisionFingerprint='0'.repeat(64),
    f=>f.docs.get(f.f.groups[3][1]).result.slotId='supervisor',f=>f.docs.get(f.f.groups[3][2]).actorHash='0'.repeat(64),
    f=>f.docs.delete(f.f.groups[3][1]),f=>f.docs.get(f.f.groups[3][2]).createdAt.nanoseconds++,
    f=>f.docs.get(f.f.groups[2][1]).slotId='attendee:7',f=>f.docs.get(f.f.groups[3][0]).assignmentId='0'.repeat(64)]){
    const f=await completionFixture();mutate(f);
    await assert.rejects(f.make().finalizeRevision(f.request()),denied);assert.equal(f.completions().length,0);
  }
});
test('exact replay and fresh-service read-only confirmation preserve one completion; changed requests cannot replace it',async()=>{
  const f=await completionFixture(),request=f.request(),first=await f.make().finalizeRevision(request),snapshot=structuredClone(f.completions());
  assert.deepEqual(await f.make().finalizeRevision(request),first);assert.deepEqual(await f.make().reconcileRevisionCompletion(request),first);
  for(const patch of [{idempotencyKey:'different-completion-key'},{correlationId:'different-correlation'},{expectedRevisionFingerprint:'0'.repeat(64)}])
    await assert.rejects(f.make().finalizeRevision({...request,data:{...request.data,...patch}}),denied);
  assert.deepEqual(f.completions(),snapshot);assert.equal(f.writes(),17);assert.equal(f.counts().commits,5);
});
test('lost acknowledgement preserves committed completion and requires explicit current-authorized fresh-service confirmation',async()=>{
  const f=await completionFixture(),request=f.request();let lost=false;
  f.onSettled(staged=>{if(staged===3&&!lost){lost=true;throw Error('private lost ACK');}});
  await assert.rejects(f.make().finalizeRevision(request),denied);assert.equal(f.completions().length,3);
  f.onSettled(null);assert.equal((await f.make().reconcileRevisionCompletion(request)).status,'revision-completed');assert.equal(f.writes(),17);
});
test('failure at each completion create rolls back all three records; retries use current eligibility',async()=>{
  for(const i of [1,2,3]){const f=await completionFixture();f.failAt(i);await assert.rejects(f.make().finalizeRevision(f.request()),denied);assert.equal(f.completions().length,0);}
  const f=await completionFixture();f.onCommit(()=>{f.f.auths.get(f.f.attendee).disabled=true;});
  await assert.rejects(f.make().finalizeRevision(f.request()),denied);assert.equal(f.completions().length,0);assert.equal(f.writes(),14);
});
test('signer access change across completion ledger awaits denies before staging',async()=>{
  const f=await completionFixture();let changed=false;
  f.onRead(ref=>{if(ref.path?.startsWith('dailySafetyRevisionCompletions/')&&!changed){changed=true;f.f.auths.get(f.f.attendee).disabled=true;}});
  await assert.rejects(f.make().finalizeRevision(f.request()),denied);assert.equal(f.completions().length,0);
});
test('activation withdrawal before staged commit aborts but withdrawal after commit preserves uncertain completion',async()=>{
  const before=await completionFixture();before.onTimestamp(()=>before.setMode('disabled'));
  await assert.rejects(before.make().finalizeRevision(before.request()),denied);assert.equal(before.completions().length,0);
  const after=await completionFixture();after.onSettled(staged=>{if(staged===3)after.setMode('disabled');});
  await assert.rejects(after.make().finalizeRevision(after.request()),denied);assert.equal(after.completions().length,3);
  after.onSettled(null);after.setMode('enabled');assert.equal((await after.make().reconcileRevisionCompletion(after.request())).status,'revision-completed');assert.equal(after.writes(),17);
});
test('missing partial tampered and predating completion receipts refuse confirmation without repair',async()=>{
  const absent=await completionFixture();await assert.rejects(absent.make().reconcileRevisionCompletion(absent.request()),denied);assert.equal(absent.completions().length,0);
  for(const mutate of [f=>f.docs.delete(f.completions()[1][0]),f=>f.completions()[0][1].signatures[0].actorUid='another',
    f=>f.completions()[2][1].createdAt.nanoseconds++,f=>{for(const [,r]of f.completions())r.createdAt.seconds=99;}]){
    const f=await completionFixture();await f.make().finalizeRevision(f.request());mutate(f);const before=structuredClone(f.completions());
    await assert.rejects(f.make().reconcileRevisionCompletion(f.request()),denied);assert.deepEqual(f.completions(),before);assert.equal(f.writes(),17);
  }
});
test('complete legacy v1 signatures are held until each actual current signer explicitly supplies a fresh v2 signature',async()=>{
  const f=await completionFixture({legacySignatures:true}),legacy=structuredClone(f.f.groups.filter((_,i)=>i===1||i===3).flat().map(p=>[p,f.docs.get(p)]));
  assert.deepEqual(await f.make().finalizeRevision(f.request()),{status:'held-incomplete-signoff'});assert.equal(f.completions().length,0);
  const fingerprint=f.request().data.expectedRevisionFingerprint;
  for(const [uid,body]of [[f.f.author,f.f.supervisor],[f.f.attendee,f.f.own]])await f.makeSignV2().signRevision({auth:f.f.auth(uid),data:{...body,expectedRevisionFingerprint:fingerprint}});
  assert.equal((await f.make().finalizeRevision(f.request())).status,'revision-completed');
  for(const [p,row]of legacy)assert.deepEqual(f.docs.get(p),row);assert.equal(f.writes(),23);
});
test('request and finalizer Auth are snapshotted before asynchronous callbacks; malformed or disabled requests never dispatch',async()=>{
  const f=await completionFixture(),request=f.request(),initialUid=request.auth.uid;let changed=false;
  f.onRead(()=>{if(!changed){changed=true;request.auth.uid=f.f.attendee;request.data.projectId='other';}});
  const result=await f.make().finalizeRevision(request);assert.equal(f.docs.get('dailySafetyRevisionCompletions/'+result.completionId).finalizedBy,initialUid);
  const deniedFixture=await completionFixture();let authCalls=0;deniedFixture.onAuth(()=>authCalls++);
  for(const patch of [{actorUid:'forged'},{revisionId:'legacy-row'},{projectId:'bad/project'}])
    await assert.rejects(deniedFixture.make().finalizeRevision({...deniedFixture.request(),data:{...deniedFixture.request().data,...patch}}),denied);
  assert.equal(authCalls,0);deniedFixture.setMode('disabled');let bodyRead=false;
  const trapped=Object.defineProperty({},'data',{enumerable:true,get(){bodyRead=true;throw Error('private body');}});
  await assert.rejects(deniedFixture.make().finalizeRevision(trapped),denied);assert.equal(bodyRead,false);assert.equal(authCalls,0);
});
test('the original signed document and revision roster cannot change underneath complete signature receipts',async()=>{
  for(const mutate of [f=>f.docs.get(f.f.parentPath).documentData.notes='changed original',
    f=>f.docs.get(f.f.groups[0][0]).documentData.signIns.push({printName:'Another',signature:''})]){
    const f=await completionFixture();mutate(f);await assert.rejects(f.make().finalizeRevision(f.request()),denied);assert.equal(f.completions().length,0);
  }
});
