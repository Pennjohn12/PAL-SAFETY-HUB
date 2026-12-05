// Item 3: saved-page/current 47-file host authority boundaries.
// Every external port is modeled. No SDK, browser, cloud or real account proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createFullPageFixture} from './helpers/package6-document-full-page-fixture.mjs';

async function approved() {
  const x=createFullPageFixture();
  await assert.rejects(x.upload.run());
  const receipt=await x.upload.c.window.recoverSensitiveUpload();
  assert.ok(receipt);
  const grant=[...x.server.rows].find(([p])=>p.startsWith('publicIntakeUploadAuthorizations/'));
  assert.deepEqual(await x.scan(grant[0].split('/')[1]),{code:200,body:{status:'clean'}});
  assert.equal((await x.office.status()).counts.clean,1);
  await x.office.request(receipt.record.path);
  const pending=x.office.calls.find(c=>c.route==='requestSensitiveIntakeDownloadV1').result;
  await x.admin.queue();
  assert.equal((await x.admin.approve(pending.approvalId)).phase,'approved');
  assert.equal((await x.office.status()).counts.clean,1);
  return {...x,path:receipt.record.path,approvalId:pending.approvalId};
}
const requests=x=>x.office.calls.filter(c=>c.route==='requestSensitiveIntakeDownloadV1');
function preserved(x,objects) {
  assert.equal(x.server.rows.get('sensitiveDownloadApprovals/'+x.approvalId).state,'approved');
  assert.equal(x.server.commits.length,0);
  assert.equal(x.server.reviewCounts().downloads,0);
  assert.equal(x.office.opened.length,0);assert.equal(x.admin.opened.length,0);
  assert.deepEqual(x.server.objectEntries(),objects);
  assert.equal(x.server.counts().deleteAttempts,0);
}
for(const [label,change] of [
  ['token revocation',x=>{x.server.users.get(x.server.identity.uid).tokensValidAfterTime=new Date(Date.now()+1000).toISOString();}],
  ['removed MFA enrollment',x=>{x.server.users.get(x.server.identity.uid).multiFactor.enrolledFactors=[];}],
  ['changed verified email',x=>{x.server.users.get(x.server.identity.uid).email='changed@example.invalid';}],
  ['unverified email',x=>{x.server.users.get(x.server.identity.uid).emailVerified=false;}]
]) test('loaded approved page with '+label+' cannot release or rearm a stale download',async()=>{
  const x=await approved(),objects=x.server.objectEntries();change(x);
  const before=requests(x).length;
  assert.equal(await x.office.request(x.path),undefined);
  assert.equal(requests(x).length,before+1);
  assert.equal(requests(x).at(-1).error.code,'permission-denied');
  assert.doesNotMatch(requests(x).at(-1).error.message,/https:\/\/|PRIVATE/);
  preserved(x,objects);
  await x.office.status();
  assert.doesNotMatch(x.office.target.innerHTML,/Request Protected Download/);
  await x.office.request(x.path);
  assert.equal(requests(x).length,before+1,'denied refresh cannot rearm a stale selection');
  preserved(x,objects);
});

test('copied protected path and approval cannot grant an ordinary employee access',async()=>{
  const x=await approved(),objects=x.server.objectEntries(),before=x.server.mutations.length;
  const auth=x.server.employeeAuth(),purpose='Synthetic payroll identity review';
  for(const [route,data] of [
    ['getSensitiveIntakeVaultV1',{intakeId:x.server.intakeId,purpose}],
    ['requestSensitiveIntakeDownloadV1',{intakeId:x.server.intakeId,path:x.path,purpose}],
    ['inspectSensitiveDownloadApprovalV1',{approvalId:x.approvalId,intakeId:x.server.intakeId,path:x.path,purpose}],
    ['approveSensitiveIntakeDownloadV1',{approvalId:x.approvalId}]
  ]) await assert.rejects(x.server.routes[route]({auth,data}),e=>e.code==='permission-denied'&&!/https:\/\/|PRIVATE/.test(e.message));
  assert.equal(x.server.mutations.length,before,'ordinary employee denials cannot mutate the approved record');
  preserved(x,objects);
});

test('approval belonging to another requester cannot be consumed by the loaded page',async()=>{
  const x=await approved(),objects=x.server.objectEntries();
  const key='sensitiveDownloadApprovals/'+x.approvalId;
  x.server.rows.get(key).requesterUid=x.server.employeeAuth().uid;x.server.bump(key);
  // The server may create a new pending request for the legitimate reviewer;
  // it must never consume the copied approval or publish its file URL.
  const before=requests(x).length;
  await x.office.request(x.path);
  assert.equal(requests(x).length,before+1,'exercise the current host rather than a stale UI no-op');
  preserved(x,objects);
});

for(const phase of ['during signing','after approval consumption']) test('loaded page suppresses release after authority changes '+phase,async()=>{
  const x=await approved(),objects=x.server.objectEntries();
  const revoke=()=>{x.server.users.get(x.server.identity.uid).disabled=true;};
  if(phase==='during signing')x.server.onSign(revoke);else x.server.afterConsume(revoke);
  assert.equal(await x.office.request(x.path),undefined);
  assert.equal(requests(x).at(-1).error.code,'permission-denied');
  assert.equal(x.office.opened.length,0);assert.equal(x.admin.opened.length,0);
  assert.equal(x.server.reviewCounts().downloads,1,'only one internal signature attempt');
  const consumed=phase==='after approval consumption';
  assert.equal(x.server.commits.length,consumed?1:0);
  assert.equal(x.server.rows.get('sensitiveDownloadApprovals/'+x.approvalId).state,consumed?'consumed':'approved');
  assert.deepEqual(x.server.objectEntries(),objects);assert.equal(x.server.counts().deleteAttempts,0);
  const calls=requests(x).length;
  await x.office.request(x.path);
  assert.equal(requests(x).length,calls,'uncertain release cannot repeat without explicit refresh');
});
