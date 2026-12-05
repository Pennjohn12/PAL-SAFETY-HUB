// Current generated host, injected memory ports only. These new partial-write
// cases are outside the canonical 31-write journey and confer no native credit.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createDocumentReviewFixture} from './helpers/package6-document-review-fixture.mjs';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {DOCUMENT_HOST_BUNDLE, documentFlowHash} from '../tools/package6-document-flow-runtime-plan.mjs';
const {chainedAuditEvent} = createRequire(import.meta.url)('../functions-public-intake/sensitive-vault-policy.js');
const purpose = 'Synthetic denial and recovery boundary';
const approvalPrefix = 'sensitiveDownloadApprovals/';
const auditPrefix = 'sensitiveVaultAuditEvents/';
const headPath = 'sensitiveVaultAuditState/head';

function fixture() {
  assert.equal(documentFlowHash(JSON.stringify(buildDocumentInitiationSource())), DOCUMENT_HOST_BUNDLE);
  let armed = false, fault = null;
  const attempts = [], commits = [];
  const writeObserver = {
    before(changes) {
      if (!armed) return;
      attempts.push(changes.map(({kind,path}) => ({kind,path})));
      if (fault?.phase === 'before' && changes.some(fault.match)) throw Error('PRIVATE injected before-commit fault');
    },
    after(_receipt, changes) {
      if (!armed) return;
      commits.push(changes.map(({kind,path}) => ({kind,path})));
      if (fault?.phase === 'after' && changes.some(fault.match)) throw Error('PRIVATE injected lost acknowledgement');
    }
  };
  const f = createDocumentReviewFixture({writeObserver});
  return {...f, attempts, commits,
    arm(value) { attempts.length=0; commits.length=0; fault=value; armed=true; },
    clearFault() { fault=null; },
    requestDownload(path) { return f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:f.intakeId,path,purpose}}); },
    queue() { return f.routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose}}); }
  };
}
async function upload(f, clean=false) {
  const bytes=Buffer.from('%PDF-test');
  const grant=await f.routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',name:'synthetic.pdf',
    type:'Social Security Card',contentType:'application/pdf',size:bytes.length}});
  await f.put(grant.uploadUrl,bytes,'application/pdf');
  await f.routes.finalizePublicIntakeUploadV2({data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}});
  if(clean) assert.deepEqual(await f.scan(grant.authorizationId),{code:200,body:{status:'clean'}});
  return grant;
}
function proof(f, before, expected) {
  const changes=f.mutations.slice(before.mutations), byCollection={};
  for(const row of changes) { const key=row.path.split('/')[0]; byCollection[key]=(byCollection[key]||0)+1; }
  assert.deepEqual(byCollection,expected.collections);
  assert.deepEqual(f.commits.map(group=>group.length),expected.commits);
  assert.equal(changes.length,expected.writes);
  assert.equal(f.reviewCounts().downloads-before.downloads,expected.signs||0);
  assert.deepEqual(f.objectEntries(),before.objects,'a denied review action must not mutate/delete either object');
  assert.equal(f.counts().deleteAttempts,0);
  assert.equal(f.counts().puts,1); assert.equal(f.counts().copies,1);
  for(const change of changes) assert.ok(change.path.startsWith(approvalPrefix)||change.path.startsWith(auditPrefix)||change.path===headPath);
  let prior='';
  for(const [path,row] of f.rows) if(path.startsWith(auditPrefix)) {
    assert.equal(row.previousHash,prior); assert.equal(chainedAuditEvent(row,prior,row.occurredAt).eventHash,row.eventHash); prior=row.eventHash;
  }
  if(prior) assert.equal(f.rows.get(headPath).eventHash,prior);
  assert.doesNotMatch(JSON.stringify(changes),/PRIVATE injected|upload\.example|download\.example|grantToken/);
}
const snapshot=f=>({mutations:f.mutations.length,downloads:f.reviewCounts().downloads,objects:f.objectEntries()});
const audit=change=>change.path.startsWith(auditPrefix);
const approvalCreate=change=>change.kind==='add'&&change.path.startsWith(approvalPrefix);
const approvalConsume=change=>change.kind==='direct-update'&&change.path.startsWith(approvalPrefix);
const auditCollections={sensitiveVaultAuditEvents:1,sensitiveVaultAuditState:1};

for(const scenario of [
  {name:'lost approval-create acknowledgement',phase:'after',match:approvalCreate,writes:1,groups:[1],attempts:[1],auditCount:0},
  {name:'audit failure after approval creation',phase:'before',match:audit,writes:1,groups:[1],attempts:[1,2],auditCount:0},
  {name:'lost audit acknowledgement after approval creation',phase:'after',match:audit,writes:3,groups:[1,2],attempts:[1,2],auditCount:1}
]) test(`${scenario.name}: exact pending writes survive denied response; explicit queue adds its own audit`,async()=>{
  const f=fixture(),grant=await upload(f),before=snapshot(f); f.arm(scenario);
  await assert.rejects(f.requestDownload(grant.path),error=>error.code==='permission-denied'&&!/PRIVATE|https:\/\//.test(error.message));
  proof(f,before,{collections:{sensitiveDownloadApprovals:1,...(scenario.auditCount?auditCollections:{})},commits:scenario.groups,writes:scenario.writes});
  assert.deepEqual(f.attempts.map(group=>group.length),scenario.attempts);
  const pending=[...f.rows].filter(([path])=>path.startsWith(approvalPrefix));
  assert.equal(pending.length,1); assert.equal(pending[0][1].state,'pending');
  const writtenAudits=f.mutations.slice(before.mutations).filter(row=>row.path.startsWith(auditPrefix));
  for(const event of writtenAudits) {assert.equal(event.value.decision,'denied');assert.equal(event.value.correlationId,pending[0][0].slice(approvalPrefix.length));}
  // Explicit authorized inspection, not a second download request. This queue
  // itself writes an event plus the shared head: it is NOT a read-only recovery.
  f.clearFault(); const queue=await f.queue(); assert.equal(queue.approvals.length,1);assert.equal(queue.approvals[0].id,pending[0][0].slice(approvalPrefix.length));
  proof(f,before,{collections:{sensitiveDownloadApprovals:1,sensitiveVaultAuditEvents:scenario.auditCount+1,sensitiveVaultAuditState:scenario.auditCount+1},
    commits:[...scenario.groups,2],writes:scenario.writes+2});
  assert.equal(f.reviewCounts().approvals,1,'inspection cannot create a replacement pending request');
});

for(const phase of ['before','after']) test(`approval consumption ${phase}-commit failure: withheld URL and exact audit/approval effects`,async()=>{
  const f=fixture(),grant=await upload(f,true);
  const pending=await f.requestDownload(grant.path); await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  const before=snapshot(f);f.arm({phase,match:approvalConsume});
  await assert.rejects(f.requestDownload(grant.path),error=>error.code==='permission-denied'&&!/PRIVATE|https:\/\//.test(error.message));
  const consumed=phase==='after';
  proof(f,before,{collections:{...auditCollections,...(consumed?{sensitiveDownloadApprovals:1}:{})},commits:consumed?[2,1]:[2],writes:consumed?3:2,signs:1});
  assert.deepEqual(f.attempts.map(group=>group.length),[2,1]);
  const state=consumed?'consumed':'approved';assert.equal(f.rows.get(approvalPrefix+pending.approvalId).state,state);
  f.clearFault();const queue=await f.queue();assert.deepEqual(queue.approvals,[]);
  // Both outcomes disappear from the pending-only queue. Absence is not proof
  // of consumption, delivery or rollback. No automatic download resend here.
  assert.equal(f.rows.get(approvalPrefix+pending.approvalId).state,state);
  proof(f,before,{collections:{sensitiveVaultAuditEvents:2,sensitiveVaultAuditState:2,...(consumed?{sensitiveDownloadApprovals:1}:{})},
    commits:consumed?[2,1,2]:[2,2],writes:consumed?5:4,signs:1});
  assert.equal(f.reviewCounts().approvals,1);
});

test('missing vault denial writes an exact chained audit without modifying upload or approval records',async()=>{
  const f=fixture();await upload(f);const before=snapshot(f);f.arm();
  await assert.rejects(f.routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:'synthetic-missing-intake',purpose}}),{code:'not-found'});
  proof(f,before,{collections:auditCollections,commits:[2],writes:2});
  const event=f.mutations.slice(before.mutations).find(row=>row.path.startsWith(auditPrefix)).value;
  assert.equal(event.decision,'denied');assert.equal(event.reason,'vault-not-found');assert.equal(event.intakeId,'synthetic-missing-intake');
});

test('expired approval creates one new pending request and denial audit, preserves the old version and signs nothing',async()=>{
  const f=fixture(),grant=await upload(f,true),pending=await f.requestDownload(grant.path);
  await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  const oldPath=approvalPrefix+pending.approvalId,old=f.rows.get(oldPath);
  old.expiresAt=f.options.Timestamp.fromMillis(Date.now()-1000);const oldSnapshot=structuredClone(old);
  const before=snapshot(f);f.arm();const result=await f.requestDownload(grant.path);
  assert.equal(result.status,'approval-required');assert.notEqual(result.approvalId,pending.approvalId);
  proof(f,before,{collections:{sensitiveDownloadApprovals:1,...auditCollections},commits:[1,2],writes:3});
  assert.deepEqual(structuredClone(f.rows.get(oldPath)),oldSnapshot);assert.equal(f.rows.get(approvalPrefix+result.approvalId).state,'pending');
  assert.equal(f.mutations.slice(before.mutations).some(row=>row.path===oldPath),false);
});
