import test from 'node:test';
import assert from 'node:assert/strict';
import {createDocumentHookHostFixture} from './helpers/package6-document-hook-host-fixture.mjs';

async function journey(x){
  const {f,plan,ledger}=x,grant=await x.issue();
  await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
  const finish={data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}};
  await f.routes.finalizePublicIntakeUploadV2(finish);
  const before=ledger.diagnostic().applicationWrites;assert.equal((await f.routes.finalizePublicIntakeUploadV2(finish)).replayed,true);assert.equal(ledger.diagnostic().applicationWrites,before);
  const purpose='Synthetic payroll identity review';
  const status=()=>f.routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,purpose}});
  const queue=()=>f.routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose}});
  const request=()=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,path:grant.path,purpose}});
  await status();assert.equal((await x.scan(grant.authorizationId)).code,200);await status();
  const pending=await request();assert.equal(pending.status,'approval-required');await queue();
  await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  await queue();await status();const result=await request();return {grant,pending,result,purpose};
}

test('actual current host completes full journey through all capture hooks and one witness journal ledger',async()=>{
  const x=await createDocumentHookHostFixture(),result=await journey(x);assert.equal(result.result.status,'authorized');await x.ledger.validate();
  const d=x.ledger.diagnostic();assert.deepEqual(Object.fromEntries(['seedWrites','applicationWrites','operations','trackedPaths','auditPaths','pending','unsafe'].map(k=>[k,d[k]])),
    {seedWrites:1,applicationWrites:31,operations:16,trackedPaths:13,auditPaths:8,pending:0,unsafe:false});
  assert.equal(x.addHooks.filter(h=>h.diagnostic().completed===1).length,1);
  assert.equal(x.updateHooks.filter(h=>h.diagnostic().completed===1).length,1);
  assert.equal(x.entry.diagnostic().completed,x.counters().publicCalls);assert.equal(x.entry.diagnostic().unsafe,false);
  assert.equal(x.journal.diagnostic().plannedWrites,31);assert.equal(x.journal.diagnostic().pending,0);
  assert.equal(x.history.reduce((n,writes)=>n+writes.length,0),32,'31 application writes plus one separate synthetic intake seed');
  assert.equal(x.history.filter(writes=>writes.length).length,17,'16 writing operations plus the separate seed');
  assert.equal(x.f.counts().deleteAttempts,0);assert.equal(x.records.get('sensitiveDownloadApprovals/'+result.pending.approvalId).state,'consumed');
  for(const secret of [result.grant.grantToken,result.grant.uploadUrl,result.purpose])assert.equal(x.lines.join('').includes(secret),false);
  assert.equal(x.scope.nativeQualified,false);assert.equal(x.scope.publicFactoryModelOnly,true);x.close();assert.equal(x.entry.diagnostic().restored,true);
});

test('lost consume acknowledgement cannot become a successful download or duplicate consume',async()=>{
  const x=await createDocumentHookHostFixture({failConsumeAck:true});await assert.rejects(journey(x));
  assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.binding.diagnostic().unsafe,true);
  assert.equal(x.updateHooks.filter(h=>h.diagnostic().completed===1).length,0);
  assert.equal(x.records.get('sensitiveDownloadApprovals/approval-model-1').state,'consumed','uncertain write is retained, never rolled back or retried');
  assert.equal(x.f.counts().deleteAttempts,0);
});

test('malformed consume receipt retains uncertainty despite committed modeled data',async()=>{
  const x=await createDocumentHookHostFixture({mutateConsumeReceipt:true});await assert.rejects(journey(x));
  assert.equal(x.ledger.diagnostic().pending,1);assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.binding.diagnostic().unsafe,true);
  assert.equal(x.updateHooks.filter(h=>h.diagnostic().completed===1).length,0);assert.equal(x.f.counts().deleteAttempts,0);
});

test('read-only transaction with observed zero-write commit preserves result without write credit',async()=>{
  const x=await createDocumentHookHostFixture(),marker=Object.freeze({result:'observed read only'});
  const result=await x.db.runTransaction(async tx=>{await tx.get(x.db.doc(x.plan.intakePath));return marker;});
  assert.equal(result,marker);assert.equal(x.counters().rpcs,2,'seed plus one actual modeled empty request');
  assert.equal(x.history.at(-1).length,0);assert.equal(x.binding.diagnostic().completed,1);assert.equal(x.entry.diagnostic().completed,1);
  assert.equal(x.ledger.diagnostic().applicationWrites,0);assert.equal(x.journal.diagnostic().plannedWrites,0);assert.equal(x.lines.length,1);x.close();
});

test('no-read no-write native-shaped return is rejected without inventing commit evidence',async()=>{
  const x=await createDocumentHookHostFixture();await assert.rejects(x.db.runTransaction(async()=>Object.freeze({noRpc:true})));
  assert.equal(x.counters().rpcs,1,'only separate seed, no fabricated commit request');assert.equal(x.binding.diagnostic().completed,0);
  assert.equal(x.ledger.diagnostic().applicationWrites,0);assert.equal(x.journal.diagnostic().plannedWrites,0);assert.equal(x.lines.length,1);
  assert.equal(x.entry.diagnostic().unsafe,true);assert.equal(x.binding.diagnostic().primary,'WITNESS_ASSOCIATION');
});
