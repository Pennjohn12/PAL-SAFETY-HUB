// Actual current host policy with memory-only DB and fsync ports. Not native
// requests/receipts, filesystem durability, isolation, ownership or cleanup.
import test from 'node:test';
import assert from 'node:assert/strict';
import {types} from 'node:util';
import {createDocumentReviewFixture} from './helpers/package6-document-review-fixture.mjs';
import {prepareDocumentFlowJourneyPlan, prepareDocumentFlowRuntimePlan, documentFlowHash} from '../tools/package6-document-flow-runtime-plan.mjs';
import {createDocumentFlowJourneyJournal, createDocumentFlowJournal} from '../tools/package6-document-flow-runtime-journal.mjs';
import {DOCUMENT_FLOW_STAGE_MATRIX} from '../tools/package6-document-flow-runtime-matrix.mjs';

const sha = value => documentFlowHash(JSON.stringify(value));
function fixture({failFsyncAt, loseAfterWrite = false} = {}) {
  const plan = prepareDocumentFlowJourneyPlan({owner:'p6document-'+'e'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'});
  const lines=[],events=[];let flushes=0,operations=0,closes=0;
  const journal=createDocumentFlowJourneyJournal(plan,{
    openSync(path,flags,mode){assert.equal(path,plan.journalFile);assert.equal(flags,'wx');assert.equal(mode,0o600);return 11;},
    writeSync(fd,bytes){assert.equal(fd,11);lines.push(bytes.toString());events.push('write');return bytes.length;},
    fsyncSync(fd){assert.equal(fd,11);if(++flushes===failFsyncAt)throw Error('SYNTHETIC_FSYNC_FAILURE');events.push('fsync');},
    closeSync(fd){assert.equal(fd,11);closes++;}
  });
  const f=createDocumentReviewFixture({intakeId:plan.intakeId,writeObserver:{
    before(changes){
      const token=journal.before({kind:'JOURNEY_WRITE',paths:changes.map(row=>row.path),requestSha256:sha(changes)});
      assert.equal(events.at(-1),'fsync');events.push('dispatch');operations++;return token;
    },
    after(token,changes){
      events.push('returned');if(loseAfterWrite)journal.fail();
      // This is explicitly a MODEL return digest, NOT a native commit receipt.
      journal.after(token,sha({modelReturn:true,paths:changes.map(row=>row.path)}));
    }
  }});
  const issue=()=>f.routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',
    name:plan.file.name,type:plan.file.label,contentType:plan.file.contentType,size:plan.file.size}});
  return {plan,journal,lines,events,f,issue,operations:()=>operations,closes:()=>closes};
}

test('full current journey plans every transaction and direct approval write before modeled dispatch',async()=>{
  const x=fixture(),{f,plan}=x,grant=await x.issue();
  await f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf');
  const finish={data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}};
  await f.routes.finalizePublicIntakeUploadV2(finish);
  const beforeReplay={operations:x.operations(),lines:x.lines.length,mutations:f.mutations.length};
  assert.equal((await f.routes.finalizePublicIntakeUploadV2(finish)).replayed,true);
  assert.deepEqual({operations:x.operations(),lines:x.lines.length,mutations:f.mutations.length},beforeReplay);
  const purpose='Synthetic payroll identity review',data={intakeId:plan.intakeId,path:grant.path,purpose};
  const status=()=>f.routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,purpose}});
  const queue=()=>f.routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose}});
  const request=()=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data});
  await status();await f.scan(grant.authorizationId);await status();const pending=await request();await queue();
  await f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}});
  await queue();await status();assert.equal((await request()).status,'authorized');
  const expectedOperations=DOCUMENT_FLOW_STAGE_MATRIX.reduce((sum,row)=>sum+row.transactionWrites.filter(n=>n>0).length,0)+2;
  assert.equal(expectedOperations,16);assert.equal(f.mutations.length,31);assert.equal(x.operations(),expectedOperations);
  const rows=x.lines.map(line=>JSON.parse(line)),planned=rows.filter(row=>row.kind==='PLANNED_JOURNEY_WRITE');
  assert.equal(rows.length,1+expectedOperations*2);assert.equal(planned.length,expectedOperations);
  assert.equal(planned.reduce((sum,row)=>sum+row.paths.length,0),31);
  assert.equal(new Set(planned.flatMap(row=>row.paths)).size,13);
  assert.equal(x.journal.diagnostic().plannedAuditPaths,8);
  assert.equal(x.journal.diagnostic().pending,0);
  const approvalPath='sensitiveDownloadApprovals/'+pending.approvalId;
  assert.equal(planned.filter(row=>row.paths.length===1&&row.paths[0]===approvalPath).length,3,
    'direct add, independent approval transaction and direct consume are all planned');
  for(const secret of [grant.grantToken,grant.uploadUrl,purpose])assert.equal(x.lines.join('').includes(secret),false);
  assert.equal(f.counts().deleteAttempts,0);assert.equal(typeof x.journal.cleanup,'undefined');
  assert.equal(x.journal.diagnostic().executionReady,false);assert.equal(x.journal.diagnostic().durabilityQualified,false);
  x.journal.close();assert.equal(x.closes(),1);
});

test('prewrite fsync failure blocks actual host first write and session dispatch',async()=>{
  const x=fixture({failFsyncAt:2});await assert.rejects(x.issue());
  assert.equal(x.operations(),0);assert.equal(x.f.mutations.length,0);assert.equal(x.f.counts().uploadSessions,0);
  assert.equal(x.journal.diagnostic().unsafe,true);assert.equal(x.journal.diagnostic().plannedWrites,0);
  assert.throws(()=>x.journal.close());assert.equal(x.closes(),1);
});

test('committed modeled write with lost observation remains pending and cannot admit compensation or retry',async()=>{
  const x=fixture({loseAfterWrite:true});await assert.rejects(x.issue());
  assert.equal(x.f.mutations.length,2);assert.equal(x.operations(),1);assert.equal(x.f.counts().uploadSessions,0);
  assert.equal(x.journal.diagnostic().pending,1);assert.equal(x.journal.diagnostic().unsafe,true);
  const snapshot=sha([...x.f.rows]);await assert.rejects(x.issue());assert.equal(sha([...x.f.rows]),snapshot);
  assert.equal(x.operations(),1);assert.throws(()=>x.journal.close());assert.equal(x.closes(),1);
  assert.equal(x.journal.diagnostic().pending,1);
});

test('journey and issuer plans are not interchangeable; canonical path and write budgets stay finite',()=>{
  const args={owner:'p6document-'+'e'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'};
  assert.throws(()=>createDocumentFlowJourneyJournal(prepareDocumentFlowRuntimePlan(args),{}));
  assert.throws(()=>createDocumentFlowJournal(prepareDocumentFlowJourneyPlan(args),{}));
  const before=(x,paths)=>x.journal.before({kind:'JOURNEY_WRITE',paths,requestSha256:'a'.repeat(64)});
  const commit=(x,paths)=>x.journal.after(before(x,paths),'b'.repeat(64));
  for(const path of ['users/synthetic-admin','newHireIntakes/another-owner','sensitiveVaultAuditState/other','unexpectedCollection/record']){
    const x=fixture();assert.throws(()=>before(x,[path]));assert.equal(x.journal.diagnostic().plannedWrites,0);
    assert.throws(()=>x.journal.close());
  }
  for(const collection of ['publicIntakeUploadAuthorizations','sensitiveDownloadApprovals']){
    const x=fixture();commit(x,[collection+'/first-id']);assert.throws(()=>before(x,[collection+'/second-id']));
    assert.equal(x.journal.diagnostic().plannedDocumentPaths,1);assert.throws(()=>x.journal.close());
  }
  {const x=fixture();for(let i=0;i<8;i++)commit(x,['sensitiveVaultAuditEvents/00000000-0000-4000-8000-'+String(i).padStart(12,'0')]);
    assert.throws(()=>before(x,['sensitiveVaultAuditEvents/00000000-0000-4000-8000-000000000009']));
    assert.equal(x.journal.diagnostic().plannedAuditPaths,8);assert.throws(()=>x.journal.close());}
  {const x=fixture(),path='sensitiveVaultAuditEvents/00000000-0000-4000-8000-000000000001';
    commit(x,[path]);assert.throws(()=>before(x,[path]));assert.equal(x.journal.diagnostic().plannedAuditPaths,1);assert.throws(()=>x.journal.close());}
  {const x=fixture();for(let i=0;i<31;i++)commit(x,[x.plan.intakePath]);
    assert.throws(()=>before(x,[x.plan.intakePath]));assert.equal(x.journal.diagnostic().plannedWrites,31);assert.throws(()=>x.journal.close());}
  {const x=fixture();let calls=0;const paths=new Proxy([x.plan.intakePath],{getPrototypeOf(){calls++;return Array.prototype;}});
    assert.ok(types.isProxy(paths));assert.throws(()=>before(x,paths));assert.equal(calls,0);assert.throws(()=>x.journal.close());}
});

test('journey write cap uses the validated snapshot when fake fsync truncates caller paths',()=>{
  const plan=prepareDocumentFlowJourneyPlan({owner:'p6document-'+'f'.repeat(32),sourceBucket:'synthetic-review-source',scanBucket:'synthetic-review-scan'});
  const rows=[];let activePaths=null,denied=false;
  const journal=createDocumentFlowJourneyJournal(plan,{
    openSync(){return 11;},writeSync(fd,bytes){rows.push(JSON.parse(bytes.toString()));return bytes.length;},
    fsyncSync(){if(activePaths)activePaths.length=0;},closeSync(){}
  });
  for(let i=0;i<11;i++){
    activePaths=[plan.intakePath,plan.vaultPath,'sensitiveVaultAuditState/head'];let token;
    try{token=journal.before({kind:'JOURNEY_WRITE',paths:activePaths,requestSha256:'a'.repeat(64)});}
    catch{denied=true;break;}
    activePaths=null;journal.after(token,'b'.repeat(64));
  }
  const represented=rows.filter(row=>row.kind==='PLANNED_JOURNEY_WRITE').reduce((sum,row)=>sum+row.paths.length,0);
  const charged=journal.diagnostic().plannedWrites;
  try{journal.close();}catch{/* Expected terminal budget denial. */}
  assert.equal(denied,true,'the eleventh three-path request must exceed the31-write cap');
  assert.equal(represented,charged,'charge the exact count recorded before injected IO');
  assert.ok(represented<=plan.maxApplicationWrites);
});
