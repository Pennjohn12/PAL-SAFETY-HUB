import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {buildDocumentLockRuntimeSource,LOCK_RUNTIME_BUNDLE} from '../tools/package6-document-lock-runtime-source.mjs';
import {prepareDocumentFlowJourneyPlan as oldPlan} from '../tools/package6-document-flow-runtime-plan.mjs';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);
const sha=value=>createHash('sha256').update(value).digest('hex');
const built=buildDocumentLockRuntimeSource(),urls=new Map();
function link(name){
  if(urls.has(name))return urls.get(name);
  const source=built.files[name].replace(/from '([^']+)'/g,(match,spec)=>{
    if(spec.startsWith('node:'))return match;
    const target=path.posix.normalize(path.posix.join('tools',spec)),file=path.posix.basename(target);
    return `from '${target.startsWith('tools/')&&Object.hasOwn(built.files,file)?link(file):pathToFileURL(path.join(root,target)).href}'`;
  });
  const url='data:text/javascript;base64,'+Buffer.from(source).toString('base64');urls.set(name,url);return url;
}
const planApi=await import(link('package6-document-flow-runtime-plan.mjs'));
const matrixApi=await import(link('package6-document-flow-runtime-matrix.mjs'));
const journalApi=await import(link('package6-document-flow-runtime-journal.mjs'));
const ledgerApi=await import(link('package6-document-flow-runtime-ledger.generated.mjs'));
const {createDocumentLockFactories}=await import(link(built.manifest.factoryEntry));
const factories=createDocumentLockFactories();
const input={owner:'p6document-'+'e'.repeat(32),sourceBucket:'synthetic-source-bucket',scanBucket:'synthetic-scan-bucket'};

test('same-version assembly preserves all canonical limits and rejects legacy or fabricated plans',()=>{
  const plan=planApi.prepareDocumentFlowJourneyPlan(input);
  assert.equal(plan.bundleSha256,LOCK_RUNTIME_BUNDLE);assert.match(plan.journalFile,/pal-p6-document-lock-flow-/);
  assert.equal(plan.maxApplicationWrites,31);assert.equal(plan.maxApplicationDocumentPaths,13);assert.equal(plan.maxWrittenAuditPaths,8);
  assert.throws(()=>planApi.requireDocumentFlowJourneyPlan(oldPlan(input)));
  assert.throws(()=>planApi.requireDocumentFlowJourneyPlan({...plan}));
  const result=matrixApi.checkDocumentFlowStageMatrix(matrixApi.DOCUMENT_FLOW_STAGE_MATRIX);
  assert.deepEqual(result.separateDirectWrites,['REQUEST_APPROVAL:add']);assert.equal(result.additionalDownloadTransactionReads,2);
  assert.deepEqual(matrixApi.DOCUMENT_FLOW_STAGE_MATRIX.at(-1).transactionWrites,[2,1]);
  const legacy=structuredClone(matrixApi.DOCUMENT_FLOW_STAGE_MATRIX);legacy.at(-1).transactionWrites=[2];
  assert.throws(()=>matrixApi.checkDocumentFlowStageMatrix(legacy));
  for(const key of ['executionReady','cleanupReady','ownershipCredit','nativeQualified'])assert.equal(built.manifest[key],false);
  for(const row of built.manifest.files){assert.equal(sha(built.files[row.name]),row.sha256);assert.equal(Buffer.byteLength(built.files[row.name]),row.bytes);}
  assert.equal(built.manifest.ledger.bundleSha256,LOCK_RUNTIME_BUNDLE);
  assert.equal(factories.preparePlan,planApi.prepareDocumentFlowJourneyPlan);
  assert.equal(factories.createJournal,journalApi.createDocumentFlowJourneyJournal);
  assert.equal(factories.createLedger,ledgerApi.createDocumentFlowRuntimeLedger);
  assert.deepEqual(Object.keys(factories).sort(),['createBinding','createJournal','createLedger','createTransport','installWitness','prepareHost','preparePlan']);
  assert.equal(built.manifest.transport.maxQueryStreams,6);
});

test('changed predecessor inputs or a different application host cannot create the prepared source',()=>{
  assert.throws(()=>buildDocumentLockRuntimeSource(name=>Buffer.concat([fs.readFileSync(new URL('../tools/'+name,import.meta.url)),Buffer.from(' ')])));
  assert.throws(()=>buildDocumentLockRuntimeSource(undefined,()=>({...built.bundle,changed:true})));
});

test('current complete host and provider assembly use one same-version plan through every canonical stage',async()=>{
  // Reuse the existing fixture construction, not its old tests or any SDK.
  const parent=new URL('./package6-document-flow-runtime-firestore-host-source.test.mjs',import.meta.url);
  const text=fs.readFileSync(parent,'utf8');assert.equal(sha(text),'5fb9843a7d1ccb1ea9ce5c58cbea00a023bea720cafe1cdf38d61cc72f29aa8a');
  const boundary=text.indexOf("test('retained export and batch source identities are reviewed as text without evaluating SDK'");assert.ok(boundary>0);
  let prefix=text.slice(0,boundary).replaceAll(',import.meta.url)',','+JSON.stringify(parent.href)+')');
  const marker="const {createDocumentHookHostFixture:fixture}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));";
  assert.equal(prefix.split(marker).length,2);
  const map=Object.fromEntries([...urls].map(([name,url])=>['tools/'+name,url]));
  const injection=`
source=once(source,"const load=name=>import(pathToFileURL(path.join(root,name)));",${JSON.stringify(`const mapped=${JSON.stringify(map)};const load=name=>import(mapped[name]??pathToFileURL(path.join(root,name)));`)});
source=once(source,'    get ref(){return this._ref;}','    get updateTime(){return versions.get(this._p);}'+'\\n    get ref(){return this._ref;}');
source=once(source,'const built=buildDocumentInitiationSource();',"const {buildDocumentDownloadLockSource}=await load('tools/package6-document-download-lock-source.mjs');const built=buildDocumentDownloadLockSource();");
`;
  prefix=prefix.replace(marker,()=>injection+marker);
  const {fixture}=await import('data:text/javascript;base64,'+Buffer.from(prefix+'\nexport {fixture};').toString('base64')).catch(error=>{
    error.stack=error.stack?.replace(/data:text\/javascript;base64,[^\s)]+/g,'[generated fixture]');throw error;
  });
  const x=await fixture(),{f,plan}=x,rows=[];let grant,pending;
  assert.equal(plan.bundleSha256,sha(JSON.stringify(x.built)));
  const status=()=>f.routes.getSensitiveIntakeVaultV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,purpose:'Synthetic payroll identity review'}});
  const queue=()=>f.routes.listSensitiveVaultApprovalsV1({auth:f.adminAuth(),data:{purpose:'Synthetic payroll identity review'}});
  const request=()=>f.routes.requestSensitiveIntakeDownloadV1({auth:f.reviewerAuth(),data:{intakeId:plan.intakeId,path:grant.path,purpose:'Synthetic payroll identity review'}});
  async function stage(name,action){
    const h=x.history.length,t=x.transactions.length,o=f.objectEntries().length;
    const value=await action(),changes=x.history.slice(h).flat(),collections={};
    for(const change of changes){const c=change.path.split('/')[0];collections[c]=(collections[c]??0)+1;}
    rows.push({name,writes:changes.length,collections,transactionWrites:x.transactions.slice(t).map(tx=>tx.pending.length),objectDelta:f.objectEntries().length-o});return value;
  }
  try{
    grant=await stage('ISSUE',()=>x.issue());
    await stage('PUT',()=>f.put(grant.uploadUrl,Buffer.from('%PDF-test'),'application/pdf'));
    const finish={data:{...f.request.data,authorizationId:grant.authorizationId,grantToken:grant.grantToken}};
    await stage('FINALIZE',()=>f.routes.finalizePublicIntakeUploadV2(finish));
    assert.equal((await stage('FINALIZE_REPLAY',()=>f.routes.finalizePublicIntakeUploadV2(finish))).replayed,true);
    await stage('STATUS_HELD',status);assert.equal((await stage('SCAN',()=>x.scan(grant.authorizationId))).code,200);
    await stage('STATUS_CLEAN',status);pending=await stage('REQUEST_APPROVAL',request);assert.equal(pending.status,'approval-required');
    await stage('ADMIN_QUEUE',queue);
    await stage('APPROVE',()=>f.routes.approveSensitiveIntakeDownloadV1({auth:f.adminAuth(),data:{approvalId:pending.approvalId}}));
    await stage('ADMIN_QUEUE_REFRESH',queue);await stage('REQUESTER_STATUS_REFRESH',status);
    assert.equal((await stage('DOWNLOAD',request)).status,'authorized');
    assert.equal(matrixApi.checkDocumentFlowStageMatrix(rows).applicationWrites,31);
    await x.ledger.validate();assert.equal(x.ledger.diagnostic().trackedPaths,13);assert.equal(x.ledger.diagnostic().auditPaths,8);
    assert.equal(x.factory.diagnostic().updates,0);assert.equal(x.transactions.at(-1).reads,2);
    assert.equal(JSON.parse(x.lines[0]).bundleSha256,LOCK_RUNTIME_BUNDLE);assert.equal(x.journal.diagnostic().plannedWrites,31);
    assert.equal(f.objectEntries().length,2);assert.equal(f.counts().deleteAttempts,0);
  }finally{x.close();}
  assert.equal(x.journal.diagnostic().closed,true);assert.equal(x.entry.diagnostic().restored,true);assert.equal(x.binding.diagnostic().closed,true);
  assert.equal(x.assembly.diagnostic().closed,true);
});
