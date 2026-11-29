import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=process.env.PAL_REPO_ROOT;assert.ok(root);const url=p=>pathToFileURL(path.join(root,p)).href;
const hash=x=>createHash('sha256').update(x).digest('hex');
let putSource=fs.readFileSync(new URL('../tools/package6-document-flow-runtime-put-contract.mjs',import.meta.url),'utf8');
putSource=putSource.replace(/from '\.\/(package6-[^']+)'/g,(_,n)=>`from '${url('tools/'+n)}'`);
const {createDocumentFlowPutContract, DOCUMENT_PUT_SOURCE}=await import('data:text/javascript;base64,'+Buffer.from(putSource).toString('base64'));
const {prepareDocumentFlowObjectPlan}=await import(url('tools/package6-document-flow-runtime-object-plan.mjs'));
// Reuse the actual issuer/session-observer/current journal fixture, not a
// second database or RPC framework. Extract its frozen helper only, no tests.
const observerTests=fs.readFileSync(path.join(root,'tests/package6-document-flow-runtime-session-observer-source.test.mjs'),'utf8');
assert.equal(hash(observerTests),'3daf4e0459d3831f04525899b3e8915d68245c55cca792869e03afab85bd68fe');
const start=observerTests.indexOf('async function journeyFixture('),end=observerTests.indexOf("test('journey actual issuer",start);assert.ok(start>0&&end>start);
const helper=observerTests.slice(start,end).replace("import('./helpers/package6-document-hook-host-fixture.mjs')",`import('${url('tests/helpers/package6-document-hook-host-fixture.mjs')}')`);
const helperModule=`import assert from 'node:assert/strict';
import {prepareDocumentFlowJourneyPlan} from '${url('tools/package6-document-flow-runtime-plan.mjs')}';
import {createDocumentFlowJourneyJournal} from '${url('tools/package6-document-flow-runtime-journal.mjs')}';
import {createDocumentFlowJourneySessionObserverPreparation} from '${url('tools/package6-document-flow-runtime-session-observer-source.mjs')}';
const uri='https://storage.googleapis.com/upload/storage/v1/b/synthetic-observer-source/o?upload_id=private-model-session';
const invocation='12345678-1234-4567-89ab-123456789abc',digest='a'.repeat(64);
${helper}\nexport {journeyFixture};`;
const {journeyFixture}=await import('data:text/javascript;base64,'+Buffer.from(helperModule).toString('base64'));
async function fixture({construct=true,wrapJournal}={}){
  const s=await journeyFixture(),grant=await s.host.issue(),plan=prepareDocumentFlowObjectPlan({journeyPlan:s.host.plan,authorizationId:grant.authorizationId});
  const {validateStatus,...request}=s.raw;
  const sessionEvidence={request,response:{status:200,locationHeaders:[{name:'Location',value:grant.uploadUrl}]},returnedUri:grant.uploadUrl};
  const journal=wrapJournal?wrapJournal(s.journal):s.journal,options={plan,journal,sessionEvidence};
  const q=()=>({method:'PUT',uri:grant.uploadUrl,bucket:plan.objects[0].bucket,path:plan.objects[0].path,contentType:'application/pdf',bytes:Buffer.from('%PDF-test')});
  const r=()=>({status:200,requestUri:grant.uploadUrl,object:{bucket:plan.objects[0].bucket,name:plan.objects[0].path,generation:'100',metageneration:'1',
    size:'9',contentType:'application/pdf',cacheControl:'private, no-store, max-age=0',contentDisposition:'attachment; filename="synthetic-document.pdf"',
    metadata:{palUploadAuthorization:grant.authorizationId,palSecurityStatus:'quarantine'}}});
  return {s,grant,plan,options,q,r,c:construct?createDocumentFlowPutContract(options):null};
}
const planned=x=>x.s.host.lines.map(JSON.parse).filter(r=>r.kind==='PLANNED_OBJECT_SOURCE_PUT');

test('retained terminal response and current browser source pins are read without native imports',()=>{
  const retained='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/resumable-upload.js';
  const text=fs.readFileSync(retained,'utf8');assert.equal(hash(text),DOCUMENT_PUT_SOURCE.resumableSha256);assert.match(text,/resp\.data\.size = Number\(resp\.data\.size\)/);
  const browser=fs.readFileSync(path.join(root,'projects.html'),'utf8');assert.equal(hash(browser),DOCUMENT_PUT_SOURCE.browserSha256);
  assert.match(browser,/resolve\(\{ status: request\.status \}\)/);assert.match(text,/this\.emit\('uploadFinished'\)/);
});

test('actual issuer and session observer precede same-journal PUT admission and version-bound response',async()=>{
  const x=await fixture(),token=x.c.observeRequest(x.q());assert.equal(Object.getPrototypeOf(token),null);assert.equal(Reflect.ownKeys(token).length,0);
  assert.equal(x.s.host.events.at(-1),'journal-fsync');assert.equal(x.s.journal.diagnostic().pending,1);assert.equal(planned(x).length,1);
  const receipt=x.c.observeResponse(token,x.r());assert.equal(receipt.generation,'100');assert.equal(receipt.metageneration,'1');assert.equal(receipt.modelAssociationMatched,true);
  assert.equal(x.s.journal.diagnostic().pending,0);assert.equal(x.s.journal.diagnostic().observedObjectEvents,2);assert.equal(x.s.journal.diagnostic().plannedWrites,2);
  for(const item of [receipt,x.c.diagnostic()])for(const key of ['nativeQualified','executionReady','ownershipCredit','cleanupReady'])assert.equal(item[key],false);
  const text=JSON.stringify([receipt,x.c.diagnostic(),x.s.host.lines]);for(const secret of [x.grant.uploadUrl,'private-model-session','%PDF-test','observer-fixture','12345678-1234-4567-89ab-123456789abc'])assert.equal(text.includes(secret),false);
  assert.equal(typeof x.c.dispatch,'undefined');assert.equal(typeof x.c.cleanup,'undefined');x.c.close();x.c.close();
});

test('status-only browser result and partial/error statuses cannot settle a PUT',async()=>{
  for(const change of [r=>({status:200}),r=>({...r,status:308}),r=>({...r,status:201}),r=>({...r,status:500}),r=>({...r,error:'private-error'}),r=>({...r,range:'bytes=0-3'})]){
    const x=await fixture(),t=x.c.observeRequest(x.q());assert.throws(()=>x.c.observeResponse(t,change(x.r())));assert.equal(x.c.diagnostic().pending,true);assert.equal(x.s.journal.diagnostic().pending,1);
  }
});

test('wrong method URI object path content type or bytes is denied before journal admission',async()=>{
  for(const change of [q=>q.method='POST',q=>q.uri+='changed',q=>q.bucket='other',q=>q.path+='other',q=>q.contentType='text/plain',q=>q.bytes[0]=0,q=>q.bytes=Buffer.from('%PDF-test-extra')]){
    const x=await fixture(),q=x.q();change(q);assert.throws(()=>x.c.observeRequest(q));assert.equal(planned(x).length,0);assert.equal(x.s.journal.diagnostic().observedObjectEvents,1);
  }
});

test('missing or mismatched response identity versions and quarantine metadata remain pending',async()=>{
  for(const change of [r=>r.requestUri+='other',r=>r.object.bucket='other',r=>r.object.name+='other',r=>delete r.object.generation,r=>r.object.generation='0100',
    r=>r.object.generation='9007199254740992',r=>r.object.metageneration='0',r=>r.object.size=9,r=>r.object.size='8',r=>r.object.cacheControl='public',
    r=>r.object.contentDisposition='inline',r=>r.object.metadata.palSecurityStatus='clean',r=>r.object.metadata.palSha256='a'.repeat(64)]){
    const x=await fixture(),t=x.c.observeRequest(x.q()),r=x.r();change(r);assert.throws(()=>x.c.observeResponse(t,r));assert.equal(x.s.journal.diagnostic().pending,1);
  }
});

test('unrelated checked session evidence cannot substitute for the same journal association',async()=>{
  for(const part of ['request','response']){
    const x=await fixture({construct:false});
    if(part==='request')x.options.sessionEvidence.request.headers['User-Agent']='different-checked-session';
    else{x.options.sessionEvidence.response.locationHeaders[0].value+='different';x.options.sessionEvidence.returnedUri+='different';}
    assert.throws(()=>createDocumentFlowPutContract(x.options));assert.equal(planned(x).length,0);
  }
});

test('unbranded plans and forged session association fields are not admitted',async()=>{
  const x=await fixture({construct:false});assert.throws(()=>createDocumentFlowPutContract({...x.options,plan:{...x.plan}}));
  x.options.sessionEvidence.request.params.name+='other';assert.throws(()=>createDocumentFlowPutContract(x.options));assert.equal(planned(x).length,0);
});

test('a second contract cannot reserve the same journal or replace a pending request token',async()=>{
  const x=await fixture();assert.throws(()=>createDocumentFlowPutContract(x.options));const t=x.c.observeRequest(x.q());
  assert.throws(()=>x.c.observeResponse(Object.freeze(Object.create(null)),x.r()));assert.equal(x.s.journal.diagnostic().pending,1);
  assert.throws(()=>x.c.observeResponse(t,x.r()));assert.equal(planned(x).length,1);
});

test('duplicate and late observations cannot trigger replay or duplicate journal entries',async()=>{
  for(const type of ['request','response','closed']){
    const x=await fixture(),t=x.c.observeRequest(x.q());
    if(type==='request')assert.throws(()=>x.c.observeRequest(x.q()));
    else{x.c.observeResponse(t,x.r());if(type==='closed')x.c.close();assert.throws(()=>x.c.observeResponse(t,x.r()));}
    assert.equal(planned(x).length,1);assert.equal(x.c.diagnostic().unsafe,true);
  }
});

test('lost acknowledgement and closing pending keep uncertainty without auto resend or cleanup',async()=>{
  for(const type of ['failure','close']){
    const x=await fixture();x.c.observeRequest(x.q());assert.throws(()=>type==='failure'?x.c.fail():x.c.close());
    assert.equal(x.c.diagnostic().pending,true);assert.equal(x.s.journal.diagnostic().pending,1);assert.equal(planned(x).length,1);
    assert.throws(()=>x.c.observeRequest(x.q()));assert.equal(typeof x.c.cleanup,'undefined');
  }
});

test('accessors proxies and custom serialization do not execute while validating request or response',async()=>{
  for(const mode of ['request-getter','response-getter','proxy','toJSON']){
    const x=await fixture();let calls=0;
    if(mode==='request-getter'){const q=x.q();Object.defineProperty(q,'uri',{enumerable:true,get(){calls++;return x.grant.uploadUrl;}});assert.throws(()=>x.c.observeRequest(q));}
    else if(mode==='proxy'){const q=new Proxy(x.q(),{getPrototypeOf(){calls++;return Object.prototype;}});assert.throws(()=>x.c.observeRequest(q));}
    else{const t=x.c.observeRequest(x.q()),r=x.r();if(mode==='toJSON')r.object.toJSON=()=>{calls++;return {};};else Object.defineProperty(r.object,'generation',{enumerable:true,get(){calls++;return '100';}});assert.throws(()=>x.c.observeResponse(t,r));}
    assert.equal(calls,0);
  }
});

test('mutation during pre-dispatch journal admission is detected before returning a request token',async()=>{
  let request;const x=await fixture({wrapJournal:j=>Object.freeze({...j,beforeObject(input){const t=j.beforeObject(input);request.bytes[0]=0;return t;}})});
  request=x.q();assert.throws(()=>x.c.observeRequest(request));assert.equal(x.c.diagnostic().pending,true);assert.equal(x.s.journal.diagnostic().pending,1);
});

test('close or reentry from diagnostic cannot publish a request token',async()=>{
  for(const type of ['close','reentry']){
    let c,armed=false;const x=await fixture({wrapJournal:j=>Object.freeze({...j,diagnostic(){const d=j.diagnostic();if(armed){armed=false;try{type==='close'?c.close():c.observeRequest(x.q());}catch{}}return d;}})});
    c=x.c;armed=true;assert.throws(()=>c.observeRequest(x.q()));assert.equal(planned(x).length,0);assert.equal(c.diagnostic().unsafe,true);
  }
});

test('throw after journal admission remains pending and cannot be retried',async()=>{
  const x=await fixture({wrapJournal:j=>Object.freeze({...j,beforeObject(input){j.beforeObject(input);throw Error('PRIVATE_ADMISSION_ACK_LOST');}})});
  assert.throws(()=>x.c.observeRequest(x.q()));assert.equal(x.s.journal.diagnostic().pending,1);assert.equal(x.c.diagnostic().pending,true);
  assert.throws(()=>x.c.observeRequest(x.q()));assert.equal(planned(x).length,1);assert.doesNotMatch(JSON.stringify(x.c.diagnostic()),/PRIVATE/);
});
