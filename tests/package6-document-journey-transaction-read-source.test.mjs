// Retained method text with injected ports only; no SDK graph/client/network.
import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import {EventEmitter} from 'node:events';import {Transform} from 'node:stream';
import {reviewIntakeTransportSources} from '../tools/package6-document-intake-runtime-transport.mjs';
import {createDocumentJourneyBackendGuard} from '../tools/package6-document-journey-backend-guard.mjs';
import {prepareJourneyLocalGeneratedR06,digest} from '../tools/package6-document-journey-runtime-local-scope-r06.mjs';
import {adaptJourneyTransactionReads} from '../tools/package6-document-journey-transaction-read-source.mjs';
const base='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/';
const firestore=base+'@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/',grpc=base+'@grpc+grpc-js@1.14.5/node_modules/@grpc/grpc-js/build/src/';
const reviewed=reviewIntakeTransportSources({index:fs.readFileSync(firestore+'index.js'),reader:fs.readFileSync(firestore+'document-reader.js'),gax:fs.readFileSync(base+'google-gax@6.12.1/node_modules/google-gax/build/src/gax.js'),grpcRetry:fs.readFileSync(grpc+'retrying-call.js'),grpcOptions:fs.readFileSync(grpc+'channel-options.js')});
const options=new Function('CLOUD_RESOURCE_HEADER','return ({'+reviewed.callOptionsSource+'}).createCallOptions;')('google-cloud-resource-prefix');
const retry=new Function('backoff_1','exports','logger_1','util_1','return ({'+reviewed.retrySource+'})._retry;')({ExponentialBackoff:class{async backoffAndWait(){}}},{MAX_REQUEST_RETRIES:5},{logger(){}},{isPermanentRpcError:e=>e.code===9});
const prior=prepareJourneyLocalGeneratedR06({startedAtMs:1800000000000}).files['package6-document-journey-transport.generated.mjs'],built=adaptJourneyTransactionReads(prior);
const load=async s=>(await import('data:text/javascript;base64,'+Buffer.from(s).toString('base64'))).createDocumentJourneyTransportGuard;
const oldGuard=await load(prior),newGuard=await load(built.source),database='projects/pal-safety-hub-staging/databases/(default)',root=database+'/documents';
const request=(path,transaction)=>({database,documents:[root+'/'+path],...(transaction==='start'?{newTransaction:{readWrite:{}}}:transaction?{transaction:Buffer.from(transaction)}:{})});
function fixture(factory=newGuard,{error,wait,nativeStream}={}){
 let calls=0;const streams=[];
 class Db{
  _projectId='pal-safety-hub-staging';_databaseId='(default)';formattedName=database;
  _settings={servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false,maxIdleChannels:0,credentials:{client_email:'synthetic-firestore-host@example.invalid'},grpcOptions:{'grpc.enable_retries':0}};
  requestStream(name,bidi,request,tag){this.createCallOptions(name);return this._retry(name,tag,async()=>{calls++;if(wait)await wait;if(error)throw error;const stream=new EventEmitter();streams.push(stream);return stream;});}
 }
 Object.defineProperty(Db.prototype,'createCallOptions',{value:options});Object.defineProperty(Db.prototype,'_retry',{value:retry});
 if(nativeStream)Object.defineProperty(Db.prototype,'requestStream',{value:nativeStream});
 const db=new Db(),deps={getFirestore:()=>db},backend=createDocumentJourneyBackendGuard({db,routeDependencies:deps,intakeId:'synthetic-intake',officeUid:'synthetic-office',adminUid:'synthetic-admin',employeeUid:'synthetic-employee'});
 const guard=factory({db,backendGuard:backend,startedAtMs:1000,now:()=>1000,assertScope:()=>true});guard.install();
 return {db,backend,guard,streams,calls:()=>calls,read:(r,tag='same-transaction')=>db.requestStream('batchGetDocuments',false,r,tag)};
}
async function end(x,r,tag){(await x.read(r,tag)).emit('end');}

test('retained transaction method reuses its transaction tag; R06 rejects its second legitimate read',async()=>{
 const text=fs.readFileSync(firestore+'transaction.js','utf8');assert.equal(digest(text),'2dc71b0d751c7fd34d010b1ba43de97034b2f2e889e4420406d1db69c7eed0f3');
 const a=text.indexOf('    async getSingleFn(document, opts) {'),b=text.indexOf('    async getBatchFn',a);assert.ok(a>0&&b>a);
 const seen=[];class DocumentReader{constructor(db,docs,mask,opts){this.docs=docs;this.opts=opts;}async _get(tag){seen.push(tag);return {transaction:Buffer.from([1]),result:[this.docs[0]]};}}
 const fn=new Function('document_reader_1','return ({'+text.slice(a,b)+'}).getSingleFn;')({DocumentReader});
 const tx={_firestore:{},_requestTag:'native-transaction-tag'};await fn.call(tx,'first',{});await fn.call(tx,'second',{});assert.deepEqual(seen,['native-transaction-tag','native-transaction-tag']);
 const x=fixture(oldGuard);await end(x,request('newHireIntakes/synthetic-intake','start'));await assert.rejects(x.read(request('sensitiveVaultAuditState/head',[1])));assert.equal(x.calls(),1);assert.equal(x.guard.diagnostic().primary,'STREAM_SCOPE');
});
test('successor admits only completed serial transaction reads and exact inverse preserves all other transport checks',async()=>{
 let restored=built.source;for(const {before,after}of [...built.edits].reverse()){assert.equal(restored.split(after).length,2);restored=restored.replace(after,before);}assert.equal(restored,prior);
 const x=fixture();await end(x,request('newHireIntakes/synthetic-intake','start'));await end(x,request('sensitiveVaultAuditState/head',[1,2]));await end(x,request('sensitiveIntakeVaults/synthetic-intake',[1,2]));
 assert.equal(x.calls(),3);assert.equal(x.guard.diagnostic().readCalls,3);assert.equal(x.guard.diagnostic().blockedRetries,0);x.guard.close();x.backend.close();assert.equal(x.guard.diagnostic().unsafe,false);
});
test('same-tag retries, repeated/subset documents, changed token and absent transaction start fail before dispatch',async()=>{
 for(const mode of ['ordinary-repeat','restart','repeat-document','changed-token','orphan']){
  const x=fixture();let denied;
  if(mode==='orphan')denied=request('sensitiveVaultAuditState/head',[1]);
  else{await end(x,request('newHireIntakes/synthetic-intake',mode==='ordinary-repeat'?undefined:'start'));
   if(mode==='ordinary-repeat')denied=request('sensitiveVaultAuditState/head');
   if(mode==='restart')denied=request('sensitiveVaultAuditState/head','start');
   if(mode==='repeat-document')denied=request('newHireIntakes/synthetic-intake',[1]);
   if(mode==='changed-token'){await end(x,request('sensitiveVaultAuditState/head',[1]));denied=request('sensitiveIntakeVaults/synthetic-intake',[2]);}}
  const count=x.calls();await assert.rejects(x.read(denied));assert.equal(x.calls(),count,mode);assert.equal(x.guard.diagnostic().unsafe,true);assert.throws(()=>x.guard.close());
 }
});
test('query tag remains one-use and pending or unended transaction START cannot admit continuation',async()=>{
 const q={parent:root,structuredQuery:{from:[{collectionId:'sensitiveDownloadApprovals'}],where:{fieldFilter:{field:{fieldPath:'state'},op:'EQUAL',value:{stringValue:'pending'}}},limit:{value:25}}};
 const query=fixture();(await query.db.requestStream('runQuery',false,q,'query')).emit('end');await assert.rejects(query.db.requestStream('runQuery',false,q,'query'));assert.equal(query.calls(),1);
 const open=fixture();const stream=await open.read(request('newHireIntakes/synthetic-intake','start'));await assert.rejects(open.read(request('sensitiveVaultAuditState/head',[1])));assert.equal(open.calls(),1);stream.emit('end');
 let release;const wait=new Promise(r=>release=r),busy=fixture(newGuard,{wait}),pending=busy.read(request('newHireIntakes/synthetic-intake','start'));await Promise.resolve();
 await assert.rejects(busy.read(request('sensitiveVaultAuditState/head',[1])));release();await assert.rejects(pending);assert.equal(busy.calls(),1);busy.streams[0].emit('close');assert.equal(busy.guard.diagnostic().openStreams,0);
});
test('transient native-shaped error retains one-attempt behavior and poison blocks all later reads',async()=>{
 const error=Object.assign(Error('synthetic'),{code:14}),x=fixture(newGuard,{error});await assert.rejects(x.read(request('newHireIntakes/synthetic-intake','start')),e=>e===error);
 assert.equal(x.calls(),1);assert.equal(x.guard.diagnostic().blockedRetries,1);await assert.rejects(x.read(request('sensitiveVaultAuditState/head',[1])));assert.equal(x.calls(),1);assert.throws(()=>x.guard.close());
});

test('retained requestStream keeps concurrent same-transaction reads separately associated without changing RPC payload',async()=>{
 const index=fs.readFileSync(firestore+'index.js','utf8');assert.equal(digest(index),'eb766fec2be344206944fc5dd5014cceb358dd8d70b395f3fc7ce8c38c2e9096');
 const a=index.indexOf('    requestStream(methodName, bidrectional, request, requestTag) {'),b=index.indexOf('\n}\nexports.Firestore',a);assert.ok(a>0&&b>a);
 class Deferred{constructor(){this.promise=new Promise((resolve,reject)=>{this.resolve=resolve;this.reject=reject;});}}
 const nativeStream=new Function('util_1','logger_1','stream_1','trace_util_1','return ({'+index.slice(a,b)+'}).requestStream;')({Deferred},{logger(){}},{Transform},{ATTRIBUTE_KEY_NUM_RESPONSES:'count'});
 const x=fixture(newGuard,{nativeStream}),payloads=[],poolTags=[],streamTags=[],poolPromises=[];
 x.db._traceUtil={currentSpan:()=>({addEvent(){}})};
 x.db._clientPool={run(tag,bidi,action){poolTags.push(tag);assert.equal(bidi,false);const task=action({batchGetDocuments(request,options){payloads.push({request,options});return {pipe(){},end(){}};}});poolPromises.push(task);return task;}};
 x.db._initializeStream=async(_stream,lifetime,tag)=>{streamTags.push(tag);const stream=new EventEmitter();stream.once('end',()=>lifetime.resolve());return stream;};
 const first=request('newHireIntakes/synthetic-intake','start');await end(x,first,'transaction');
 const left=request('sensitiveVaultAuditState/head',[7,8]),right=request('sensitiveIntakeVaults/synthetic-intake',[7,8]);
 const streams=await Promise.all([x.read(left,'transaction'),x.read(right,'transaction')]);
 assert.equal(x.guard.diagnostic().openStreams,2);assert.deepEqual(poolTags,['p6-read-1','p6-read-2','p6-read-3']);assert.deepEqual(streamTags,poolTags);
 assert.deepEqual(payloads.map(r=>r.request),[first,left,right]);for(const row of payloads){assert.equal(row.options.retry,null);assert.equal(row.options.timeout,10000);assert.ok(Object.isFrozen(row.request));}
 streams[1].emit('end');streams[0].emit('end');await Promise.all(poolPromises);x.guard.close();x.backend.close();assert.equal(x.guard.diagnostic().unsafe,false);
});
