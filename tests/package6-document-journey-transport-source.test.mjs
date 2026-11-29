// Retained method text with injected ports only; no SDK graph/client/network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {EventEmitter} from 'node:events';
import {reviewIntakeTransportSources} from '../tools/package6-document-intake-runtime-transport.mjs';
import {DOCUMENT_FIRESTORE_HOST_SOURCE_PINS} from '../tools/package6-document-flow-runtime-firestore-host-source.mjs';
import {createDocumentJourneyBackendGuard} from '../tools/package6-document-journey-backend-guard.mjs';
import {buildDocumentJourneyTransportSource} from '../tools/package6-document-journey-transport-source.mjs';
const base='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/';
const firestore=base+'@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
const grpc=base+'@grpc+grpc-js@1.14.5/node_modules/@grpc/grpc-js/build/src/';
const reviewed=reviewIntakeTransportSources({index:fs.readFileSync(firestore+'index.js'),reader:fs.readFileSync(firestore+'document-reader.js'),gax:fs.readFileSync(base+'google-gax@6.12.1/node_modules/google-gax/build/src/gax.js'),grpcRetry:fs.readFileSync(grpc+'retrying-call.js'),grpcOptions:fs.readFileSync(grpc+'channel-options.js')});
const options=new Function('CLOUD_RESOURCE_HEADER','return ({'+reviewed.callOptionsSource+'}).createCallOptions;')('google-cloud-resource-prefix');
const retry=new Function('backoff_1','exports','logger_1','util_1','return ({'+reviewed.retrySource+'})._retry;')({ExponentialBackoff:class{async backoffAndWait(){}}},{MAX_REQUEST_RETRIES:5},{logger(){}},{isPermanentRpcError:e=>e.code===9});
const built=buildDocumentJourneyTransportSource(),{createDocumentJourneyTransportGuard}=await import('data:text/javascript;base64,'+Buffer.from(built.source).toString('base64'));
const database='projects/pal-safety-hub-staging/databases/(default)',root=database+'/documents';
const field=(fieldPath,stringValue)=>({fieldFilter:{field:{fieldPath},op:'EQUAL',value:{stringValue}}});
const queryText=fs.readFileSync(firestore+'reference/query.js','utf8');assert.equal(createHash('sha256').update(queryText).digest('hex'),DOCUMENT_FIRESTORE_HOST_SOURCE_PINS['reference/query.js']);
const begin=queryText.indexOf('    toStructuredQuery(forceImplicitOrderBy) {'),end=queryText.indexOf('    /**',begin);assert.ok(begin>0&&end>begin);
const toStructuredQuery=new Function('composite_filter_internal_1','types_2','return ({'+queryText.slice(begin,end).trim()+'}).toStructuredQuery;')({CompositeFilterInternal:class{constructor(filters){this.filters=filters;}toProto(){return this.filters.length===1?this.filters[0]:{compositeFilter:{op:'AND',filters:this.filters}};}}},{LimitType:{Last:'last'}});
function queue(collectionId='sensitiveDownloadApprovals'){
  const structuredQuery=toStructuredQuery.call({_firestore:{alwaysUseImplicitOrderBy:false},_queryOptions:{collectionId,filters:[field('state','pending')],fieldOrders:[],limit:25,limitType:'first'},toCursor:()=>undefined});
  return {parent:root,structuredQuery};
}
function fixture({error,late,onScope,onGet}={}){
  let calls=0;const streams=[],observed=[];
  class Db{
    _projectId='pal-safety-hub-staging';_databaseId='(default)';formattedName=database;
    _settings={servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false,maxIdleChannels:0,credentials:{client_email:'synthetic-firestore-host@example.invalid'},grpcOptions:{'grpc.enable_retries':0},customHeaders:{'x-synthetic':'fixture'}};
    requestStream(name,_bidirectional,request,tag){observed.push({request,options:this.createCallOptions(name)});return this._retry(name,tag,async()=>{calls++;if(late)await late;if(error)throw error;const s=new EventEmitter();streams.push(s);return s;});}
  }
  Object.defineProperty(Db.prototype,'createCallOptions',{value:options,configurable:true});Object.defineProperty(Db.prototype,'_retry',{value:retry,configurable:true});
  let guard;const db=new Db(),deps={getFirestore:()=>{onGet?.({db,guard});return db;}},backend=createDocumentJourneyBackendGuard({db,routeDependencies:deps,intakeId:'synthetic-intake',officeUid:'synthetic-office',adminUid:'synthetic-admin',employeeUid:'synthetic-employee'});
  guard=createDocumentJourneyTransportGuard({db,backendGuard:backend,startedAtMs:1000,now:()=>1000,assertScope:()=>{onScope?.({db,guard});return true;}});guard.install();
  return {db,deps,backend,guard,streams,observed,calls:()=>calls,read:(request=queue(),tag='one')=>db.requestStream('runQuery',false,request,tag)};
}
test('retained query serialization and retry/options methods compose through guarded native-shaped ports',async()=>{
  assert.equal(built.manifest.canonicalOnly,false);assert.equal(built.manifest.preauthorityDenialCalls,3);assert.equal(built.manifest.finalActorBaselineReadStreams,3);
  assert.equal(built.manifest.directAcceptanceReadStreams,2);
  assert.equal(built.manifest.additionalApplicationWrites,0);assert.equal(built.manifest.additionalQueryStreams,0);assert.equal(built.manifest.maxCallOptions,320);assert.equal(built.manifest.maxReadStreams,256);assert.equal(built.manifest.maxQueryStreams,6);
  const x=fixture();for(let i=0;i<6;i++)(await x.read(queue(i%2?'sensitiveFalsePositiveReviews':undefined),'q'+i)).emit('end');
  (await x.db.requestStream('batchGetDocuments',false,{database,documents:[root+'/users/synthetic-office'],newTransaction:{readWrite:{}}},'b1')).emit('end');
  assert.equal(x.calls(),7);assert.equal(x.backend.diagnostic().queries,6);
  for(const row of x.observed){assert.ok(Object.isFrozen(row.request));assert.equal(row.options.retry,null);assert.equal(row.options.timeout,10000);assert.deepEqual(row.options.otherArgs.headers,{'google-cloud-resource-prefix':database,'x-synthetic':'fixture'});}
  x.guard.close();x.backend.close();assert.equal(x.guard.diagnostic().unsafe,false);
});
test('wrong DB/route and malformed query are rejected before retained request dispatch',async()=>{
  for(const change of [x=>x.deps.getFirestore=()=>({...x.db}),x=>x.db._databaseId='other',x=>x.db._settings.servicePath='firestore.googleapis.com']){const x=fixture();change(x);await assert.rejects(x.read());assert.equal(x.calls(),0);assert.equal(x.observed.length,0);assert.equal(x.guard.diagnostic().unsafe,true);}
  const x=fixture(),q=queue();q.structuredQuery.from[0].allDescendants=true;await assert.rejects(x.read(q));assert.equal(x.calls(),0);assert.equal(x.observed.length,0);
});
test('retained retry loop dispatches once and refuses retry after temporary errors',async()=>{
  const primary=Object.assign(Error('synthetic retry'),{code:14}),x=fixture({error:primary});await assert.rejects(x.read(),e=>e===primary);assert.equal(x.calls(),1);assert.equal(x.guard.diagnostic().blockedRetries,1);assert.throws(()=>x.guard.close());
});
test('route authority is rechecked after await and pending stream remains accounted',async()=>{
  let release;const wait=new Promise(resolve=>release=resolve),x=fixture({late:wait}),p=x.read();await Promise.resolve();assert.equal(x.calls(),1);x.deps.getFirestore=()=>({...x.db});release();await assert.rejects(p);assert.equal(x.guard.diagnostic().openStreams,1);assert.throws(()=>x.guard.close());x.streams[0].emit('close');assert.equal(x.guard.diagnostic().openStreams,0);assert.equal(x.guard.diagnostic().unsafe,true);
});
test('scope callbacks cannot swallow pending-close poison or mutate endpoint before final operation dispatch',async()=>{
  for(const attack of [({guard})=>{try{guard.close();}catch{}},({db})=>{db._settings.servicePath='firestore.googleapis.com';}]){
    let attacked=false;const x=fixture({onScope:context=>{if(!attacked&&context.guard?.diagnostic().pending===2){attacked=true;attack(context);}}});
    await assert.rejects(x.read());assert.equal(attacked,true);assert.equal(x.calls(),0);assert.equal(x.guard.diagnostic().unsafe,true);assert.throws(()=>x.guard.close());
  }
});
test('backend getter callbacks cannot poison transport or replace hook methods before dispatch',async()=>{
  for(const attack of [({guard})=>{try{guard.close();}catch{}},({db})=>{Object.defineProperty(Object.getPrototypeOf(db),'_retry',{value:async()=>null,configurable:true});}]){
    let attacked=false;const x=fixture({onGet:context=>{if(!attacked&&context.guard?.diagnostic().pending===2){attacked=true;attack(context);}}});
    await assert.rejects(x.read());assert.equal(attacked,true);assert.equal(x.calls(),0);assert.equal(x.guard.diagnostic().unsafe,true);
  }
});
