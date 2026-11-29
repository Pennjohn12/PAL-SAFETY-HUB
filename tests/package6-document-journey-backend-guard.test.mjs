import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {createDocumentJourneyBackendGuard} from '../tools/package6-document-journey-backend-guard.mjs';
import {buildDocumentJourneyTransportSource} from '../tools/package6-document-journey-transport-source.mjs';
const database='projects/pal-safety-hub-staging/databases/(default)',root=database+'/documents';
const input={intakeId:'synthetic-intake',officeUid:'synthetic-office',adminUid:'synthetic-admin',employeeUid:'synthetic-employee'};
function fixture(){const db={_projectId:'pal-safety-hub-staging',_databaseId:'(default)',_settings:{servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false,maxIdleChannels:0,credentials:{client_email:'synthetic-firestore-host@example.invalid'},grpcOptions:{'grpc.enable_retries':0}}},routeDependencies={getFirestore:()=>db};return {db,routeDependencies};}
const guard=f=>createDocumentJourneyBackendGuard({...f,...input});
const field=(fieldPath,stringValue)=>({fieldFilter:{field:{fieldPath},op:'EQUAL',value:{stringValue}}});
const queue=(collectionId='sensitiveDownloadApprovals')=>({parent:root,structuredQuery:{from:[{collectionId}],where:field('state','pending'),limit:{value:25},startAt:undefined,endAt:undefined,offset:undefined,select:undefined}});
const lookup=()=>({parent:root,structuredQuery:{from:[{collectionId:'sensitiveDownloadApprovals'}],where:{compositeFilter:{op:'AND',filters:[field('intakeId',input.intakeId),field('path','quarantine/newHireIntakes/'+input.intakeId+'/payrollIdUploads/synthetic-grant.pdf'),field('requesterUid',input.officeUid),field('state','approved')]}},limit:{value:1}}});
test('loopback route identity and bounded canonical reads admit immutable request copies',()=>{
  const f=fixture(),g=guard(f);g.admitGrant('synthetic-grant');g.admitApproval('synthetic-approval');
  for(let i=0;i<8;i++)g.admitAudit('00000000-0000-0000-0000-'+String(i).padStart(12,'0'));
  for(const q of [lookup(),queue(),queue('sensitiveFalsePositiveReviews'),queue(),queue('sensitiveFalsePositiveReviews'),lookup()]){
    const admitted=g.assertRequest('runQuery',q);assert.notEqual(admitted,q);assert.ok(Object.isFrozen(admitted.structuredQuery));q.parent='changed';assert.equal(admitted.parent,root);
  }
  for(const tail of ['newHireIntakes/synthetic-intake','sensitiveIntakeVaults/synthetic-intake','users/synthetic-office','sensitiveVaultAuditState/head','publicIntakeUploadAuthorizations/synthetic-grant','sensitiveDownloadApprovals/synthetic-approval','sensitiveVaultAuditEvents/00000000-0000-0000-0000-000000000007'])
    g.assertRequest('batchGetDocuments',{database,documents:[root+'/'+tail],newTransaction:{readWrite:{}}});
  const tx=Buffer.from('modeled-tx'),req=g.assertRequest('batchGetDocuments',{database,documents:[root+'/users/synthetic-office'],transaction:tx});tx[0]=0;assert.notDeepEqual(req.transaction,tx);
  assert.equal(g.diagnostic().admittedPaths,16);assert.equal(g.diagnostic().queries,6);g.close();assert.equal(g.diagnostic().nativeQualified,false);assert.equal(g.diagnostic().processOwnershipProven,false);
});
test('cloud endpoints, alternate databases, route substitution and settings drift fail closed',()=>{
  for(const mutate of [f=>f.db._settings.servicePath='firestore.googleapis.com',f=>f.db._settings.ssl=true,f=>f.db._settings.port=443,f=>f.db._databaseId='shared-db',f=>f.routeDependencies.getFirestore=()=>({...f.db}),f=>f.db._settings.apiEndpoint='remote',f=>f.db._settings.credentials.client_email='real@example.com']){const f=fixture();mutate(f);assert.throws(()=>guard(f));}
  for(const mutate of [f=>f.routeDependencies.getFirestore=()=>({...f.db}),f=>f.db._settings.servicePath='remote',f=>f.db._settings.grpcOptions['grpc.enable_retries']=1]){const f=fixture(),g=guard(f);mutate(f);assert.throws(()=>g.assertCurrent());assert.equal(g.diagnostic().unsafe,true);}
});
test('actual synchronous getFirestore carrier is required, immutable in identity, and nonreentrant',()=>{
  const f=fixture();assert.throws(()=>guard({db:f.db,routeDependencies:{db:f.db}}));
  for(const fn of [async()=>f.db,new Proxy(()=>f.db,{}),function*(){yield f.db;}])assert.throws(()=>guard({db:f.db,routeDependencies:{getFirestore:fn}}));
  let getterCalls=0;const props={};Object.defineProperty(props,'getFirestore',{get(){getterCalls++;return ()=>f.db;}});assert.throws(()=>guard({db:f.db,routeDependencies:props}));assert.equal(getterCalls,0);
  let actual=f.db;const changing={getFirestore:()=>actual},g=guard({db:f.db,routeDependencies:changing});actual={...f.db};assert.throws(()=>g.assertCurrent());assert.equal(g.diagnostic().unsafe,true);
  let recurse=false,h;const recursive={getFirestore(){if(recurse)try{h.assertCurrent();}catch{}return f.db;}};h=guard({db:f.db,routeDependencies:recursive});recurse=true;assert.throws(()=>h.assertCurrent());assert.equal(h.diagnostic().unsafe,true);
  const k=fixture(),bound=guard(k);Object.defineProperty(k.routeDependencies,'getFirestore',{writable:false});assert.throws(()=>bound.assertCurrent());
  let drift=false;const during={getFirestore(){if(drift)this.getFirestore=()=>f.db;return f.db;}},j=guard({db:f.db,routeDependencies:during});drift=true;assert.throws(()=>j.assertCurrent());assert.equal(j.diagnostic().unsafe,true);
});
test('queries cannot escape backend, collections, actor, file, projection, cursor or exact filter shape',()=>{
  for(const mutate of [q=>q.parent=root+'/nested/path',q=>q.parent=root.replace('staging','production'),q=>q.structuredQuery.from[0].allDescendants=true,q=>q.structuredQuery.from[0].collectionId='users',q=>q.structuredQuery.limit.value=26,q=>q.structuredQuery.offset=0,q=>q.structuredQuery.startAt={values:[]},q=>q.structuredQuery.select={fields:[]},q=>q.structuredQuery.orderBy=[],q=>q.structuredQuery.where.fieldFilter.value.stringValue='approved']){
    const g=guard(fixture()),q=queue();mutate(q);assert.throws(()=>g.assertRequest('runQuery',q));assert.equal(g.diagnostic().queries,0);assert.equal(g.diagnostic().unsafe,true);
  }
  for(const index of [0,1,2,3]){const g=guard(fixture());g.admitGrant('synthetic-grant');const q=lookup();q.structuredQuery.where.compositeFilter.filters[index].fieldFilter.value.stringValue='wrong';assert.throws(()=>g.assertRequest('runQuery',q));}
});
test('unadmitted/duplicate paths, arbitrary methods, retry transactions and extra grants are denied',()=>{
  for(const req of [{database,documents:[root+'/users/unowned-person']},{database:database.replace('staging','live'),documents:[root+'/users/synthetic-office']},{database,documents:[root+'/users/synthetic-office'],mask:{}},{database,documents:[root+'/users/synthetic-office'],newTransaction:{readWrite:{retryTransaction:Buffer.from('old')}}}])assert.throws(()=>guard(fixture()).assertRequest('batchGetDocuments',req));
  const g=guard(fixture());g.admitGrant('synthetic-grant');assert.throws(()=>g.admitGrant('another-grant'));assert.throws(()=>guard(fixture()).assertRequest('listDocuments',{}));
});
test('proxy/getter/symbol request payloads are rejected without executing traps',()=>{
  let n=0;const g=guard(fixture()),q=queue();Object.defineProperty(q,'parent',{get(){n++;return root;}});assert.throws(()=>g.assertRequest('runQuery',q));
  assert.throws(()=>guard(fixture()).assertRequest('runQuery',new Proxy({}, {ownKeys(){n++;return [];}})));
  const s=queue();s[Symbol('extra')]='bad';assert.throws(()=>guard(fixture()).assertRequest('runQuery',s));assert.equal(n,0);
});
test('request snapshots bound total DAG traversal, cycles, strings and binary allocation before validation',()=>{
  let shared=['leaf'];for(let i=0;i<7;i++)shared=Array(32).fill(shared);
  const cycle=[];cycle.push(cycle);
  for(const payload of [shared,cycle,'x'.repeat(32769),Array(32).fill('x'.repeat(32768)),{['k'.repeat(1025)]:0},Array(32).fill(Array(32).fill(Buffer.alloc(1024)))]){
    const g=guard(fixture());assert.throws(()=>g.assertRequest('runQuery',{payload}));assert.equal(g.diagnostic().unsafe,true);assert.equal(g.diagnostic().reads,0);
  }
});
test('generated successor composes containment before dispatch and keeps caps/no-retry',async()=>{
  const built=buildDocumentJourneyTransportSource();assert.equal(built.manifest.maxQueryStreams,6);assert.equal(built.manifest.maxReadStreams,256);assert.equal(built.manifest.executionReady,false);
  assert.throws(()=>buildDocumentJourneyTransportSource(()=>({source:'changed',manifest:{sha256:'changed'}})));
  const {createDocumentJourneyTransportGuard}=await import('data:text/javascript;base64,'+Buffer.from(built.source).toString('base64'));
  let dispatched=0;
  class Db {constructor(){Object.assign(this,fixture().db);}createCallOptions(){return {otherArgs:{}};}async _retry(name,tag,op){return op();}requestStream(name,_b,r,tag){this.createCallOptions(name);return this._retry(name,tag,async()=>{dispatched++;assert.ok(Object.isFrozen(r));return new EventEmitter();});}}
  const db=new Db(),backend=guard({db,routeDependencies:{getFirestore:()=>db}}),transport=createDocumentJourneyTransportGuard({db,backendGuard:backend,startedAtMs:1000,now:()=>1000,assertScope:()=>true});transport.install();
  const stream=await db.requestStream('runQuery',false,queue(),'first');stream.emit('end');assert.equal(dispatched,1);
  assert.equal(db.createCallOptions('runQuery').retry,null);const bad=queue();bad.parent='projects/other/databases/(default)/documents';await assert.rejects(db.requestStream('runQuery',false,bad,'second'));assert.equal(dispatched,1);assert.equal(transport.diagnostic().unsafe,true);assert.throws(()=>transport.close());
});
