// Prepared bounded driver, not an execution grant. No SDK/process/network or
// cleanup. Injected ports prove orchestration only; native credit belongs to a
// separately approved provenance-bound supervisor and its closure evidence.
import assert from 'node:assert/strict';
import {currentRecoveryFixture} from './current-recovery-r01-fixture.mjs';
import {CONNECTED_AUTHORING_SOURCE_VERSION,CONNECTED_AUTHORING_ROUTES} from './connected-authoring-r03-source-loader.mjs';
export const CONNECTED_AUTHORING_CASES=Object.freeze(['new-create-ack-loss','fresh-own-recovery-and-view','locator-association-denials',
  'wrong-actor-denial','expired-and-revoked-session-denials','disabled-activation-denial']);
export function connectedAuthoringFixture(owner,source){
  assert.equal(source.sourceVersion,CONNECTED_AUTHORING_SOURCE_VERSION);
  const f=currentRecoveryFixture(owner,source),groups=Object.freeze([f.groups[0]]),manifest=Object.freeze([...f.seed.keys(),...groups[0]]);
  assert.equal(f.seed.size,11);assert.equal(manifest.length,14);assert.equal(new Set(manifest).size,14);
  return Object.freeze({...f,groups,manifest});
}
export async function runConnectedAuthoringMatrix({source,db,Timestamp,FieldValue,owner,assertActive,nowSeconds=()=>Math.floor(Date.now()/1000)}){
  assert.equal(typeof assertActive,'function');assertActive();
  // A closed lease prevents subsequent dispatch, not settlement or rollback of
  // already in-flight IO. Finally guards also escape sanitized service errors.
  const sync=fn=>{assertActive();try{return fn();}finally{assertActive();}};
  const io=async fn=>{assertActive();try{return await fn();}finally{assertActive();}};
  const f=connectedAuthoringFixture(owner,source),allowed=new Set(f.manifest),targets=new Set(f.groups[0]),planned=new Map();
  const {readTimestamp}=source.timestamps({Timestamp,FieldValue});
  const counts={seedCreates:0,serviceCreates:0,callerOperations:0,transactions:0,transactionAttempts:0,lostAcknowledgements:0,
    scopeGuardDenials:0,collectionQueries:0,updates:0,deletes:0};
  const results=[],caps=[2,2,4,1,2,1];let currentCase=-1,caseCalls=0,loseAck=false,mode='enabled';
  const scopeError=()=>{counts.scopeGuardDenials++;throw Error('P8_CONNECTED_AUTHORING_SCOPE_DENIED');};
  const safeDoc=p=>sync(()=>{if(!allowed.has(p))return scopeError();return db.doc(p);});
  const readAll=()=>io(()=>db.getAll(...f.manifest.map(safeDoc)));
  const capture={doc:safeDoc,collection:()=>{counts.collectionQueries++;throw Error('P8_CONNECTED_AUTHORING_COLLECTION_DENIED');},runTransaction:async(fn,settings)=>{
    assertActive();assert.deepEqual(settings,{maxAttempts:3});assert.ok(currentCase>=0);counts.transactions++;assert.ok(counts.transactions<=11);
    let attempts=0,committed=0;
    const result=await io(()=>db.runTransaction(async tx=>{
      assertActive();assert.ok(++attempts<=3);counts.transactionAttempts++;let staged=0;
      const out=await io(()=>fn({get:ref=>io(()=>{if(!allowed.has(ref?.path))return scopeError();return tx.get(ref);}),create:(ref,row)=>sync(()=>{
        assert.equal(currentCase,0);assert.ok(loseAck);assert.ok(targets.has(ref?.path));assert.ok(++staged<=3);
        const {createdAt,...fields}=row;assert.ok(createdAt);if(planned.has(ref.path))assert.deepEqual(planned.get(ref.path),fields);
        planned.set(ref.path,structuredClone(fields));assertActive();tx.create(ref,row);
      })}));assertActive();committed=staged;return out;
    },settings));
    counts.serviceCreates+=committed;assert.ok(counts.serviceCreates<=3);
    if(loseAck&&committed){assert.equal(committed,3);assert.equal(counts.lostAcknowledgements,0);counts.lostAcknowledgements++;loseAck=false;
      throw Error('P8_CONNECTED_AUTHORING_POSTCOMMIT_ACK_LOST');}
    return result;
  }};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const makeRoutes=()=>{assertActive();const settings=[];const routes=source.factory({db:capture,authApi:{getUser:uid=>io(()=>{
    assert.ok(f.auths.has(uid));return structuredClone(f.auths.get(uid));})},now:()=>1000,readActivationMode:()=>mode,Timestamp,FieldValue,
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com',HttpsError,onCall:(o,fn)=>{settings.push(o);return fn;}});
    assert.deepEqual(Object.keys(routes),CONNECTED_AUTHORING_ROUTES);assert.equal(settings.length,14);
    for(const o of settings)assert.deepEqual(o,{region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,
      serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'});return routes;};
  const operation=(routes,name,request)=>io(()=>{assert.ok(++caseCalls<=caps[currentCase]);assert.ok(++counts.callerOperations<=12);return routes[name](request);});
  const startCase=i=>{assert.equal(i,currentCase+1);if(currentCase>=0)assert.equal(caseCalls,caps[currentCase]);currentCase=i;caseCalls=0;};
  const denial=async(routes,name,request,label)=>{const before=counts.scopeGuardDenials,writes=counts.serviceCreates;
    await io(()=>assert.rejects(operation(routes,name,request),{code:'permission-denied'}));assert.equal(counts.serviceCreates,writes);
    return {variant:label,boundary:counts.scopeGuardDenials>before?'SCOPE_GUARD_BEFORE_BACKEND':'CURRENT_SERVICE_DENIAL',databaseRulesCredit:false};};
  const earliest=nowSeconds()-2;assert.ok(Number.isSafeInteger(earliest));
  const empty=await readAll();assert.equal(empty.length,14);assert.ok(empty.every(r=>r.exists===false));
  const batch=sync(()=>db.batch());for(const [p,row]of f.seed){sync(()=>batch.create(safeDoc(p),row));counts.seedCreates++;}assert.equal(counts.seedCreates,11);await io(()=>batch.commit());
  startCase(0);let routes=makeRoutes();
  const author=f.auth(f.author),base=await operation(routes,'getDailySafetyRevisionBaseV1',{auth:author,data:{projectId:f.project,parentId:f.request.parentId}});
  assert.equal(base.parentFingerprint,f.request.expectedParentFingerprint);loseAck=true;
  await io(()=>assert.rejects(operation(routes,'createDailySafetyRevisionV1',{auth:author,data:structuredClone(f.request)}),{code:'permission-denied'}));
  assert.equal(counts.serviceCreates,3);assert.equal(counts.lostAcknowledgements,1);results.push({id:CONNECTED_AUTHORING_CASES[0],passed:true});
  // Persisted descriptor contains identifiers only. Deliberately drop the first
  // route collection; fresh recovery never receives the original changed fields.
  const descriptor=JSON.parse(JSON.stringify({schemaVersion:'daily-safety-revision-pending-v1',actorUid:f.author,projectId:f.project,parentId:f.request.parentId,
    expectedParentFingerprint:base.parentFingerprint,correlationId:f.request.correlationId,idempotencyKey:f.request.idempotencyKey}));
  const {schemaVersion,actorUid,...locator}=descriptor;assert.equal(schemaVersion,'daily-safety-revision-pending-v1');assert.equal(actorUid,author.uid);routes=null;
  startCase(1);routes=makeRoutes();
  const receipt=await operation(routes,'recoverMyDailySafetyRevisionV1',{auth:f.auth(actorUid),data:locator});
  assert.deepEqual(receipt,{status:'awaiting-fresh-signoff',revisionId:f.revisionId,correlationId:locator.correlationId});
  const view=await operation(routes,'getMyDailySafetySignoffV1',{auth:f.auth(actorUid),data:{projectId:f.project,revisionId:receipt.revisionId,slotId:'supervisor'}});
  assert.equal(view.status,'ready-for-signoff');assert.equal(view.projectId,f.project);assert.equal(view.revisionId,f.revisionId);assert.equal(view.slotId,'supervisor');
  assert.match(view.revisionFingerprint,/^[a-f0-9]{64}$/);assert.equal(view.documentData.supervisor_signature,'');assert.ok(view.documentData.signIns.every(s=>s.signature===''));
  assert.equal(counts.serviceCreates,3);results.push({id:CONNECTED_AUTHORING_CASES[1],passed:true});
  startCase(2);const locatorDenials=[];
  for(const [field,value]of [['parentId','different-parent'],['expectedParentFingerprint','0'.repeat(64)],['correlationId','different-correlation-001'],['idempotencyKey','different-operation-001']])
    locatorDenials.push(await denial(routes,'recoverMyDailySafetyRevisionV1',{auth:author,data:{...locator,[field]:value}},field));
  assert.deepEqual(locatorDenials.map(x=>x.boundary),['SCOPE_GUARD_BEFORE_BACKEND','CURRENT_SERVICE_DENIAL','CURRENT_SERVICE_DENIAL','SCOPE_GUARD_BEFORE_BACKEND']);
  results.push({id:CONNECTED_AUTHORING_CASES[2],passed:true,denials:locatorDenials});
  startCase(3);const wrongActor=await denial(routes,'recoverMyDailySafetyRevisionV1',{auth:f.auth(f.admin),data:locator},'alternate-admin');
  assert.equal(wrongActor.boundary,'SCOPE_GUARD_BEFORE_BACKEND');results.push({id:CONNECTED_AUTHORING_CASES[3],passed:true,denials:[wrongActor]});
  startCase(4);const expired=await denial(routes,'recoverMyDailySafetyRevisionV1',{auth:{...author,token:{...author.token,exp:999}},data:locator},'expired');
  const live=f.auths.get(f.author),old=live.tokensValidAfterTime;live.tokensValidAfterTime=new Date(999000).toISOString();let revoked;
  try{revoked=await denial(routes,'recoverMyDailySafetyRevisionV1',{auth:author,data:locator},'revoked');}finally{live.tokensValidAfterTime=old;}
  assert.equal(expired.boundary,'CURRENT_SERVICE_DENIAL');assert.equal(revoked.boundary,'CURRENT_SERVICE_DENIAL');results.push({id:CONNECTED_AUTHORING_CASES[4],passed:true,denials:[expired,revoked]});
  startCase(5);mode='disabled';let bodyRead=false;const beforeTransactions=counts.transactions;
  await io(()=>assert.rejects(operation(routes,'recoverMyDailySafetyRevisionV1',{auth:author,get data(){bodyRead=true;throw Error('BODY_MUST_NOT_BE_READ');}}),{code:'failed-precondition'}));
  assert.equal(bodyRead,false);assert.equal(counts.transactions,beforeTransactions);assert.equal(caseCalls,1);results.push({id:CONNECTED_AUTHORING_CASES[5],passed:true});
  assert.equal(counts.callerOperations,12);assert.equal(counts.serviceCreates,3);assert.equal(counts.scopeGuardDenials,3);assert.equal(planned.size,3);
  assert.equal(counts.collectionQueries,0);assert.equal(counts.transactions,11);
  const rows=await readAll();assert.equal(rows.length,14);const latest=nowSeconds()+2;assert.ok(Number.isSafeInteger(latest));let stamp;
  for(let i=0;i<rows.length;i++){const row=rows[i],p=f.manifest[i];assert.equal(row.exists,true);assert.equal(row.ref.path,p);const data=row.data();
    if(f.seed.has(p))assert.deepEqual(data,f.seed.get(p));else{const {createdAt,...fields}=data;assert.deepEqual(fields,planned.get(p));const t=readTimestamp(createdAt);
      assert.ok(t.seconds>=earliest&&t.seconds<=latest);assert.ok(Number.isInteger(t.nanoseconds)&&t.nanoseconds>=0&&t.nanoseconds<1e9);
      if(stamp)assert.deepEqual(t,stamp);else stamp=t;}}
  const convert=v=>v instanceof Timestamp?{$timestamp:readTimestamp(v)}:Array.isArray(v)?v.map(convert):v&&typeof v==='object'?Object.fromEntries(Object.entries(v).map(([k,x])=>[k,convert(x)])):v;
  const snapshotText=JSON.stringify(rows.map(r=>({path:r.ref.path,data:convert(r.data())})));assert.ok(Buffer.byteLength(snapshotText)<=130048);
  assertActive();return Object.freeze({cases:CONNECTED_AUTHORING_CASES,caseResults:results,sourceVersion:source.sourceVersion,records:14,ownedPaths:f.manifest,
    counts:Object.freeze({...counts}),evidenceSnapshot:JSON.parse(snapshotText),snapshotBytes:Buffer.byteLength(snapshotText),originalPreserved:true,
    freshServiceRecovery:true,realAuth:false,realBrowser:false,http:false,cleanup:false,databaseRulesCredit:false,
    qualification:'CALLER_MUST_DISTINGUISH_INJECTED_FROM_NATIVE',retention:'FINAL_14_ROW_SNAPSHOT_ONLY_EPHEMERAL_DATABASE_ENDS_ON_SHUTDOWN_NO_DELETE_CALLS'});
}
