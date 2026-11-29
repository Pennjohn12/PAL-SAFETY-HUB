// PREPARED ONLY. Future separately approved Firestore-only .run matrix with
// synthetic Auth/session ports: NOT HTTP/JWT, browser, rules or live acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {requireReconciliationDemoScope,reconciliationRuntimeFixture,cleanupReconciliationFixture,
  validateReconciliationRows,reconciliationTimestampMutation,RECONCILIATION_DEMO_PROJECT} from './reconciliation-runtime-fixture.mjs';
import {loadReconciliationRuntimeTransport} from './reconciliation-source-loader.mjs';
requireReconciliationDemoScope(process.env); // BEFORE retained SDK resolution/import.
const sha=b=>createHash('sha256').update(b).digest('hex');
const raw=fs.readFileSync(new URL('../../PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json',import.meta.url));
assert.equal(sha(raw),'a9715778a73d61557ae1b43cbfc670f5b5a195d7d5976c40d3d091f421b99417');
const manifest=JSON.parse(raw),sourceRoot='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-r02';
const sourceBytes=fs.readFileSync(sourceRoot+'/offline.stdout');assert.equal(sourceBytes.length,373010);
assert.equal(sha(sourceBytes),'f0bee356e796172808f089b93d5bb969392062813f8d53f616780944c3e05dab');
const bundle=JSON.parse(sourceBytes);assert.deepEqual(bundle.manifest,manifest);assert.equal(Object.keys(bundle.files).length,51);
for(const row of manifest.files)if(row.source!=='generated-candidate-entry'){
  assert.match(row.source,/^(functions|functions-employee-link|assets\/js)\/[-A-Za-z0-9_.]+$/);
  assert.equal(sha(fs.readFileSync(new URL('../../'+row.source,import.meta.url))),row.sourceSha256);
}
const source=loadReconciliationRuntimeTransport(bundle,manifest),mark=s=>console.log('P8_RECONCILIATION_RUNTIME_'+s);
mark('GUARD_PASS');
test('reconciliation confirms existing exact receipts without repair or resubmission',{timeout:75000},async()=>{
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source',sdk=createRequire(root+'/package.json');
  for(const [spec,pin] of Object.entries({'firebase-admin/app':'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b',
    'firebase-admin/firestore':'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98',
    'firebase-functions/v2/https':'d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964'})){
    const resolved=fs.realpathSync(sdk.resolve(spec)),relative=path.relative(fs.realpathSync(root),resolved);
    assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(sha(fs.readFileSync(resolved)),pin);
  }
  const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
  const {onCall,HttpsError}=sdk('firebase-functions/v2/https');
  const f=reconciliationRuntimeFixture('reconcile-'+randomBytes(16).toString('hex'),source),planned=new Map();
  const app=initializeApp({projectId:RECONCILIATION_DEMO_PROJECT},'pal-p8-reconciliation-runtime'),db=getFirestore(app);
  let writes=0,began=false,failureStage='EARLY_MATRIX';
  const allowed=new Set(f.manifest),created=new Set(f.groups.flat());
  const capture={doc:p=>{assert.ok(allowed.has(p));return db.doc(p);},collection:p=>db.collection(p),
    runTransaction:(callback,settings)=>db.runTransaction(tx=>callback({get:ref=>tx.get(ref),create:(ref,value)=>{
      assert.ok(created.has(ref.path));const {createdAt,...fields}=value;
      if(planned.has(ref.path))assert.deepEqual(planned.get(ref.path),fields);planned.set(ref.path,fields);writes++;tx.create(ref,value);
    }}),settings)};
  const auth=uid=>({uid,token:{email:uid+'@example.invalid',email_verified:true,auth_time:990,iat:995,exp:1200}});
  const authApi={getUser:async uid=>{assert.ok(f.auths.has(uid));return structuredClone(f.auths.get(uid));}};
  const options={onCall,HttpsError,db:capture,authApi,Timestamp,FieldValue,now:()=>1000,readActivationMode:()=> 'enabled',
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const submit=source.submission(options).submitLinkedEmployeeFieldFormV2;
  const makeConfirm=()=>source.reconciliation(options).reconcileLinkedEmployeeFieldSubmissionV1;
  const invoke=(fn,body)=>fn.run({auth:auth(f.author),data:body});
  const denied=p=>assert.rejects(p,e=>e instanceof HttpsError&&e.code==='permission-denied');
  const readAll=paths=>db.getAll(...paths.map(p=>db.doc(p)));
  const snapshot=async paths=>(await readAll(paths)).map(s=>({exists:s.exists,data:s.exists?s.data():null,update:s.exists?s.updateTime:null}));
  const readTimestamp=source.timestamps({Timestamp,FieldValue}).readTimestamp,earliestSeconds=Math.floor(Date.now()/1000)-2;
  try{
    assert.ok((await readAll(f.manifest)).every(row=>!row.exists));began=true;
    const batch=db.batch();for(const [p,value] of f.seed)batch.create(db.doc(p),value);await batch.commit();mark('SEEDED');
    let touches=0;const trap=new Proxy({},{get(){touches++;throw Error('PRIVATE');}});
    const disabled=source.reconciliation({...options,db:trap,authApi:trap,readActivationMode:()=> 'disabled'}).reconcileLinkedEmployeeFieldSubmissionV1;
    await assert.rejects(disabled.run({}),e=>e instanceof HttpsError&&e.code==='unauthenticated');
    const request={auth:auth(f.author)};Object.defineProperty(request,'data',{enumerable:true,get(){touches++;throw Error('PRIVATE');}});
    await assert.rejects(disabled.run(request),e=>e instanceof HttpsError&&e.code==='failed-precondition');assert.equal(touches,0);mark('EARLY_GUARDS_PASS');
    await denied(invoke(makeConfirm(),f.requests[0]));assert.equal(writes,0);assert.equal(planned.size,0);mark('ABSENT_DENIAL_PASS');
    await assert.rejects((async()=>{await invoke(submit,f.requests[0]);throw Error('SIMULATED_LOST_ACK');})(),/^Error: SIMULATED_LOST_ACK$/);
    const before=await snapshot(f.groups[0]),count=writes;
    const confirmed=await invoke(makeConfirm(),f.requests[0]);assert.equal(confirmed.status,'completed');assert.equal(confirmed.submissionId,f.groups[0][0].split('/').at(-1));
    assert.deepEqual(await invoke(makeConfirm(),f.requests[0]),confirmed);
    assert.deepEqual(await snapshot(f.groups[0]),before);assert.equal(writes,count);mark('FINAL_CONFIRM_PASS');
    for(const body of [{...f.requests[0],boundedFormPayload:{...f.requests[0].boundedFormPayload,inspector_name:'Changed'}},
      {...f.requests[0],correlationId:'changed-correlation-123'},{...f.requests[0],idempotencyKey:f.requests[1].idempotencyKey},
      {...f.requests[0],actorUid:f.peer},{...f.requests[0],intent:'draft'}])await denied(invoke(makeConfirm(),body));
    assert.equal(writes,count);assert.deepEqual(await snapshot(f.groups[0]),before);mark('CONFLICTS_PASS');
    const incident=await invoke(submit,f.requests[1]);assert.equal(incident.status,'needs-review');const incidentBefore=await snapshot(f.groups[1]),incidentWrites=writes;
    assert.deepEqual(await invoke(makeConfirm(),f.requests[1]),incident);assert.equal(writes,incidentWrites);assert.deepEqual(await snapshot(f.groups[1]),incidentBefore);mark('INCIDENT_CONFIRM_PASS');
    const draft=source.draft({db:capture,authApi,Timestamp,FieldValue,now:()=>1000,readActivationMode:()=> 'enabled',intent:'draft'});
    assert.equal((await draft.submit({auth:auth(f.author),data:f.requests[2]})).status,'draft');const draftBefore=await snapshot(f.groups[2]),draftWrites=writes;
    await denied(invoke(makeConfirm(),f.requests[2]));assert.equal(writes,draftWrites);assert.deepEqual(await snapshot(f.groups[2]),draftBefore);mark('DRAFT_DENIAL_PASS');
    // Validate known planned content BEFORE using the committed timestamp in
    // bounded corrupt-and-restore injections; no observed row becomes ownership.
    failureStage='OWNERSHIP_VALIDATION';
    validateReconciliationRows({fixture:f,planned,rows:await readAll(f.manifest),readTimestamp,earliestSeconds,latestSeconds:Math.floor(Date.now()/1000)+2});
    const target=f.groups[0][1],original=(await db.doc(target).get()).data().createdAt,parts=readTimestamp(original);
    const changedParts=reconciliationTimestampMutation(parts),changed=new Timestamp(changedParts.seconds,changedParts.nanoseconds);
    for(const [kind,row] of [['TIMESTAMP',{...planned.get(target),createdAt:changed}],['FINGERPRINT',{...planned.get(target),requestFingerprint:'0'.repeat(64),createdAt:original}]]){
      try{
        failureStage=kind==='TIMESTAMP'?'TIMESTAMP_WRITE':'FINGERPRINT_WRITE';await db.doc(target).set(row);
        failureStage=kind==='TIMESTAMP'?'TIMESTAMP_READBACK':'FINGERPRINT_READBACK';
        const stored=(await db.doc(target).get()).data();
        if(kind==='TIMESTAMP'){assert.deepEqual(readTimestamp(stored.createdAt),changedParts);assert.notDeepEqual(readTimestamp(stored.createdAt),parts);}
        else assert.equal(stored.requestFingerprint,'0'.repeat(64));
        failureStage=kind==='TIMESTAMP'?'TIMESTAMP_DENIAL':'FINGERPRINT_DENIAL';
        await denied(invoke(makeConfirm(),f.requests[0]));assert.equal(writes,draftWrites);
      }finally{await db.doc(target).set({...planned.get(target),createdAt:original});}
    }mark('CORRUPT_DENIAL_PASS');
    failureStage='FRESH_AUTH';
    const author=f.auths.get(f.author);author.tokensValidAfterTime=new Date(999000).toISOString();
    try{await denied(invoke(makeConfirm(),f.requests[0]));}finally{author.tokensValidAfterTime=new Date(900000).toISOString();}
    author.disabled=true;try{await denied(invoke(makeConfirm(),f.requests[0]));}finally{author.disabled=false;}
    const project='projects/'+f.project;
    try{await db.doc(project).set({...f.seed.get(project),memberUids:[f.peer]});await denied(invoke(makeConfirm(),f.requests[0]));}
    finally{await db.doc(project).set(f.seed.get(project));}
    assert.equal(writes,draftWrites);assert.equal(writes,9);mark('FRESH_AUTH_PASS');mark('MATRIX_PASS');
  }catch{mark('FAILURE_STAGE='+failureStage);mark('PRIMARY_FAILURE');throw Error('P8_RECONCILIATION_RUNTIME_ASSERTION_FAILED');}
  finally{
    try{if(began){
      await cleanupReconciliationFixture({fixture:f,planned,readAll,remove:p=>db.doc(p).delete(),readTimestamp,
        earliestSeconds,latestSeconds:Math.floor(Date.now()/1000)+2});mark('FIXTURE_CLEANUP_PASS');
    }}catch{mark('CLEANUP_FAILURE');throw Error('P8_RECONCILIATION_RUNTIME_CLEANUP_FAILED');}
    finally{try{await db.terminate();}finally{await deleteApp(app);}}
  }
  mark('CLOSED_PASS');
});
