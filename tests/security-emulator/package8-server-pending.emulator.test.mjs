// PREPARED ONLY: real local Firestore/.run with synthetic Auth, not HTTP/JWT/browser/rules acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createHash,randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {requireServerPendingDemoScope,serverPendingPaginationFixture,validateServerPendingRows,cleanupServerPendingFixture,PENDING_DEMO_PROJECT} from './server-pending-runtime-fixture.mjs';
import {reconciliationTimestampMutation} from './reconciliation-runtime-fixture.mjs';
import {loadServerPendingRuntimeTransport} from './server-pending-source-loader.mjs';
requireServerPendingDemoScope(process.env); // BEFORE external SDK resolution/import or app construction.
const sha=b=>createHash('sha256').update(b).digest('hex');
const raw=fs.readFileSync(new URL('../../PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_SOURCE_MANIFEST.json',import.meta.url));
assert.equal(sha(raw),'52cb4d726a40cd6e98e39eef3d58a536daf1a0aa50f16e1de6d7a5338a17f50f');
const manifest=JSON.parse(raw),bytes=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-server-pending-sdk-r01/offline.stdout');
assert.equal(bytes.length,391319);assert.equal(sha(bytes),'40f8d79d543099beca091d3da0ff4d5308efa84992c35bb47d533fd4d120142a');
const bundle=JSON.parse(bytes);assert.deepEqual(bundle.manifest,manifest);
for(const row of manifest.files)if(row.source!=='generated-candidate-entry'){
  assert.match(row.source,/^(functions|functions-employee-link|assets\/js)\/[-A-Za-z0-9_.]+$/);
  assert.equal(sha(fs.readFileSync(new URL('../../'+row.source,import.meta.url))),row.sourceSha256);
}
const source=loadServerPendingRuntimeTransport(bundle,manifest),mark=s=>console.log('P8_SERVER_PENDING_RUNTIME_'+s);
mark('GUARD_PASS');
test('server pending rediscovery confirms one committed inspection and preserves exact private ownership',{timeout:75000},async()=>{
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source',sdk=createRequire(root+'/package.json');
  for(const [spec,pin] of Object.entries({'firebase-admin/app':'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b',
    'firebase-admin/firestore':'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98',
    'firebase-functions/v2/https':'d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964'})){
    const resolved=fs.realpathSync(sdk.resolve(spec)),relative=path.relative(fs.realpathSync(root),resolved);
    assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(sha(fs.readFileSync(resolved)),pin);
  }
  const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
  const {onCall,HttpsError}=sdk('firebase-functions/v2/https');
  const f=serverPendingPaginationFixture('pending-'+randomBytes(16).toString('hex'),source),planned=new Map();
  const app=initializeApp({projectId:PENDING_DEMO_PROJECT},'pal-p8-server-pending-runtime'),db=getFirestore(app);
  const allowed=new Set(f.manifest),created=new Set(f.groups.flat());let writes=0,began=false,stage='EARLY_MATRIX';
  const capture={doc:p=>{assert.ok(allowed.has(p));return db.doc(p);},collection:p=>db.collection(p),
    runTransaction:(callback,settings)=>{let committedCount=0;
      return db.runTransaction(async tx=>{let staged=0;
        const result=await callback({get:ref=>tx.get(ref),create:(ref,value)=>{
          assert.ok(created.has(ref.path));const {createdAt,...fields}=value;
          if(planned.has(ref.path))assert.deepEqual(planned.get(ref.path),fields);planned.set(ref.path,fields);staged++;tx.create(ref,value);
        }});committedCount=staged;return result;
      },settings).then(result=>{writes+=committedCount;return result;}); // Count the committed attempt, not SDK retry staging.
    }};
  const auth=uid=>({uid,token:{email:uid+'@example.invalid',email_verified:true,auth_time:990,iat:995,exp:1200}});
  const authApi={getUser:async uid=>{assert.ok(f.auths.has(uid));return structuredClone(f.auths.get(uid));}};
  const options={onCall,HttpsError,db:capture,authApi,Timestamp,FieldValue,now:()=>1000,readActivationMode:()=> 'enabled',
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const routes=()=>({...source.pending(options),...source.submission(options),...source.reconciliation(options),...source.detail(options),...source.history(options)});
  const invoke=(r,name,body,uid=f.author)=>r[name].run({auth:auth(uid),data:body});
  const denied=p=>assert.rejects(p,e=>e instanceof HttpsError&&e.code==='permission-denied');
  const PREP='prepareLinkedFieldPendingV1',GET='getLinkedFieldPendingV1',LIST='listLinkedFieldPendingV1',SUBMIT='submitLinkedEmployeeFieldFormV2',CONFIRM='reconcileLinkedEmployeeFieldSubmissionV1';
  const select={projectId:f.project,formType:f.request.formType,pendingId:f.pendingId},page={projectId:f.project,formType:f.request.formType,after:null};
  const readAll=paths=>db.getAll(...paths.map(p=>db.doc(p)));
  const snapshot=async()=>(await readAll(f.manifest)).map(s=>({exists:s.exists,data:s.exists?s.data():null,update:s.exists?s.updateTime:null}));
  const readTimestamp=source.timestamps({Timestamp,FieldValue}).readTimestamp,earliestSeconds=Math.floor(Date.now()/1000)-2;
  const validation=()=>({fixture:f,planned,readTimestamp,earliestSeconds,latestSeconds:Math.floor(Date.now()/1000)+2});
  try{
    assert.ok((await readAll(f.manifest)).every(r=>!r.exists));began=true;
    const seed=db.batch();for(const [p,value] of f.seed)seed.create(db.doc(p),value);await seed.commit();mark('SEEDED');
    let touches=0;const trap=new Proxy({},{get(){touches++;throw Error('PRIVATE');}});
    const disabled=source.pending({...options,db:trap,authApi:trap,readActivationMode:()=> 'disabled'});
    for(const name of [PREP,GET,LIST]){
      await assert.rejects(disabled[name].run({}),e=>e instanceof HttpsError&&e.code==='unauthenticated');
      const req={auth:auth(f.author)};Object.defineProperty(req,'data',{enumerable:true,get(){touches++;throw Error('PRIVATE');}});
      await assert.rejects(disabled[name].run(req),e=>e instanceof HttpsError&&e.code==='failed-precondition');
    }assert.equal(touches,0);mark('EARLY_GUARDS_PASS');
    let r=routes();stage='ABSENCE';
    assert.deepEqual(await invoke(r,GET,select),{pending:null});assert.deepEqual(await invoke(r,LIST,page),{items:[],nextAfter:null});
    await denied(invoke(r,CONFIRM,f.request));assert.equal(writes,0);mark('ABSENCE_PASS');
    stage='PREPARE';assert.deepEqual(await invoke(r,PREP,f.request),{status:'pending-created'});
    const saved=(await invoke(r,GET,select)).pending;assert.deepEqual(saved,{version:'canonical-inspection-pending-v1',actorUid:f.author,request:f.request});
    const two=await snapshot(),twoWrites=writes;assert.equal(twoWrites,2);
    assert.deepEqual(await invoke(r,PREP,f.request),{status:'already-pending'});assert.equal(writes,twoWrites);assert.deepEqual(await snapshot(),two);
    await denied(invoke(r,PREP,{...f.request,correlationId:'changed-correlation-123'}));assert.equal(writes,twoWrites);mark('ATOMIC_PREPARE_PASS');
    stage='LOST_ACK';await assert.rejects((async()=>{await invoke(r,SUBMIT,saved.request);throw Error('SIMULATED_LOST_ACK');})(),/^Error: SIMULATED_LOST_ACK$/);
    const committed=await snapshot(),committedWrites=writes;assert.equal(committedWrites,5);
    r=routes();const reopened=(await invoke(r,GET,select)).pending;assert.deepEqual(reopened,saved);
    const confirmed=await invoke(r,CONFIRM,reopened.request);assert.equal(confirmed.status,'completed');
    assert.deepEqual(await invoke(r,CONFIRM,reopened.request),confirmed);assert.equal(writes,committedWrites);assert.deepEqual(await snapshot(),committed);mark('FRESH_CONFIRM_PASS');
    stage='HISTORY';const record=await invoke(r,'getLinkedEmployeeFieldRecordV1',{projectId:f.project,submissionId:confirmed.submissionId});
    assert.deepEqual(record.documentData,f.request.boundedFormPayload);
    const history=await invoke(r,'listLinkedEmployeeFieldHistoryV1',{projectId:f.project,scope:'mine',after:null});
    assert.deepEqual(history.items.map(i=>i.id),[confirmed.submissionId]);assert.equal(writes,committedWrites);mark('HISTORY_PASS');
    stage='PAGE';for(const body of f.requests.slice(1))assert.deepEqual(await invoke(r,PREP,body),{status:'pending-created'});
    const all=await snapshot(),allWrites=writes;assert.equal(allWrites,45);
    const first=await invoke(r,LIST,page);assert.equal(first.items.length,20);assert.equal(first.nextAfter,first.items.at(-1).pendingId);
    const second=await invoke(r,LIST,{...page,after:first.nextAfter});assert.equal(second.items.length,1);assert.equal(second.nextAfter,null);
    const ids=[...first.items,...second.items].map(i=>i.pendingId);assert.deepEqual(ids,[...f.groups.slice(0,-1).map(g=>g[0].split('/')[1])].sort());
    for(const item of [...first.items,...second.items]){assert.deepEqual(Object.keys(item).sort(),['createdAt','formType','pendingId']);assert.equal(item.formType,page.formType);}
    assert.equal(writes,allWrites);mark('PAGINATION_PASS');
    stage='PEER';assert.deepEqual(await invoke(r,LIST,page,f.peer),{items:[],nextAfter:null});await denied(invoke(r,GET,select,f.peer));
    for(const body of [{...select,actorUid:f.peer},{...select,projectId:'unknown-project'},{...page,after:'not-a-pending-id'}])await denied(invoke(r,Object.hasOwn(body,'pendingId')?GET:LIST,body));
    assert.equal(writes,allWrites);assert.deepEqual(await snapshot(),all);mark('OWNER_DENIAL_PASS');
    stage='CORRUPTION';validateServerPendingRows({...validation(),rows:await readAll(f.manifest)});
    const audit=f.groups[0][1],original=(await db.doc(audit).get()).data();
    const changedParts=reconciliationTimestampMutation(readTimestamp(original.createdAt)),changed=new Timestamp(changedParts.seconds,changedParts.nanoseconds);
    try{
      await db.doc(audit).set({...original,createdAt:changed});assert.deepEqual(readTimestamp((await db.doc(audit).get()).data().createdAt),changedParts);
      const targetIndex=ids.indexOf(f.pendingId);assert.ok(targetIndex>=0);
      const corruptPage={...page,after:targetIndex?ids[targetIndex-1]:null};
      await denied(invoke(r,GET,select));await denied(invoke(r,LIST,corruptPage));await denied(invoke(r,PREP,f.request));assert.equal(writes,allWrites);
    }finally{await db.doc(audit).set(original);}
    mark('CORRUPT_DENIAL_PASS');stage='CURRENT_AUTH';
    const author=f.auths.get(f.author);author.disabled=true;
    try{await denied(invoke(r,LIST,page));await denied(invoke(r,GET,select));await denied(invoke(r,PREP,f.request));}finally{author.disabled=false;}
    author.tokensValidAfterTime=new Date(999000).toISOString();try{await denied(invoke(r,LIST,page));}finally{author.tokensValidAfterTime=new Date(900000).toISOString();}
    const project='projects/'+f.project;try{await db.doc(project).set({...f.seed.get(project),memberUids:[f.peer]});await denied(invoke(r,GET,select));await denied(invoke(r,LIST,page));}
    finally{await db.doc(project).set(f.seed.get(project));}
    assert.equal(writes,allWrites);mark('CURRENT_AUTH_PASS');stage='FINAL_OWNERSHIP';
    validateServerPendingRows({...validation(),rows:await readAll(f.manifest)});mark('MATRIX_PASS');
  }catch{mark('FAILURE_STAGE='+stage);mark('PRIMARY_FAILURE');throw Error('P8_SERVER_PENDING_RUNTIME_ASSERTION_FAILED');}
  finally{
    try{if(began){await cleanupServerPendingFixture({...validation(),readAll,remove:p=>db.doc(p).delete()});mark('FIXTURE_CLEANUP_PASS');}}
    catch{mark('CLEANUP_FAILURE');throw Error('P8_SERVER_PENDING_RUNTIME_CLEANUP_FAILED');}
    finally{try{await db.terminate();}finally{await deleteApp(app);}}
  }mark('CLOSED_PASS');
});
