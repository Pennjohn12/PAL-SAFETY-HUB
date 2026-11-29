// PREPARED, NOT RUN. Real local Firestore; synthetic Auth/.run, not JWT/rules/browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import {installFirestoreLoopbackConnectGuard} from '../../tools/package8-firestore-loopback-connect-guard.mjs';
import {randomBytes,createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {requireServerPendingDemoScope,PENDING_DEMO_PROJECT} from './server-pending-runtime-fixture.mjs';
import {reconciliationRuntimeFixture,validateReconciliationRows,cleanupReconciliationFixture} from './reconciliation-runtime-fixture.mjs';
import {loadServerPendingRuntimeTransport} from './submission-activation-source-loader.mjs';
requireServerPendingDemoScope(process.env); // Before any external resolution/import.
if(process.env.METADATA_SERVER_DETECTION!=='none')throw Error('P8_SUBMISSION_ACTIVATION_METADATA_GUARD_DENIED');
const sha=b=>createHash('sha256').update(b).digest('hex');
const raw=fs.readFileSync(new URL('../../PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_ACTIVATION_SOURCE_MANIFEST.json',import.meta.url));
assert.equal(sha(raw),'f1037fe58c1abb089b4f4f539b2aa2aeafa8f9b1288744b2ed4b4c23f58b0849');
const bytes=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-server-pending-sdk-r02/offline.stdout');
assert.equal(bytes.length,391978);assert.equal(sha(bytes),'8c91e383dae43eb6f289ef40af2a3f9dd6f4cdd4ef8d1ca748543253ad4afad5');
const manifest=JSON.parse(raw),bundle=JSON.parse(bytes);assert.deepEqual(bundle.manifest,manifest);
for(const row of manifest.files)if(row.source!=='generated-candidate-entry'){
  assert.match(row.source,/^(functions|functions-employee-link|assets\/js)\/[-A-Za-z0-9_.]+$/);
  assert.equal(sha(fs.readFileSync(new URL('../../'+row.source,import.meta.url))),row.sourceSha256);
}
const source=loadServerPendingRuntimeTransport(bundle,manifest),mark=s=>console.log('P8_SERVER_PENDING_RUNTIME_'+s);
mark('GUARD_PASS');
test('submission activation aborts staged writes and preserves exact committed receipts',{timeout:75000},async()=>{
  const connectGuard=installFirestoreLoopbackConnectGuard(net.Socket.prototype); // Before SDK evaluation.
  const sdkRoot='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source',sdk=createRequire(sdkRoot+'/package.json');
  for(const [spec,pin]of Object.entries({'firebase-admin/app':'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b',
    'firebase-admin/firestore':'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98',
    'firebase-functions/v2/https':'d04105582d3f850c4e4729c94963a4f832fd2f4826e689de0bf67e11a3c0a964'})){
    const target=fs.realpathSync(sdk.resolve(spec)),relative=path.relative(fs.realpathSync(sdkRoot),target);
    assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(sha(fs.readFileSync(target)),pin);
  }
  const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
  const {onCall,HttpsError}=sdk('firebase-functions/v2/https');
  const f=reconciliationRuntimeFixture('reconcile-'+randomBytes(16).toString('hex'),source),planned=new Map();
  const app=initializeApp({projectId:PENDING_DEMO_PROJECT},'pal-p8-submission-activation-runtime'),db=getFirestore(app);
  const allowed=new Set(f.manifest),targets=new Set(f.groups.flat());let writes=0,attempts=0,mode='enabled',authHook=null,conflict=false,began=false,stage='SEED';
  const capture={doc:p=>{assert.ok(allowed.has(p));return db.doc(p);},collection:p=>db.collection(p),
    runTransaction:(callback,settings)=>{let committed=0;return db.runTransaction(async tx=>{
      attempts++;let staged=0;const result=await callback({get:ref=>tx.get(ref),create:(ref,value)=>{
        assert.ok(targets.has(ref.path));const {createdAt,...fields}=value;
        if(planned.has(ref.path))assert.deepEqual(planned.get(ref.path),fields);planned.set(ref.path,fields);staged++;tx.create(ref,value);
      }});
      // Inject a retryable SDK error after staging, not an external writer under
      // a held transaction lock. This is retry-fault injection, NOT contention proof.
      if(conflict){conflict=false;mode='disabled';throw Object.assign(Error('SYNTHETIC_RETRY_ABORT'),{code:10});}
      committed=staged;return result;
    },settings).then(result=>{writes+=committed;return result;});}};
  const options={onCall,HttpsError,db:capture,authApi:{getUser:async uid=>{assert.ok(f.auths.has(uid));if(authHook)authHook();return structuredClone(f.auths.get(uid));}},
    Timestamp,FieldValue,now:()=>1000,readActivationMode:()=>mode,serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  const routes={...source.submission(options),...source.reconciliation(options)};
  const {onCall:_onCall,HttpsError:_HttpsError,serviceAccount:_serviceAccount,...sessionOptions}=options;
  const draft=source.draft({...sessionOptions,intent:'draft'});
  const auth={uid:f.author,token:{email:f.author+'@example.invalid',email_verified:true,auth_time:990,iat:995,exp:1200}};
  const invoke=(name,body)=>routes[name].run({auth,data:body}),denied=p=>assert.rejects(p,e=>e.code==='permission-denied');
  const SUBMIT='submitLinkedEmployeeFieldFormV2',CONFIRM='reconcileLinkedEmployeeFieldSubmissionV1';
  const readAll=paths=>db.getAll(...paths.map(p=>db.doc(p))),snapshot=async()=>(await readAll(f.manifest)).map(s=>({exists:s.exists,data:s.exists?s.data():null}));
  const readTimestamp=source.timestamps({Timestamp,FieldValue}).readTimestamp,earliestSeconds=Math.floor(Date.now()/1000)-2;
  const validation=()=>({fixture:f,planned,readTimestamp,earliestSeconds,latestSeconds:Math.floor(Date.now()/1000)+2});
  try{
    assert.ok((await readAll(f.manifest)).every(s=>!s.exists));began=true;
    const seed=db.batch();for(const [p,row] of f.seed)seed.create(db.doc(p),row);await seed.commit();mark('SEEDED');
    stage='WITHDRAW';authHook=()=>{mode='disabled';};await denied(invoke(SUBMIT,f.requests[0]));authHook=null;mode='enabled';
    assert.equal(writes,0);assert.ok((await readAll(f.groups.flat())).every(s=>!s.exists));mark('ACTIVATION_WITHDRAW_PASS');
    stage='RETRY';const before=attempts;conflict=true;
    try{await denied(invoke(SUBMIT,f.requests[0]));assert.ok(attempts>=before+2);assert.equal(writes,0);}
    finally{conflict=false;mode='enabled';}
    assert.ok((await readAll(f.groups.flat())).every(s=>!s.exists));mark('ACTIVATION_RETRY_PASS');
    stage='COMMIT';await invoke(SUBMIT,f.requests[0]);await invoke(SUBMIT,f.requests[1]);await draft.submit({auth,data:f.requests[2]});
    assert.equal(writes,9);const committed=await snapshot();mark('COMMIT_PASS');
    stage='REPLAY';for(const name of [SUBMIT,CONFIRM]){
      authHook=()=>{mode='disabled';};try{await denied(invoke(name,f.requests[0]));}finally{authHook=null;mode='enabled';}
      assert.equal(writes,9);assert.deepEqual(await snapshot(),committed);
    }mark('ACTIVATION_REPLAY_PASS');
    stage='CONFIRM';assert.equal((await invoke(CONFIRM,f.requests[0])).status,'completed');assert.equal(writes,9);assert.deepEqual(await snapshot(),committed);mark('CONFIRM_PASS');
    validateReconciliationRows({...validation(),rows:await readAll(f.manifest)});assert.equal(connectGuard.blocked(),0);mark('MATRIX_PASS');
  }catch{mark('FAILURE_STAGE='+stage);throw Error('P8_SUBMISSION_ACTIVATION_RUNTIME_ASSERTION_FAILED');}
  finally{
    try{if(began){await cleanupReconciliationFixture({...validation(),readAll,remove:p=>db.doc(p).delete()});mark('FIXTURE_CLEANUP_PASS');}}
    finally{try{await db.terminate();}finally{await deleteApp(app);}}
  }mark('CLOSED_PASS');
});
