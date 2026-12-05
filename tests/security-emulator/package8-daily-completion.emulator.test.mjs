// PREPARED ONLY. A separately approved supervised local demo run is required.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import {createHash,randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {installFirestoreLoopbackConnectGuard} from '../../tools/package8-firestore-loopback-connect-guard.mjs';
import {loadDailyCompletionRuntimeSource} from './daily-completion-source-loader.mjs';
import {requireDailyCompletionDemoScope,dailyCompletionRuntimeFixture,exerciseDailyCompletionJourney,
  validateDailyCompletionRows,cleanupDailyCompletionFixture} from './daily-completion-runtime-fixture.mjs';
requireDailyCompletionDemoScope(process.env); // BEFORE SDK resolution/import/app or datastore access.
const hash=value=>createHash('sha256').update(value).digest('hex');
const raw=fs.readFileSync(new URL('../../PAL_CONTROL/PACKAGE_8_10_DAILY_COMPLETION_SOURCE_MANIFEST.json',import.meta.url));
assert.equal(hash(raw),'c6774e7f76369c1cc9b4da6828c4a653bfa3c72ed0dbdcb4d1e3d32ff5534452');
const manifest=JSON.parse(raw),bytes=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-daily-completion-sdk-r01/offline.stdout');
assert.equal(bytes.length,489225);assert.equal(hash(bytes),'8af04d0ba5783d97fa2a44cdc3aebb8e3f367478cc71be86e062c9cbd5ec4856');
const bundle=JSON.parse(bytes);assert.deepEqual(bundle.manifest,manifest);
for(const row of manifest.files)if(!['generated-candidate-entry','GENERATED_FIXED_CLASSIFIER_FACTORY','GENERATED_PINNED_SIGNATURE_V2','GENERATED_FIXED_COMPLETION_FACTORY'].includes(row.source)){
  assert.match(row.source,/^(functions|functions-employee-link|assets\/js)\/[-A-Za-z0-9_.]+$/);
  assert.equal(hash(fs.readFileSync(new URL('../../'+row.source,import.meta.url))),row.sourceSha256);
}
const source=loadDailyCompletionRuntimeSource(bundle),mark=s=>console.log('P8_DAILY_COMPLETION_RUNTIME_'+s);
mark('GUARD_PASS');
test('daily completion preserves original with request-bound signatures and finalization',{timeout:75000},async()=>{
  const guard=installFirestoreLoopbackConnectGuard(net.Socket.prototype);
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source',sdk=createRequire(root+'/package.json');
  for(const [spec,pin]of Object.entries({'firebase-admin/app':'8b13cd9713354e643e2c9df8e32a882336cc42525ce3e2ceedf38f601ce82f3b',
    'firebase-admin/firestore':'6093fd454f6f42160928a7434bfea8c9a2ebb61ff47820720ad5be311818ba98'})){
    const target=fs.realpathSync(sdk.resolve(spec)),relative=path.relative(fs.realpathSync(root),target);
    assert.ok(relative&&!relative.startsWith('..')&&!path.isAbsolute(relative));assert.equal(hash(fs.readFileSync(target)),pin);
  }
  const {initializeApp,deleteApp}=sdk('firebase-admin/app'),{getFirestore,Timestamp,FieldValue}=sdk('firebase-admin/firestore');
  const f=dailyCompletionRuntimeFixture('revision-'+randomBytes(16).toString('hex'),source),planned=new Map();
  const app=initializeApp({projectId:'demo-pal-package8-field-read-transactions'},'pal-p8-daily-completion-runtime');let db;
  const allowed=new Set(f.manifest),targets=new Set(f.groups.flat());let writes=0,began=false;
  const capture={doc:p=>{assert.ok(allowed.has(p));return db.doc(p);},collection:p=>{
    assert.ok(['employees','employeeIdentityLinks','employeeIdentityClaims'].includes(p));return db.collection(p);},
    runTransaction:(callback,settings)=>{let committed=0;return db.runTransaction(async tx=>{
      let staged=0;const result=await callback({get:ref=>tx.get(ref),create:(ref,row)=>{
        assert.ok(targets.has(ref.path));const {createdAt,...fields}=row;
        if(planned.has(ref.path))assert.deepEqual(planned.get(ref.path),fields);planned.set(ref.path,structuredClone(fields));staged++;tx.create(ref,row);
      }});committed=staged;return result;
    },settings).then(result=>{writes+=committed;return result;});}};
  const readAll=paths=>db.getAll(...paths.map(p=>{assert.ok(allowed.has(p));return db.doc(p);}));
  let readTimestamp;const earliestSeconds=Math.floor(Date.now()/1000)-2;
  const validation=()=>({fixture:f,planned,readTimestamp,earliestSeconds,latestSeconds:Math.floor(Date.now()/1000)+2});
  try{
    db=getFirestore(app);readTimestamp=source.timestamps({Timestamp,FieldValue}).readTimestamp;
    const service=source.factory({db:capture,authApi:{getUser:async uid=>{assert.ok(f.auths.has(uid));return structuredClone(f.auths.get(uid));}},
      now:()=>1000,readActivationMode:()=> 'enabled',Timestamp,FieldValue});
    assert.ok((await readAll(f.manifest)).every(row=>!row.exists));began=true;
    const seed=db.batch();for(const [p,row]of f.seed)seed.create(db.doc(p),row);await seed.commit();mark('SEEDED');
    const result=await exerciseDailyCompletionJourney({fixture:f,service,readRevision:async()=>(await db.doc(f.groups[0][0]).get()).data(),writeCount:()=>writes});
    assert.equal(result.completion.status,'revision-completed');assert.equal(writes,17);mark('JOURNEY_PASS');
    const original=(await db.doc(f.parentPath).get()).data();assert.deepEqual(original,f.seed.get(f.parentPath));mark('ORIGINAL_PRESERVED_PASS');
    const before=writes;f.auths.get(f.attendee).disabled=true;
    try{await assert.rejects(service.reconcileRevisionSignature({auth:f.auth(f.attendee),data:{...f.own,
      expectedRevisionFingerprint:(await db.doc(f.groups[0][0]).get()).data().signoffRequirement.revisionFingerprint}}),{code:'permission-denied'});
      await assert.rejects(service.reconcileRevisionCompletion(result.completionRequest),{code:'permission-denied'});}
    finally{f.auths.get(f.attendee).disabled=false;}
    assert.equal(writes,before);mark('CURRENT_AUTH_PASS');
    const rows=await readAll(f.manifest);assert.ok(rows.every(row=>row.exists));validateDailyCompletionRows({...validation(),rows});
    assert.equal(guard.blocked(),0);mark('MATRIX_PASS');
  }catch{mark('PRIMARY_FAILURE');throw Error('P8_DAILY_COMPLETION_RUNTIME_ASSERTION_FAILED');}
  finally{
    try{if(began){await cleanupDailyCompletionFixture({...validation(),readAll,remove:p=>db.doc(p).delete()});mark('FIXTURE_CLEANUP_PASS');}}
    catch{mark('CLEANUP_FAILURE');throw Error('P8_DAILY_COMPLETION_RUNTIME_CLEANUP_FAILED');}
    finally{try{if(db)await db.terminate();}finally{await deleteApp(app);}}
  }
  assert.equal(guard.blocked(),0);mark('CLOSED_PASS');
});
