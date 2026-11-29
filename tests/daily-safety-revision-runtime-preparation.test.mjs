import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDailySafetyRevisionSource} from '../tools/package8-daily-safety-revision-source.mjs';
import {loadDailyRevisionRuntimeSource} from './security-emulator/daily-revision-source-loader.mjs';
import {dailyRevisionRuntimeFixture,exerciseDailyRevisionJourney,validateDailyRevisionRows,cleanupDailyRevisionFixture,requireDailyRevisionDemoScope} from './security-emulator/daily-revision-runtime-fixture.mjs';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
const copy=structuredClone,owner='revision-'+'a'.repeat(32);
function setup(){
  const source=loadDailyRevisionRuntimeSource(buildDailySafetyRevisionSource()),f=dailyRevisionRuntimeFixture(owner,source),model=fixture();
  model.docs.clear();for(const [p,r]of f.seed)model.docs.set(p,copy(r));
  class Timestamp{constructor(seconds,nanoseconds){this._seconds=seconds;this._nanoseconds=nanoseconds;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  const planned=new Map(),allowed=new Set(f.manifest),writes=new Set(f.groups.flat());let committedWrites=0;
  const db={doc:p=>{assert.ok(allowed.has(p));return model.options.db.doc(p);},collection:p=>{
    assert.ok(['employees','employeeIdentityLinks','employeeIdentityClaims'].includes(p));return model.options.db.collection(p);},
    runTransaction:(callback,options)=>{let staged=0;return model.options.db.runTransaction(tx=>{
      staged=0;return callback({...tx,get:async ref=>{
        const row=await tx.get(ref);if(!row.exists||typeof row.data!=='function')return row;
        return {...row,data:()=>{const value=row.data();if(value.createdAt)value.createdAt=new Timestamp(value.createdAt.seconds,value.createdAt.nanoseconds);return value;}};
      },create:(ref,row)=>{assert.ok(writes.has(ref.path));const {createdAt,...fields}=row;
        if(planned.has(ref.path))assert.deepEqual(planned.get(ref.path),fields);planned.set(ref.path,copy(fields));staged++;return tx.create(ref,row);}});
    },options).then(result=>{committedWrites+=staged;return result;});}};
  const service=source.factory({db,authApi:{getUser:async uid=>{assert.ok(f.auths.has(uid));return copy(f.auths.get(uid));}},now:()=>1000,
    readActivationMode:()=> 'enabled',Timestamp,FieldValue});
  const rows=()=>f.manifest.map(p=>({exists:model.docs.has(p),data:()=>copy(model.docs.get(p))}));
  return {f,model,planned,rows,journey:()=>exerciseDailyRevisionJourney({fixture:f,service,
    readRevision:async()=>copy(model.docs.get(f.groups[0][0])),writeCount:()=>committedWrites}),
    validate:r=>validateDailyRevisionRows({fixture:f,planned,rows:r,readTimestamp:v=>v,earliestSeconds:100,latestSeconds:100})};
}
test('current65 closed runtime loader refuses source, manifest, missing and extra bundle drift before evaluation',()=>{
  const bundle=buildDailySafetyRevisionSource();assert.equal(typeof loadDailyRevisionRuntimeSource(bundle).factory,'function');
  const name=bundle.manifest.revisionFactory;
  for(const mutate of [b=>b.files[name]+='\nthrow Error("untrusted code");',b=>b.manifest.scope='different',
    b=>delete b.files[name],b=>b.files['extra.js']='',b=>b.manifest.files.pop()]){
    const changed=copy(bundle);mutate(changed);assert.throws(()=>loadDailyRevisionRuntimeSource(changed),{message:'P8_DAILY_REVISION_RUNTIME_SOURCE_DENIED'});
  }
});
test('planned25-path revision journey composes actual current factory with separate author Admin attendee and read-only lost-ACK confirmations',async()=>{
  const s=setup(),result=await s.journey();assert.equal(result.writes,14);assert.equal(result.completionClaim,false);
  assert.equal(s.model.counts().commits,4);assert.equal(s.planned.size,14);s.validate(s.rows());
  for(const [p,r]of s.f.seed)assert.deepEqual(s.model.docs.get(p),r);
  assert.equal(s.model.docs.get('dailySafetyRevisionSignatures/'+result.signedOwn.signatureId).assignmentId,result.mapped.assignmentId);
});
test('ownership validation refuses altered seed unplanned row fields partial atomic groups timestamps and path substitution',async()=>{
  const s=setup();await s.journey();const actual=s.rows().map(r=>r.exists?r.data():null);
  const wrap=data=>data.map(r=>({exists:r!==null,data:()=>copy(r)}));
  const first=11,assignment=17;
  for(const mutate of [rows=>rows[0].email='unexpected@example.invalid',rows=>rows[first].state='complete',
    rows=>rows[first+1]=null,rows=>rows[assignment+2]=null,
    rows=>rows[first+1].createdAt.nanoseconds++,rows=>rows[first].createdAt.seconds=101,
    rows=>rows[assignment].createdAt.nanoseconds=-1]){
    const changed=copy(actual);mutate(changed);assert.throws(()=>s.validate(wrap(changed)));
  }
  const invalid={...s.f,manifest:[...s.f.manifest.slice(0,-1),'users/not-owned']};
  assert.throws(()=>validateDailyRevisionRows({fixture:invalid,planned:s.planned,rows:s.rows(),readTimestamp:v=>v,earliestSeconds:100,latestSeconds:100}));
  const unplanned=new Map(s.planned);unplanned.set('users/not-owned',{});
  assert.throws(()=>validateDailyRevisionRows({fixture:s.f,planned:unplanned,rows:s.rows(),readTimestamp:v=>v,earliestSeconds:100,latestSeconds:100}));
});
test('ownership plan refuses invalid owner and keeps independently generated runs disjoint',()=>{
  const source=loadDailyRevisionRuntimeSource(buildDailySafetyRevisionSource());
  assert.throws(()=>dailyRevisionRuntimeFixture('revision-not-random',source));
  const a=dailyRevisionRuntimeFixture(owner,source),b=dailyRevisionRuntimeFixture('revision-'+'b'.repeat(32),source);
  assert.equal(a.manifest.filter(p=>b.manifest.includes(p)).length,0);assert.deepEqual(a.groups.map(g=>g.length),[3,3,5,3]);
});
test('injected cleanup validates all25 records before any removal and confirms exact absence',async()=>{
  const s=setup();await s.journey();let removed=0,reads=0;
  const readAll=async paths=>{reads+=paths.length;return paths.map(p=>{const exists=s.model.docs.has(p),data=copy(s.model.docs.get(p));return {exists,data:()=>copy(data)};});};
  await cleanupDailyRevisionFixture({fixture:s.f,planned:s.planned,readAll,readTimestamp:v=>v,earliestSeconds:100,latestSeconds:100,
    remove:async p=>{assert.ok(reads>=50);assert.ok(s.f.manifest.includes(p));removed++;s.model.docs.delete(p);}});
  assert.equal(removed,25);assert.equal(s.model.docs.size,0);
});
test('injected cleanup leaves every record intact on corrupt ownership or a changed second read',async()=>{
  for(const secondRead of [false,true]){
    const s=setup();await s.journey();let removed=0,calls=0;
    const original=s.model.docs.get(s.f.parentPath);let tampered=false;
    await assert.rejects(cleanupDailyRevisionFixture({fixture:s.f,planned:s.planned,readTimestamp:v=>v,earliestSeconds:100,latestSeconds:100,
      readAll:async paths=>{calls++;if(!tampered&&(!secondRead||calls===2)){s.model.docs.set(s.f.parentPath,{...original,extra:'not owned'});tampered=true;}
        return paths.map(p=>{const exists=s.model.docs.has(p),data=copy(s.model.docs.get(p));return {exists,data:()=>copy(data)};});},remove:async()=>{removed++;}}));
    assert.equal(removed,0);assert.equal(s.model.docs.size,25);
  }
});
test('native entry refuses wrong project host approval metadata and inherited credential/config before SDK access',()=>{
  const env={GCLOUD_PROJECT:'demo-pal-package8-field-read-transactions',GOOGLE_CLOUD_PROJECT:'demo-pal-package8-field-read-transactions',
    FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',PAL_APPROVED_DAILY_REVISION_RUNTIME:'CONTROL_ROOM_ONE_RUN',METADATA_SERVER_DETECTION:'none'};
  requireDailyRevisionDemoScope(env);
  for(const name of Object.keys(env))assert.throws(()=>requireDailyRevisionDemoScope({...env,[name]:'wrong'}));
  for(const name of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIREBASE_AUTH_EMULATOR_HOST',
    'STORAGE_EMULATOR_HOST','PAL_ORDINARY_HISTORY_CURSOR_KEY','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED'])
    assert.throws(()=>requireDailyRevisionDemoScope({...env,[name]:'inherited'}));
  const entry=fs.readFileSync(new URL('./security-emulator/package8-daily-revision.emulator.test.mjs',import.meta.url),'utf8');
  assert.ok(entry.indexOf('requireDailyRevisionDemoScope(process.env)')<entry.indexOf('sdk=createRequire('));
  assert.ok(entry.indexOf('installFirestoreLoopbackConnectGuard(net.Socket.prototype)')<entry.indexOf("sdk('firebase-admin/app')"));
  assert.ok(entry.indexOf('try{\n    db=getFirestore(app)')<entry.indexOf('const service=source.factory('));
  assert.match(entry,/finally\{try\{if\(db\)await db.terminate\(\);\}finally\{await deleteApp\(app\);\}\}/);
});
test('prepared supervisor pins all new closure inputs and reuses bounded exact owned process and stopped-listener checks',()=>{
  const runner=fs.readFileSync(new URL('../tools/package8-daily-revision-run.ps1',import.meta.url),'utf8');
  for(const relative of ['PAL_CONTROL/PACKAGE_8_10_DAILY_REVISION_SOURCE_MANIFEST.json','tests/security-emulator/reconciliation-runtime-fixture.mjs',
    'tests/security-emulator/connected-submission-fixture.mjs','firestore.rules','tests/security-emulator/package8-daily-revision.emulator.test.mjs',
    'tools/package8-firestore-loopback-connect-guard.mjs','tests/security-emulator/daily-revision-source-loader.mjs',
    'tests/security-emulator/daily-revision-runtime-fixture.mjs','tests/rules-affected-keys-fixture-ownership.mjs']){
    const b=fs.readFileSync(new URL('../'+relative,import.meta.url)),sha=createHash('sha256').update(b).digest('hex');
    assert.ok(runner.includes("'"+relative.replaceAll('/','\\')+"') "+b.length+" '"+sha+"'"),relative);
  }
  assert.match(runner,/emulator' 180000 2097152/);assert.match(runner,/emulator' 90000 2097152/);
  assert.match(runner,/Require-DirectJavaStoppedListeners \$ownedPid \$internalPort/);
  assert.match(runner,/Require-OnlyOwnedJavaListeners \$service/);
  assert.match(runner,/New-RulesAffectedKeysRunLock \$control \$parent/);
  assert.match(runner,/Remove-OwnedRulesAffectedKeysRunLock \$lock \$parent \$currentSid/);
  assert.match(runner,/'RUN_STARTED'\),\[IO.FileMode\]::CreateNew/);
  assert.match(runner,/pal-p8-daily-revision-runtime-r01/);assert.match(runner,/pal-p8-daily-revision-supervisor-r01/);
  assert.match(runner,/METADATA_SERVER_DETECTION'='none'/);
});
test('new runner preserves reviewed supervision framework byte-for-byte apart from explicit pins labels marker and evidence parser',()=>{
  const read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n').trimEnd();
  const strip=s=>{
    let from=s.indexOf('function Require-ServerPendingSources {'),to=s.indexOf('function Require-ServerPendingSdkFile');
    assert.ok(from>=0&&to>from);s=s.slice(0,from)+s.slice(to);
    from=s.indexOf('function Get-ServerPendingEvidence(');to=s.indexOf('\ntry{\n  # Import reviewed definitions only.',from);
    assert.ok(from>=0&&to>from);return s.slice(0,from)+s.slice(to);
  };
  const old=read('package8-submission-activation-run.ps1').replace("if($ApprovedServerPendingRun){\n  Write-Output 'P8_SERVER_PENDING_RUNTIME_STOP|R02_APPROVAL_CONSUMED';exit 1\n}\n",'');
  let current=read('package8-daily-revision-run.ps1').replaceAll('DailyRevision','ServerPending').replaceAll('DAILY_REVISION','SERVER_PENDING')
    .replaceAll('package8-daily-revision','package8-submission-activation')
    .replaceAll('pal-p8-daily-revision-runtime-r01','pal-p8-submission-activation-runtime-r02')
    .replaceAll('pal-p8-daily-revision-supervisor-r01','pal-p8-submission-activation-supervisor-r02');
  const marker="\n    $attempt=[IO.File]::Open((Join-Path $outerRoot 'RUN_STARTED'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)\n    try{$attempt.WriteByte(1);$attempt.Flush($true)}finally{$attempt.Dispose()}";
  assert.ok(current.includes(marker));current=current.replace(marker,'');assert.equal(strip(current),strip(old));
});
