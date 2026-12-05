import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDailyCompletionSource} from '../tools/package8-daily-completion-source.mjs';
import {loadDailyCompletionRuntimeSource} from './security-emulator/daily-completion-source-loader.mjs';
import {dailyCompletionRuntimeFixture,exerciseDailyCompletionJourney,validateDailyCompletionRows,cleanupDailyCompletionFixture,requireDailyCompletionDemoScope} from './security-emulator/daily-completion-runtime-fixture.mjs';
import {completionFixture} from './helpers/daily-revision-completion-fixture.mjs';
async function setup(){
  const model=await completionFixture({seedOnly:true}),source=loadDailyCompletionRuntimeSource(buildDailyCompletionSource()),f=dailyCompletionRuntimeFixture('revision-'+'c'.repeat(32),source);
  assert.deepEqual([...model.docs],[...f.seed]);const planned=new Map(),allowed=new Set(f.manifest),targets=new Set(f.groups.flat());
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  const db={doc:p=>{assert.ok(allowed.has(p));return model.options.db.doc(p);},collection:p=>model.options.db.collection(p),
    runTransaction:(callback,settings)=>model.options.db.runTransaction(tx=>callback({...tx,get:async ref=>{
      const snap=await tx.get(ref);if(!snap.exists||typeof snap.data!=='function')return snap;
      return {...snap,data:()=>{const value=snap.data();if(value.createdAt)value.createdAt=new Timestamp(value.createdAt.seconds+900,value.createdAt.nanoseconds);return value;}};
    },create:(ref,row)=>{assert.ok(targets.has(ref.path));const {createdAt,...fields}=row;if(planned.has(ref.path))assert.deepEqual(planned.get(ref.path),fields);
      planned.set(ref.path,structuredClone(fields));return tx.create(ref,row);}}),settings)};
  const service=source.factory({db,authApi:model.options.authApi,now:()=>1000,readActivationMode:()=> 'enabled',Timestamp,FieldValue});
  const readAll=async paths=>paths.map(p=>{const data=structuredClone(model.docs.get(p));return {exists:model.docs.has(p),data:()=>structuredClone(data)};});
  const options={fixture:f,planned,readTimestamp:model.options.readTimestamp,earliestSeconds:1000,latestSeconds:1000};
  return {f,model,service,planned,options,readAll,run:()=>exerciseDailyCompletionJourney({fixture:f,service,
    readRevision:async()=>structuredClone(model.docs.get(f.groups[0][0])),writeCount:model.writes})};
}
test('current69 runtime loader refuses drift before evaluation and returns fixed completion factory',()=>{
  const source=buildDailyCompletionSource();assert.equal(typeof loadDailyCompletionRuntimeSource(source).factory,'function');
  for(const mutate of [b=>b.files[b.manifest.completionFactory]+=' throw Error("untrusted")',b=>delete b.files[b.manifest.completionFactory],
    b=>b.files['extra.js']='',b=>b.manifest.completionFactory='daily-safety-revision-inactive.js']){
    const b=structuredClone(source);mutate(b);assert.throws(()=>loadDailyCompletionRuntimeSource(b),{message:'P8_DAILY_COMPLETION_RUNTIME_SOURCE_DENIED'});
  }
});
test('prepared28-path journey uses actual69 factory through authoring v2 signatures audited mapping explicit completion and confirmation',async()=>{
  const f=await setup(),result=await f.run();assert.equal(result.completion.status,'revision-completed');assert.equal(f.model.writes(),17);
  assert.equal(f.model.counts().commits,5);assert.equal(f.model.docs.size,28);assert.equal(f.planned.size,17);
  validateDailyCompletionRows({...f.options,rows:await f.readAll(f.f.manifest)});
  for(const [p,row]of f.f.seed)assert.deepEqual(f.model.docs.get(p),row);
});
test('completion ownership refuses partial tampered predating or foreign records before any exact synthetic cleanup',async()=>{
  const f=await setup();await f.run();const before=structuredClone([...f.model.docs]);
  for(const change of [()=>f.model.docs.delete(f.f.groups[4][1]),()=>f.model.docs.get(f.f.groups[4][0]).finalizedBy='forged',
    ()=>f.model.docs.get(f.f.groups[4][2]).createdAt.nanoseconds++,()=>{for(const p of f.f.groups[4])f.model.docs.get(p).createdAt={seconds:99,nanoseconds:0};},
    ()=>f.model.docs.get(f.f.parentPath).documentData.notes='changed']){
    f.model.docs.clear();for(const [p,r]of structuredClone(before))f.model.docs.set(p,r);change();let removed=0;
    await assert.rejects(cleanupDailyCompletionFixture({...f.options,readAll:f.readAll,remove:async()=>{removed++;}}));assert.equal(removed,0);
  }
  f.model.docs.clear();for(const [p,r]of before)f.model.docs.set(p,r);let removed=0,reads=0;
  await cleanupDailyCompletionFixture({...f.options,readAll:async paths=>{reads+=paths.length;return f.readAll(paths);},
    remove:async p=>{assert.ok(reads>=56);assert.ok(f.f.manifest.includes(p));removed++;f.model.docs.delete(p);}});
  assert.equal(removed,28);assert.equal(f.model.docs.size,0);
});
test('new approval marker cannot inherit consumed revision approval and guard precedes SDK resolution',()=>{
  const env={GCLOUD_PROJECT:'demo-pal-package8-field-read-transactions',GOOGLE_CLOUD_PROJECT:'demo-pal-package8-field-read-transactions',
    FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_DAILY_COMPLETION_RUNTIME:'CONTROL_ROOM_ONE_RUN'};
  requireDailyCompletionDemoScope(env);const old={...env,PAL_APPROVED_DAILY_REVISION_RUNTIME:'CONTROL_ROOM_ONE_RUN'};delete old.PAL_APPROVED_DAILY_COMPLETION_RUNTIME;
  assert.throws(()=>requireDailyCompletionDemoScope(old));assert.throws(()=>requireDailyCompletionDemoScope({...env,GOOGLE_APPLICATION_CREDENTIALS:'not-permitted'}));
  const entry=fs.readFileSync(new URL('./security-emulator/package8-daily-completion.emulator.test.mjs',import.meta.url),'utf8');
  assert.ok(entry.indexOf('requireDailyCompletionDemoScope(process.env)')<entry.indexOf('sdk=createRequire('));
  assert.ok(entry.indexOf('installFirestoreLoopbackConnectGuard(net.Socket.prototype)')<entry.indexOf("sdk('firebase-admin/app')"));
});
test('new supervised runner pins exact new28 closure inputs and retains bounded owned execution and shutdown',()=>{
  const source=fs.readFileSync(new URL('../tools/package8-daily-completion-run.ps1',import.meta.url),'utf8');
  for(const p of ['PAL_CONTROL/PACKAGE_8_10_DAILY_COMPLETION_SOURCE_MANIFEST.json','tests/security-emulator/reconciliation-runtime-fixture.mjs',
    'tests/security-emulator/connected-submission-fixture.mjs','firestore.rules','tests/security-emulator/package8-daily-completion.emulator.test.mjs',
    'tools/package8-firestore-loopback-connect-guard.mjs','tests/security-emulator/daily-completion-source-loader.mjs',
    'tests/security-emulator/daily-completion-runtime-fixture.mjs','tests/security-emulator/daily-revision-runtime-fixture.mjs','tests/rules-affected-keys-fixture-ownership.mjs']){
    const b=fs.readFileSync(new URL('../'+p,import.meta.url));assert.ok(source.includes("'"+p.replaceAll('/','\\')+"') "+b.length+" '"+createHash('sha256').update(b).digest('hex')+"'"),p);
  }
  assert.match(source,/emulator' 180000 2097152/);assert.match(source,/emulator' 90000 2097152/);
  assert.match(source,/Require-DirectJavaStoppedListeners \$ownedPid \$internalPort/);
  assert.match(source,/New-RulesAffectedKeysRunLock \$control \$parent/);assert.match(source,/'RUN_STARTED'\),\[IO.FileMode\]::CreateNew/);
});
test('new completion supervisor framework is unchanged from qualified revision framework except labels pins and parser',()=>{
  const read=name=>fs.readFileSync(new URL('../tools/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n').trimEnd();
  const strip=s=>{let a=s.indexOf('function Require-DailyRevisionSources {'),b=s.indexOf('function Require-DailyRevisionSdkFile');assert.ok(a>=0&&b>a);s=s.slice(0,a)+s.slice(b);
    a=s.indexOf('function Get-DailyRevisionEvidence(');b=s.indexOf('\ntry{\n  # Import reviewed definitions only.',a);assert.ok(a>=0&&b>a);return s.slice(0,a)+s.slice(b);};
  const next=read('package8-daily-completion-run.ps1').replaceAll('DailyCompletion','DailyRevision').replaceAll('DAILY_COMPLETION','DAILY_REVISION')
    .replaceAll('package8-daily-completion','package8-daily-revision').replaceAll('pal-p8-daily-completion-runtime-r01','pal-p8-daily-revision-runtime-r01')
    .replaceAll('pal-p8-daily-completion-supervisor-r01','pal-p8-daily-revision-supervisor-r01');
  assert.equal(strip(next),strip(read('package8-daily-revision-run.ps1')));
});

test('consumed completion run retains exact receipts ordered stages and one successful test without permitting reuse',()=>{
  const base='C:/Users/JVPAN/AppData/Local/Temp/',runtime=base+'pal-p8-daily-completion-runtime-r01/',supervisor=base+'pal-p8-daily-completion-supervisor-r01/';
  const pinned=(file,bytes,sha)=>{const value=fs.readFileSync(file);assert.equal(value.length,bytes);assert.equal(createHash('sha256').update(value).digest('hex'),sha);return value;};
  const stdout=pinned(runtime+'emulator.stdout',714,'ad4370ae22935fd79b2c6d18d57aab7d1cdf388dabee9ba71b3ac3dba738100c').toString('utf8');
  const result=JSON.parse(pinned(runtime+'emulator.result.json',90,'83b6d4d3ae29bd7d34831c996dbdf2c99b82960615604e77d1c15921074f1856'));
  assert.deepEqual(result,{state:'RETURNED',exitCode:0,stdoutBytes:714,stderrBytes:0});
  assert.equal(fs.readFileSync(runtime+'emulator.stderr').length,0);
  const stages=['GUARD_PASS','SEEDED','JOURNEY_PASS','ORIGINAL_PRESERVED_PASS','CURRENT_AUTH_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'];
  const lines=stdout.replaceAll('\r\n','\n').split('\n');
  assert.deepEqual(lines.filter(line=>line.startsWith('# P8_DAILY_COMPLETION_RUNTIME_')),stages.map(stage=>'# P8_DAILY_COMPLETION_RUNTIME_'+stage));
  for(const counter of ['tests 1','suites 0','pass 1','fail 0','cancelled 0','skipped 0','todo 0'])assert.equal(lines.filter(line=>line==='# '+counter).length,1);
  assert.equal(lines.filter(line=>line.startsWith('ok ')).length,1);assert.ok(!lines.some(line=>/^(not ok |Bail out!)/.test(line)));
  assert.deepEqual(JSON.parse(pinned(supervisor+'emulator.result.json',89,'d20648f48f8c58d3c0eff56f1ca8cec99735195fb128e4075faaff5f1f2d917c')),
    {state:'RETURNED',exitCode:0,stdoutBytes:87,stderrBytes:0});
  assert.equal(pinned(supervisor+'emulator.stdout',87,'42927e36af704fb67368a5bbefbdc33bdad636c95e64dc0d43e9505be8743781').toString('utf8').trim(),
    'P8_DAILY_COMPLETION_RUNTIME_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED');
  assert.equal(fs.readFileSync(supervisor+'emulator.stderr').length,0);
  pinned(supervisor+'RUN_STARTED',1,'4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a');
  const runner=fs.readFileSync(new URL('../tools/package8-daily-completion-run.ps1',import.meta.url),'utf8');
  assert.ok(runner.indexOf('Require-Absent $outerRoot')<runner.indexOf("Initialize-SecureWorkspace $outerRoot"));
  assert.match(runner,/'RUN_STARTED'\),\[IO.FileMode\]::CreateNew/);
});
