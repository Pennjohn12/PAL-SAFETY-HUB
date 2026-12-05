// New/affected source, classifier, ownership and metadata-only checks. NO SDK or Java execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {pendingFixture} from './helpers/linked-field-pending-fixture.mjs';
import {loadServerPendingRuntimeTransport} from './security-emulator/server-pending-source-loader.mjs';
import {serverPendingPaginationFixture,requireServerPendingDemoScope,PENDING_DEMO_HOST,PENDING_DEMO_PROJECT,
  validateServerPendingRows,cleanupServerPendingFixture} from './security-emulator/server-pending-runtime-fixture.mjs';
const runner='tools/package8-server-pending-run.ps1',matrix='tests/security-emulator/package8-server-pending.emulator.test.mjs';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const hash=b=>createHash('sha256').update(b).digest('hex'),copy=structuredClone;
assert.equal(hash(fs.readFileSync(pwsh)),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
const base='C:/Users/JVPAN/AppData/Local/Temp/',fresh=['pal-p8-server-pending-runtime-r01','pal-p8-server-pending-supervisor-r01','pal-rules-affected-keys-r01.lock'];
const retained=['pal-p8-server-pending-sdk-r01/offline.stdout','pal-p8-server-pending-sdk-r01/node.stdout','pal-p8-server-pending-sdk-r01/node.result.json',
  'pal-p8-reconciliation-runtime-r02/emulator.stdout','pal-p8-reconciliation-runtime-r02/emulator.result.json','pal-p8-reconciliation-supervisor-r02/emulator.result.json'];
const preserved=retained.map(p=>hash(fs.readFileSync(base+p)));
const bundle=JSON.parse(fs.readFileSync(base+retained[0])),manifest=JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_SOURCE_MANIFEST.json'));
const source=loadServerPendingRuntimeTransport(bundle,manifest);
const consumedFiles=['pal-p8-server-pending-runtime-r01/emulator.stdout','pal-p8-server-pending-runtime-r01/emulator.result.json',
  'pal-p8-server-pending-supervisor-r01/emulator.stdout','pal-p8-server-pending-supervisor-r01/emulator.result.json'];
const consumedHashes=consumedFiles.map(p=>hash(fs.readFileSync(base+p)));
function unchanged(){for(const p of fresh.slice(0,2))assert.equal(fs.existsSync(base+p),true,p);assert.equal(fs.existsSync(base+fresh[2]),false);
  assert.deepEqual(retained.map(p=>hash(fs.readFileSync(base+p))),preserved);assert.deepEqual(consumedFiles.map(p=>hash(fs.readFileSync(base+p))),consumedHashes);}
function invoke(args,timeout=10000){return spawnSync(pwsh,args,{encoding:'utf8',windowsHide:true,timeout,env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR}});}
test('pending runtime demo guard refuses credentials wrong project host and absent approval before any SDK resolution',()=>{
  const env={GCLOUD_PROJECT:PENDING_DEMO_PROJECT,GOOGLE_CLOUD_PROJECT:PENDING_DEMO_PROJECT,FIRESTORE_EMULATOR_HOST:PENDING_DEMO_HOST,PAL_APPROVED_SERVER_PENDING_RUNTIME:'CONTROL_ROOM_ONE_RUN'};
  requireServerPendingDemoScope(env);
  for(const bad of [{},{...env,GCLOUD_PROJECT:'pal-safety-hub-staging'},{...env,FIRESTORE_EMULATOR_HOST:'localhost:8095'},
    ...['GOOGLE_APPLICATION_CREDENTIALS','NODE_OPTIONS','NODE_PATH','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED'].map(k=>({...env,[k]:'PRIVATE'}))])
    assert.throws(()=>requireServerPendingDemoScope(bad),/^Error: P8_SERVER_PENDING_DEMO_GUARD_DENIED$/);
  const child=spawnSync(process.execPath,[matrix],{encoding:'utf8',windowsHide:true,timeout:10000,env:{SystemRoot:process.env.SystemRoot}});
  assert.equal(child.status,1);assert.equal(child.stdout,'');assert.match(child.stderr,/P8_SERVER_PENDING_DEMO_GUARD_DENIED/);
  const s=fs.readFileSync(matrix,'utf8');assert.ok(s.indexOf('requireServerPendingDemoScope(process.env)')<s.indexOf("sdk('firebase-admin/app')"));unchanged();
});
test('closed54 source loader handles exact pending request JSON and history dependencies without external packages and refuses laundering',()=>{
  for(const name of ['pending','submission','reconciliation','detail','history','timestamps'])assert.equal(typeof source[name],'function');
  assert.ok(source.loadedPaths.includes('linked-field/linked-field-form-catalog.json'));
  for(const mutate of [b=>{b.files['linked-field/linked-field-form-catalog.json']='{}';},b=>{b.files['linked-field/linked-field-pending-transaction.js']+='\n';},
    b=>{b.manifest.files.pop();},b=>{b.files['extra.js']='require("firebase-admin")';},b=>{b.manifest.scope='unreviewed';}]){
    const b=copy(bundle);mutate(b);assert.throws(()=>loadServerPendingRuntimeTransport(b,b.manifest),/^Error: P8_SERVER_PENDING_RUNTIME_SOURCE_DENIED$/);
  }
  const old=JSON.parse(fs.readFileSync(base+'pal-p8-reconciliation-sdk-r02/offline.stdout'));
  assert.throws(()=>loadServerPendingRuntimeTransport(old,old.manifest),/^Error: P8_SERVER_PENDING_RUNTIME_SOURCE_DENIED$/);
});
test('actual current-source pending transport guards all three routes and body getters before backend construction under injected models',async()=>{
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  let touches=0;const trap=new Proxy({},{get(){touches++;throw Error('PRIVATE');}});
  const routes=source.pending({onCall:(_caps,fn)=>fn,HttpsError,db:trap,authApi:trap,Timestamp:class{},FieldValue:class{},now:()=>1000,
    readActivationMode:()=> 'disabled',serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'});
  assert.deepEqual(Object.keys(routes),['prepareLinkedFieldPendingV1','getLinkedFieldPendingV1','listLinkedFieldPendingV1']);
  for(const fn of Object.values(routes)){
    await assert.rejects(fn({}),e=>e.code==='unauthenticated');const request={auth:{uid:'synthetic'}};
    Object.defineProperty(request,'data',{enumerable:true,get(){touches++;throw Error('PRIVATE');}});
    await assert.rejects(fn(request),e=>e.code==='failed-precondition');
  }assert.equal(touches,0);
});
test('enabled pending factory loaded from exact54 saved bundle composes existing modeled transaction and timestamp ports without SDK resolution',async()=>{
  const h=pendingFixture(),body=h.body(),r=source.pending(h.options),auth=h.auth('auth-1');
  const call=(name,data)=>r[name]({auth,data}),select={projectId:body.projectId,formType:body.formType,pendingId:h.id('auth-1',body.idempotencyKey)};
  assert.deepEqual(await call('prepareLinkedFieldPendingV1',body),{status:'pending-created'});
  const saved=await call('getLinkedFieldPendingV1',select);assert.deepEqual(saved.pending.request,body);assert.equal(saved.pending.actorUid,'auth-1');
  assert.equal((await call('listLinkedFieldPendingV1',{projectId:body.projectId,formType:body.formType,after:null})).items.length,1);
  const rows=copy([...h.f.docs]);assert.deepEqual(await call('prepareLinkedFieldPendingV1',body),{status:'already-pending'});assert.deepEqual([...h.f.docs],rows);
});
function ownership(){
  const f=serverPendingPaginationFixture('pending-'+'b'.repeat(32),source),planned=new Map(),docs=new Map(copy([...f.seed])),removed=[];
  for(const p of f.groups.flat()){planned.set(p,{expected:p});docs.set(p,{expected:p,createdAt:{seconds:1000,nanoseconds:123456000}});}
  const readAll=async paths=>paths.map(p=>{const value=copy(docs.get(p));return {exists:docs.has(p),data:()=>copy(value)};});
  const options={fixture:f,planned,readAll,remove:async p=>{removed.push(p);docs.delete(p);},readTimestamp:t=>t,earliestSeconds:999,latestSeconds:1001};
  return {f,docs,planned,removed,options};
}
test('pagination recipe owns exactly54 paths with21 distinct canonical pending pairs and one submission trio; any altered group blocks cleanup',async()=>{
  const m=ownership();assert.equal(m.f.requests.length,21);assert.equal(m.f.manifest.length,54);assert.equal(new Set(m.f.manifest).size,54);
  assert.equal(new Set(m.f.requests.map(b=>b.idempotencyKey)).size,21);assert.ok(m.f.requests.every(b=>b.formType==='harness-checklist'));
  validateServerPendingRows({...m.options,rows:await m.options.readAll(m.f.manifest)});
  await cleanupServerPendingFixture(m.options);assert.equal(m.docs.size,0);assert.equal(m.removed.length,54);
  for(const index of [0,10,20]){const n=ownership();n.docs.delete(n.f.groups[index][1]);await assert.rejects(cleanupServerPendingFixture(n.options));assert.equal(n.removed.length,0);}
});
test('new matrix and bounded runner pin all current source evidence plus ownership helpers and preserve fixed liveness gates',()=>{
  const s=fs.readFileSync(matrix,'utf8'),r=fs.readFileSync(runner,'utf8');
  for(const file of ['PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_SOURCE_MANIFEST.json',matrix,'tests/security-emulator/server-pending-source-loader.mjs',
    'tests/security-emulator/server-pending-runtime-fixture.mjs','tests/security-emulator/reconciliation-runtime-fixture.mjs',
    'tests/security-emulator/connected-submission-fixture.mjs','tests/rules-affected-keys-fixture-ownership.mjs'])assert.ok(r.includes(hash(fs.readFileSync(file))),file);
  for(const token of ['391319','d20648f48f8c58d3c0eff56f1ca8cec99735195fb128e4075faaff5f1f2d917c','180000 2097152','90000 2097152',
    'Require-OnlyOwnedJavaListeners $service','Require-DirectJavaStoppedListeners $ownedPid $internalPort','Remove-OwnedRulesAffectedKeysRunLock $lock',
    'PROCESS_DESCENDANT_REMAINS','SERVICE_EARLY_EXIT','Get-ReconciliationObservedProcessDefinition','PAL_APPROVED_SERVER_PENDING_RUNTIME','Count -ne 54'])assert.ok(r.includes(token),token);
  for(const token of ['SIMULATED_LOST_ACK','assert.equal(allWrites,45)','assert.equal(first.items.length,20)','assert.equal(second.items.length,1)',
    'targetIndex=ids.indexOf(f.pendingId)','CURRENT_AUTH_PASS','validateServerPendingRows','cleanupServerPendingFixture','await db.terminate()','await deleteApp(app)'])assert.ok(s.includes(token),token);
  assert.doesNotMatch(s,/recursiveDelete|listDocuments|fetch\(|https?:\/\/|signInWith|setCustomUserClaims/);
  assert.doesNotMatch(r,/Remove-Item|Stop-Process|taskkill|Invoke-WebRequest|firebase\.exe|pnpm |npm /);
  assert.equal(hash(fs.readFileSync('tools/package8-reconciliation-r02-run.ps1')),'5e4eae28895a7830325eea33eb8700e76cc7240f80bb59faa7e4ddb48e70c126');unchanged();
});
test('new supervisor process environment SDK-provenance and shutdown bodies are byte-derived from qualified launcher with only explicit scope substitutions',()=>{
  const old=fs.readFileSync('tools/package8-reconciliation-r02-run.ps1','utf8').replaceAll('\r\n','\n'),now=fs.readFileSync(runner,'utf8').replaceAll('\r\n','\n');
  const rename=s=>s.replaceAll('ApprovedReconciliationRun','ApprovedServerPendingRun').replaceAll('PAL_RECONCILIATION_SUPERVISOR_PID','PAL_SERVER_PENDING_SUPERVISOR_PID')
    .replaceAll('package8-reconciliation-r02-run.ps1','package8-server-pending-run.ps1').replaceAll('pal-p8-reconciliation-runtime-r02','pal-p8-server-pending-runtime-r01')
    .replaceAll('pal-p8-reconciliation-supervisor-r02','pal-p8-server-pending-supervisor-r01').replaceAll('P8_RECONCILIATION_RUNTIME_','P8_SERVER_PENDING_RUNTIME_')
    .replaceAll('PAL_APPROVED_RECONCILIATION_RUNTIME','PAL_APPROVED_SERVER_PENDING_RUNTIME').replaceAll('Require-Reconciliation','Require-ServerPending')
    .replaceAll('Get-ReconciliationEvidence','Get-ServerPendingEvidence').replaceAll('package8-reconciliation.emulator.test.mjs','package8-server-pending.emulator.test.mjs');
  assert.equal(now.slice(0,now.indexOf('function Require-ServerPendingSources')),rename(old.slice(0,old.indexOf('function Require-ReconciliationSources'))));
  assert.equal(now.slice(now.indexOf('function Require-ServerPendingSdkFile'),now.indexOf('function Get-ServerPendingEvidence')),
    rename(old.slice(old.indexOf('function Require-ReconciliationSdkFile'),old.indexOf('function Get-ReconciliationEvidence'))));
  const marker='\ntry{\n  # Import reviewed';assert.equal(now.slice(now.indexOf(marker)),rename(old.slice(old.indexOf(marker))));
  unchanged();
});
test('new launcher parses and refuses missing approval or unsupervised worker without creating root or starting SDK or Java',()=>{
  unchanged();const command="$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+runner+"'),[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSER_PASS'";
  let r=invoke(['-NoProfile','-Command',command]);assert.equal(r.status,0);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'PARSER_PASS');
  for(const flags of [[],['-ApprovedServerPendingRun','-Worker','-Executor','CONTROL_ROOM']]){
    r=invoke(['-NoProfile','-File',runner,...flags]);assert.equal(r.status,1);assert.equal(r.stderr,'');
    assert.match(r.stdout,/^P8_SERVER_PENDING_RUNTIME_STOP\|(SPECIFIC_APPROVAL_REQUIRED|SUPERVISOR_REQUIRED)\r?\n$/);
  }unchanged();
});
test('real fixed classifier requires all14 ordered markers one exact TAP test zero failures zero stderr and zero exit; prefixes never pass',()=>{
  const s=fs.readFileSync(runner,'utf8').replaceAll('\r\n','\n'),body=s.slice(s.indexOf('function Get-ServerPendingEvidence'),s.indexOf('\ntry{\n  # Import reviewed'));
  const markers=['GUARD_PASS','SEEDED','EARLY_GUARDS_PASS','ABSENCE_PASS','ATOMIC_PREPARE_PASS','FRESH_CONFIRM_PASS','HISTORY_PASS','PAGINATION_PASS','OWNER_DENIAL_PASS','CORRUPT_DENIAL_PASS','CURRENT_AUTH_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'];
  const lines=markers.map(v=>'# P8_SERVER_PENDING_RUNTIME_'+v),tap='\nok 1 - server pending rediscovery confirms one committed inspection and preserves exact private ownership\n# tests 1\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0',valid=lines.join('\n')+tap;
  const enc=s=>Buffer.from(s,'utf16le').toString('base64');
  const command=body+"\n$valid=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('"+enc(valid)+"'));"+
    "if(-not(Get-ServerPendingEvidence $valid '' 0).Pass){exit 2};if(-not(Get-ServerPendingEvidence ($valid.Replace(\"`n\",\"`r`n\")) '' 0).Pass){exit 3};"+
    "$rows=$valid.Split([char]10);$tap=(@($rows|Select-Object -Skip 14)-join \"`n\");for($i=0;$i -lt 14;$i++){$prefix=(@($rows|Select-Object -First $i)-join \"`n\");if((Get-ServerPendingEvidence ($prefix+\"`n\"+$tap) '' 0).Pass){exit 4}};"+
    "foreach($bad in @($valid.Replace('PAGINATION_PASS','UNKNOWN'),$valid.Replace('# pass 1','# pass 0'),$valid.Replace('# skipped 0','# skipped 1'),($valid+\"`n# tests 1\"),($valid+\"`nnot ok 2 - extra\"),($valid+\"`n\"+$rows[0]),$valid.Replace('ok 1 - server pending','ok 1 - changed'))){if((Get-ServerPendingEvidence $bad '' 0).Pass){exit 4}};"+
    "if((Get-ServerPendingEvidence $valid '' 1).Pass){exit 5};if((Get-ServerPendingEvidence $valid 'PRIVATE' 0).Pass){exit 6};'CLASSIFIER_PASS'";
  const r=invoke(['-NoProfile','-Command',command]);assert.equal(r.status,0,r.stdout+r.stderr);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'CLASSIFIER_PASS');unchanged();
});
test('consumed metadata-only preparation refuses root reuse without executing Java SDK or changing saved evidence',()=>{
  unchanged();const r=invoke(['-NoProfile','-File',runner,'-PreparationSelfTest','-Executor','CONTROL_ROOM'],45000);
  assert.equal(r.status,1,r.stdout+r.stderr);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'P8_SERVER_PENDING_RUNTIME_FAIL|PREFLIGHT|EVIDENCE_PRESERVED');unchanged();
});

test('consumed pending Firestore receipt pins all14 pass markers exact one-test counters and zero exits without rerunning services',()=>{
  assert.deepEqual(consumedHashes,['30ae29997a93dcade57920970f75cbb648adbdeb777da4f78eeb7af1cf3b678e','961be8b628c449345de5e3134e67615b1f2c78f51897952ede26ad0c3c70745b',
    'd88035c9fdd936f4bc222b67e397ea4d2767f4b9a17ccf8dc414e1a2ee4c6f8b','a2e97994bfca3a4196254207e893e6090ec59a2d66d5e8fdec39eeb56669360e']);
  const text=fs.readFileSync(base+consumedFiles[0],'utf8'),lines=text.trim().split(/\r?\n/);
  assert.deepEqual(lines.filter(l=>l.startsWith('# P8_SERVER_PENDING_RUNTIME_')).map(l=>l.slice('# P8_SERVER_PENDING_RUNTIME_'.length)),
    ['GUARD_PASS','SEEDED','EARLY_GUARDS_PASS','ABSENCE_PASS','ATOMIC_PREPARE_PASS','FRESH_CONFIRM_PASS','HISTORY_PASS','PAGINATION_PASS','OWNER_DENIAL_PASS','CORRUPT_DENIAL_PASS','CURRENT_AUTH_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS']);
  for(const counter of ['tests 1','pass 1','fail 0','cancelled 0','skipped 0','todo 0'])assert.equal(lines.filter(l=>l==='# '+counter).length,1);
  for(const root of fresh.slice(0,2)){const r=JSON.parse(fs.readFileSync(base+root+'/emulator.result.json'));assert.equal(r.state,'RETURNED');assert.equal(r.exitCode,0);assert.equal(r.stderrBytes,0);assert.equal(fs.statSync(base+root+'/emulator.stderr').size,0);}
  assert.equal(fs.readFileSync(base+'pal-p8-server-pending-supervisor-r01/emulator.stdout','utf8').trim(),'P8_SERVER_PENDING_RUNTIME_PASS|FIXTURE_CLEANUP_PASS|JAVA_STOPPED|EVIDENCE_PRESERVED');unchanged();
});
