// Dependency-free source/model/AST checks only. No real SDK or Java evaluation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {installFirestoreLoopbackConnectGuard} from '../tools/package8-firestore-loopback-connect-guard.mjs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {pendingFixture,ModelTimestamp,ModelFieldValue} from './helpers/linked-field-pending-fixture.mjs';
import {loadServerPendingRuntimeTransport} from './security-emulator/submission-activation-source-loader.mjs';
import {reconciliationRuntimeFixture,validateReconciliationRows,cleanupReconciliationFixture} from './security-emulator/reconciliation-runtime-fixture.mjs';
const hash=b=>createHash('sha256').update(b).digest('hex'),copy=structuredClone;
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-server-pending-sdk-r02';
const manifest=JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_ACTIVATION_SOURCE_MANIFEST.json'));
const bundle=JSON.parse(fs.readFileSync(root+'/offline.stdout')),source=loadServerPendingRuntimeTransport(bundle,manifest);
const matrix='tests/security-emulator/package8-submission-activation.emulator.test.mjs',runner='tools/package8-submission-activation-run.ps1';
const expected=['GUARD_PASS','SEEDED','ACTIVATION_WITHDRAW_PASS','ACTIVATION_RETRY_PASS','COMMIT_PASS','ACTIVATION_REPLAY_PASS','CONFIRM_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'];
test('consumed activation SDK receipt binds current source exact disabled output zero errors and no retry credit',()=>{
  const pins={'offline.stdout':'8c91e383dae43eb6f289ef40af2a3f9dd6f4cdd4ef8d1ca748543253ad4afad5',
    'offline.result.json':'d7a179e8155f6c5f1b97921dabe1669355b6ce4e4f5c5fb8f68e6ad121a089b6',
    'node.stdout':'8c9c0ef051793bba8501f1951236319e368e86a579e583838a2d0bdc12858a17',
    'node.result.json':'d20648f48f8c58d3c0eff56f1ca8cec99735195fb128e4075faaff5f1f2d917c'};
  for(const [name,pin]of Object.entries(pins))assert.equal(hash(fs.readFileSync(root+'/'+name)),pin);
  for(const phase of ['offline','node']){const r=JSON.parse(fs.readFileSync(root+'/'+phase+'.result.json'));assert.equal(r.state,'RETURNED');assert.equal(r.exitCode,0);assert.equal(r.stderrBytes,0);assert.equal(fs.statSync(root+'/'+phase+'.stderr').size,0);}
  assert.deepEqual(bundle.manifest,manifest);assert.equal(manifest.files.length,54);assert.equal(manifest.callableNames.length,17);
  assert.equal(fs.readFileSync(root+'/node.stdout','utf8').trim(),'P8_SERVER_PENDING_SDK_PASS|SEVENTEEN_DISABLED_EXPORTS|NO_REQUEST_ATTEMPTS|APP_DISPOSED');
  assert.notEqual(hash(fs.readFileSync(root.replace('r02','r01')+'/offline.stdout')),pins['offline.stdout']);
});
test('new activation source loader binds exact qualified successor and refuses historical or changed bytes',()=>{
  assert.ok(source.loadedPaths.includes('linked-field/linked-field-submission-session.js'));
  assert.throws(()=>loadServerPendingRuntimeTransport(JSON.parse(fs.readFileSync(root.replace('r02','r01')+'/offline.stdout')),manifest));
  const changed=copy(bundle);changed.files['linked-field/linked-field-submission-session.js']+='\n';
  assert.throws(()=>loadServerPendingRuntimeTransport(changed,manifest));
});
test('actual prepared activation callback composes existing model ports and all18 owned cleanup without SDK evaluation',async()=>{
  const h=pendingFixture();h.f.docs.clear();const events=[];let disposed=0,terminated=0;
  const snap=p=>({exists:h.f.docs.has(p),data:()=>{
    const row=copy(h.f.docs.get(p));if(row?.createdAt)row.createdAt=new ModelTimestamp(row.createdAt.seconds,row.createdAt.nanoseconds);return row;
  }});
  const db={doc:p=>({path:p,delete:async()=>h.f.docs.delete(p)}),collection:h.options.db.collection,
    getAll:async(...refs)=>refs.map(ref=>snap(ref.path)),terminate:async()=>terminated++,
    batch:()=>{const rows=[];return{create:(ref,row)=>rows.push([ref.path,copy(row)]),commit:async()=>{for(const [p,row]of rows){assert.equal(h.f.docs.has(p),false);h.f.docs.set(p,row);}}};},
    runTransaction:async(callback,settings)=>{for(let i=0;i<3;i++)try{return await h.options.db.runTransaction(callback,settings);}catch(e){if(e.code!==10||i===2)throw e;}}};
  const ports={
    'firebase-admin/app':{initializeApp:()=>({synthetic:true}),deleteApp:async()=>disposed++},
    'firebase-admin/firestore':{getFirestore:()=>db,Timestamp:ModelTimestamp,FieldValue:ModelFieldValue},
    'firebase-functions/v2/https':{HttpsError:h.options.HttpsError,onCall:(_caps,fn)=>Object.assign(fn,{run:fn})}
  };
  const s=fs.readFileSync(matrix,'utf8'),start=s.indexOf('async()=>{'),end=s.lastIndexOf('\n});');assert.ok(start>0&&end>start);
  const c={assert,source,fs,path,net:{Socket:{prototype:{connect(){throw Error('MODEL_MUST_NOT_CONNECT');}}}},installFirestoreLoopbackConnectGuard,sha:hash,createRequire:root=>Object.assign(spec=>{assert.ok(Object.hasOwn(ports,spec));return ports[spec];},{resolve:createRequire(root).resolve}),PENDING_DEMO_PROJECT:'demo-pal-package8-field-read-transactions',
    reconciliationRuntimeFixture,validateReconciliationRows,cleanupReconciliationFixture,randomBytes:()=>Buffer.alloc(16,1),structuredClone,Date:{now:()=>100000},mark:v=>events.push(v)};
  // The callback's synthetic Timestamp/receipt prototypes must share its realm.
  const fn=new Function(...Object.keys(c),'return ('+s.slice(start,end+2)+');')(...Object.values(c));await fn();
  assert.deepEqual(events,expected.slice(1));assert.equal(h.f.docs.size,0);assert.equal(disposed,1);assert.equal(terminated,1);
});
test('activation matrix parses UNLINKED and supervisor AST only; exact pins fixed18 recipe and fresh bounds',()=>{
  new vm.SourceTextModule(fs.readFileSync(matrix,'utf8'));
  const s=fs.readFileSync(runner,'utf8');
  for(const file of [matrix,'tests/security-emulator/submission-activation-source-loader.mjs','PAL_CONTROL/PACKAGE_8_10_SERVER_PENDING_ACTIVATION_SOURCE_MANIFEST.json'])assert.ok(s.includes(hash(fs.readFileSync(file))),file);
  for(const token of ['180000 2097152','90000 2097152','Require-Absent $root','Require-OnlyOwnedJavaListeners $service','Require-DirectJavaStoppedListeners $ownedPid $internalPort'])assert.ok(s.includes(token));
  assert.ok(s.includes(expected.slice(0,7).map(v=>"'"+v+"'").join(',')));
  assert.ok(fs.readFileSync(matrix,'utf8').indexOf('requireServerPendingDemoScope(process.env)')<fs.readFileSync(matrix,'utf8').indexOf("sdk('firebase-admin/app')"));
  const program="$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+runner+"'),[ref]$t,[ref]$e);if($e.Count){throw 'PARSE'};'AST_ONLY_PASS'";
  const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
  assert.equal(hash(fs.readFileSync(pwsh)),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  assert.equal(execFileSync(pwsh,['-NoProfile','-Command',program],{encoding:'utf8',timeout:10000}).trim(),'AST_ONLY_PASS');
  for(const p of ['pal-p8-submission-activation-runtime-r02','pal-p8-submission-activation-supervisor-r02'])assert.equal(fs.existsSync('C:/Users/JVPAN/AppData/Local/Temp/'+p),true);
  assert.ok(s.indexOf('R02_APPROVAL_CONSUMED')<s.indexOf("$stage='HELPERS'"));
});
test('fixed activation evidence classifier refuses missing cleanup duplicate stages or a stale suite title',()=>{
  const s=fs.readFileSync(runner,'utf8'),a=s.indexOf('function Get-ServerPendingEvidence('),b=s.indexOf('\ntry{',a);
  assert.ok(a>=0&&b>a);const title='ok 1 - submission activation aborts staged writes and preserves exact committed receipts';
  const good=[...expected.map(v=>'# P8_SERVER_PENDING_RUNTIME_'+v),title,...['tests 1','suites 0','pass 1','fail 0','cancelled 0','skipped 0','todo 0'].map(v=>'# '+v)].join('\n');
  const cases=[good,good.replace('# P8_SERVER_PENDING_RUNTIME_FIXTURE_CLEANUP_PASS\n',''),good+'\n# P8_SERVER_PENDING_RUNTIME_CLOSED_PASS',good.replace(title,'ok 1 - old suite'),good.replace('# fail 0','# fail 1'),good+'\n# (node:1) MetadataLookupWarning: PRIVATE',good+'\n# UNKNOWN_PROVIDER_TEXT'];
  const encoded=Buffer.from(JSON.stringify(cases)).toString('base64');
  const program=s.slice(a,b)+"\n$rows=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encoded+"'))|ConvertFrom-Json;$values=@($rows|ForEach-Object{(Get-ServerPendingEvidence $_ '' 0).Pass});$values|ConvertTo-Json -Compress";
  const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
  assert.deepEqual(JSON.parse(execFileSync(pwsh,['-NoProfile','-Command',program],{encoding:'utf8',timeout:10000})),[true,false,false,false,false,false,false]);
});
test('consumed Firestore receipt retains functional pass and cleanup but metadata warning fails strict acceptance',()=>{
  const worker='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-submission-activation-runtime-r01',outer='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-submission-activation-supervisor-r01';
  const bytes=fs.readFileSync(worker+'/emulator.stdout');assert.equal(bytes.length,985);assert.equal(hash(bytes),'a641e60874a2bc21c09626d017135793a77256785717c73724b4af216a2bd781');
  for(const p of [worker,outer]){const result=JSON.parse(fs.readFileSync(p+'/emulator.result.json'));assert.equal(result.state,'RETURNED');assert.equal(result.exitCode,0);assert.equal(result.stderrBytes,0);}
  const text=bytes.toString();assert.deepEqual(text.split(/\r?\n/).filter(l=>l.startsWith('# P8_SERVER_PENDING_RUNTIME_')).map(l=>l.slice(28)),expected);
  assert.match(text,/MetadataLookupWarning/);assert.match(text,/# pass 1/);assert.match(text,/# fail 0/);
  const source=fs.readFileSync(runner,'utf8'),a=source.indexOf('function Get-ServerPendingEvidence('),b=source.indexOf('\ntry{',a);
  const encoded=bytes.toString('base64'),program=source.slice(a,b)+"\n$text=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encoded+"'));(Get-ServerPendingEvidence $text '' 0).Pass";
  const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
  assert.equal(execFileSync(pwsh,['-NoProfile','-Command',program],{encoding:'utf8',timeout:10000}).trim(),'False');
});
test('saved r02 clean matrix transcript validates offline with exact zero-suite counter and no warning allowance',()=>{
  const base='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-submission-activation-runtime-r02';
  const bytes=fs.readFileSync(base+'/emulator.stdout');assert.equal(bytes.length,789);assert.equal(hash(bytes),'4a11dbe2f47ef11fabbbd844a54c52a863842257757390ccb72edbb1b702bfb9');
  const result=JSON.parse(fs.readFileSync(base+'/emulator.result.json'));assert.equal(result.state,'RETURNED');assert.equal(result.exitCode,0);assert.equal(result.stderrBytes,0);
  const s=fs.readFileSync(runner,'utf8'),a=s.indexOf('function Get-ServerPendingEvidence('),b=s.indexOf('\ntry{',a),text=bytes.toString().replaceAll('\r\n','\n');
  assert.doesNotMatch(text,/MetadataLookupWarning|ETIMEDOUT|ENOTFOUND/);
  const cases=[text,text.replace('# suites 0','# suites 1'),text.replace('# suites 0\n',''),text.replace('# suites 0','# suites 0\n# suites 0'),text+'\n# (node:1) MetadataLookupWarning: X'];
  const encoded=Buffer.from(JSON.stringify(cases)).toString('base64'),program=s.slice(a,b)+"\n$rows=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"+encoded+"'))|ConvertFrom-Json;@($rows|ForEach-Object{(Get-ServerPendingEvidence $_ '' 0).Pass})|ConvertTo-Json -Compress";
  const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
  assert.deepEqual(JSON.parse(execFileSync(pwsh,['-NoProfile','-Command',program],{encoding:'utf8',timeout:10000})),[true,false,false,false,false]);
});
test('consumed r02 launcher is explicitly stopped before helper or process activity',()=>{
  const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
  assert.throws(()=>execFileSync(pwsh,['-NoProfile','-File',runner,'-ApprovedServerPendingRun','-Executor','CONTROL_ROOM'],{encoding:'utf8',timeout:10000}),
    e=>e.status===1&&e.stderr===''&&e.stdout.trim()==='P8_SERVER_PENDING_RUNTIME_STOP|R02_APPROVAL_CONSUMED');
});
