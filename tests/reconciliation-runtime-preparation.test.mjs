// New source/ownership/classifier/preflight checks ONLY; no SDK/Java execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {requireReconciliationDemoScope,reconciliationRuntimeFixture,cleanupReconciliationFixture,
  RECONCILIATION_DEMO_HOST,RECONCILIATION_DEMO_PROJECT} from './security-emulator/reconciliation-runtime-fixture.mjs';
import {loadReconciliationRuntimeTransport} from './security-emulator/reconciliation-source-loader.mjs';
const runner='tools/package8-reconciliation-run.ps1',matrix='tests/security-emulator/package8-reconciliation.emulator.test.mjs';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-runtime-r01',outer='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-supervisor-r01';
const hash=b=>createHash('sha256').update(b).digest('hex'),copy=structuredClone;
const raw=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reconciliation-sdk-r02/offline.stdout');
assert.equal(hash(raw),'f0bee356e796172808f089b93d5bb969392062813f8d53f616780944c3e05dab');
const bundle=JSON.parse(raw),manifest=JSON.parse(fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json'));
const source=loadReconciliationRuntimeTransport(bundle,manifest);
const owner='reconcile-'+'a'.repeat(32),modelEnv={GCLOUD_PROJECT:RECONCILIATION_DEMO_PROJECT,GOOGLE_CLOUD_PROJECT:RECONCILIATION_DEMO_PROJECT,
  FIRESTORE_EMULATOR_HOST:RECONCILIATION_DEMO_HOST,PAL_APPROVED_RECONCILIATION_RUNTIME:'CONTROL_ROOM_ONE_RUN'};
test('new runtime guard denies live or ambiguous targets and credentials before any external SDK resolution',()=>{
  requireReconciliationDemoScope(modelEnv);
  for(const env of [{},{...modelEnv,GCLOUD_PROJECT:'pal-safety-hub-staging'},{...modelEnv,FIRESTORE_EMULATOR_HOST:'localhost:8095'},
    {...modelEnv,GOOGLE_APPLICATION_CREDENTIALS:'PRIVATE'},{...modelEnv,NODE_OPTIONS:'PRIVATE'}])
    assert.throws(()=>requireReconciliationDemoScope(env),/^Error: P8_RECONCILIATION_DEMO_GUARD_DENIED$/);
  const child=spawnSync(process.execPath,[matrix],{encoding:'utf8',timeout:10000,windowsHide:true,env:{SystemRoot:process.env.SystemRoot}});
  assert.equal(child.status,1);assert.equal(child.stdout,'');assert.match(child.stderr,/P8_RECONCILIATION_DEMO_GUARD_DENIED/);
  const s=fs.readFileSync(matrix,'utf8');assert.ok(s.indexOf('requireReconciliationDemoScope(process.env)')<s.indexOf("sdk('firebase-admin/app')"));
});
test('exact51-file source loader handles required JSON without packages and refuses source or manifest laundering',()=>{
  assert.equal(typeof source.submission,'function');assert.equal(typeof source.reconciliation,'function');assert.equal(typeof source.draft,'function');
  assert.ok(source.loadedPaths.includes('linked-field/linked-field-form-catalog.json'));assert.equal(manifest.callableNames.length,14);
  for(const mutate of [b=>{b.files['linked-field/linked-field-form-catalog.json']='{}';},b=>{b.files['linked-field/linked-field-reconciliation-callable-candidate.js']+='\n';},
    b=>{b.manifest.files.pop();},b=>{b.files['linked-field/extra.js']='require("firebase-admin")';}]){
    const b=copy(bundle);mutate(b);assert.throws(()=>loadReconciliationRuntimeTransport(b,manifest),/^Error: P8_RECONCILIATION_RUNTIME_SOURCE_DENIED$/);
  }
  const changed=copy(bundle);changed.manifest.scope='PRIVATE changed';
  assert.throws(()=>loadReconciliationRuntimeTransport(changed,changed.manifest),/^Error: P8_RECONCILIATION_RUNTIME_SOURCE_DENIED$/);
});
function ownershipModel(){
  const f=reconciliationRuntimeFixture(owner,source),planned=new Map(f.groups.flat().map(p=>[p,{syntheticExpected:p}]));
  const values=new Map([...f.seed,...[...planned].map(([p,row])=>[p,{...row,createdAt:{seconds:100,nanoseconds:7}}])]);
  const snapshot=paths=>paths.map(p=>({exists:values.has(p),data:()=>values.get(p)}));let batches=0,removes=0;
  const args={fixture:f,planned,readTimestamp:t=>t,earliestSeconds:99,latestSeconds:101,readAll:async paths=>{batches++;assert.deepEqual(paths,f.manifest);return snapshot(paths);},
    remove:async p=>{assert.equal(batches,1);assert.ok(f.manifest.includes(p));removes++;values.delete(p);}};
  return {f,planned,values,args,counts:()=>({batches,removes})};
}
test('fixed18-path recipe and reuse of exact trio validation allow cleanup only after all reads and matching planned content',async()=>{
  const m=ownershipModel();assert.equal(m.f.seed.size,9);assert.equal(m.f.groups.length,3);assert.equal(m.f.manifest.length,18);
  assert.equal(new Set(m.f.manifest).size,18);assert.equal(m.f.requests[1].formType,'incident-report');
  assert.throws(()=>reconciliationRuntimeFixture('unowned',source));
  await cleanupReconciliationFixture(m.args);assert.deepEqual(m.counts(),{batches:2,removes:18});assert.equal(m.values.size,0);
});
test('changed seed extra content partial trios timestamp mismatch and unplanned paths all refuse before ANY modeled deletion',async()=>{
  for(const change of [m=>m.values.set(m.f.manifest[0],{foreign:true}),m=>{m.values.get(m.f.groups[2][2]).extra=true;},
    m=>m.values.delete(m.f.groups[2][1]),m=>{m.values.get(m.f.groups[2][2]).createdAt.nanoseconds++;},
    m=>m.planned.set('projects/unowned/fieldForms/extra',{foreign:true})]){
    const m=ownershipModel();change(m);await assert.rejects(cleanupReconciliationFixture(m.args));assert.equal(m.counts().removes,0);
  }
  const m=ownershipModel();m.values.delete(m.f.manifest[0]);await cleanupReconciliationFixture(m.args);assert.equal(m.counts().removes,17);
});
test('future matrix pins actual qualified source and includes read-only confirmation draft/corruption/fresh-auth controls with fixed owned cleanup',()=>{
  const s=fs.readFileSync(matrix,'utf8'),r=fs.readFileSync(runner,'utf8');
  for(const token of ['FINAL_CONFIRM_PASS','ABSENT_DENIAL_PASS','INCIDENT_CONFIRM_PASS','DRAFT_DENIAL_PASS','CORRUPT_DENIAL_PASS',
    'FRESH_AUTH_PASS','SIMULATED_LOST_ACK','source.draft(','validateReconciliationRows','cleanupReconciliationFixture',
    'assert.equal(writes,9)','assert.deepEqual(await snapshot(f.groups[0]),before)','await db.terminate()','await deleteApp(app)'])assert.ok(s.includes(token),token);
  for(const token of ['PAL_APPROVED_RECONCILIATION_RUNTIME','CONTROL_ROOM_ONE_RUN','180000 2097152','90000 2097152',
    'Require-OnlyOwnedJavaListeners $service','Require-DirectJavaStoppedListeners $ownedPid $internalPort','Remove-OwnedRulesAffectedKeysRunLock $lock'])assert.ok(r.includes(token),token);
  for(const file of ['PAL_CONTROL/PACKAGE_8_10_RECONCILIATION_PATCHED_SOURCE_MANIFEST.json',matrix,
    'tests/security-emulator/reconciliation-source-loader.mjs','tests/security-emulator/reconciliation-runtime-fixture.mjs','tests/security-emulator/connected-submission-fixture.mjs'])
    if(![matrix,'tests/security-emulator/reconciliation-runtime-fixture.mjs'].includes(file))assert.ok(r.includes(hash(fs.readFileSync(file))),file);
  // Consumed r01 retains its approved pins, not the unqualified correction.
  for(const pin of ['f5e9b7bb8acc9f5e73d0337b9387a0dcdec534cb64798abd87ef58b04ab6bb0f',
    '355d29e1f14d9b0923566480f16dd779a0b19d45c2e32cdfcbbecc2f9e8b3336'])assert.ok(r.includes(pin));
  assert.ok(!r.includes(hash(fs.readFileSync(matrix))));
  assert.doesNotMatch(s,/recursiveDelete|listDocuments|fetch\(|https?:\/\/|signInWith|setCustomUserClaims/);
  assert.doesNotMatch(r,/script-policy-3139c79|Remove-Item|Stop-Process|taskkill|Invoke-WebRequest|firebase\.exe|pnpm |npm /);
  assert.ok(r.includes('pal-p8-sdk-audit-patch-probe-r01'));assert.ok(r.includes('373010'));assert.ok(r.includes('51c7fe706443d36a449a8c098f757368bd09d4bda3f04affc483260e0757855c'));
});
test('runtime parser and approval/supervisor refusals create no root or lock and never start SDK or Java',()=>{
  assert.equal(hash(fs.readFileSync(pwsh)),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  assert.equal(fs.existsSync(root)&&fs.existsSync(outer),true); // consumed evidence preserved
  const command="$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+runner+"'),[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSER_PASS'";
  const p=spawnSync(pwsh,['-NoProfile','-Command',command],{encoding:'utf8',windowsHide:true,timeout:10000});assert.equal(p.status,0);assert.equal(p.stderr,'');assert.equal(p.stdout.trim(),'PARSER_PASS');
  for(const flags of [[],['-ApprovedReconciliationRun','-Worker','-Executor','CONTROL_ROOM']]){
    const r=spawnSync(pwsh,['-NoProfile','-File',runner,...flags],{encoding:'utf8',windowsHide:true,timeout:10000,env:{SystemRoot:process.env.SystemRoot}});
    assert.equal(r.status,1);assert.equal(r.stderr,'');assert.match(r.stdout,/^P8_RECONCILIATION_RUNTIME_STOP\|(SPECIFIC_APPROVAL_REQUIRED|SUPERVISOR_REQUIRED)\r?\n$/);
  }assert.equal(fs.existsSync(root)&&fs.existsSync(outer),true);
});
test('strict real classifier accepts only13 ordered markers exact one-test TAP counters and zero exit',()=>{
  const s=fs.readFileSync(runner,'utf8'),body=s.slice(s.indexOf('function Get-ReconciliationEvidence'),s.indexOf('\ntry{\n  # Import reviewed'));
  const markers=['GUARD_PASS','SEEDED','EARLY_GUARDS_PASS','ABSENT_DENIAL_PASS','FINAL_CONFIRM_PASS','CONFLICTS_PASS','INCIDENT_CONFIRM_PASS','DRAFT_DENIAL_PASS','CORRUPT_DENIAL_PASS','FRESH_AUTH_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'];
  const text=markers.map(v=>'# P8_RECONCILIATION_RUNTIME_'+v).join('\n')+'\nok 1 - reconciliation confirms existing exact receipts without repair or resubmission\n# tests 1\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0';
  const enc=s=>Buffer.from(s,'utf16le').toString('base64');
  const command=body+"\n$valid=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('"+enc(text)+"'));"+
    "if(-not(Get-ReconciliationEvidence $valid '' 0).Pass){exit 2};if(-not(Get-ReconciliationEvidence ($valid.Replace(\"`n\",\"`r`n\")) '' 0).Pass){exit 3};"+
    "foreach($bad in @($valid.Replace('FINAL_CONFIRM_PASS','PRIVATE'),$valid.Replace('# pass 1','# pass 0'),$valid.Replace('# skipped 0','# skipped 1'),($valid+\"`n# tests 1\"),($valid+\"`nnot ok 2 - extra\"),($valid+\"`n# P8_RECONCILIATION_RUNTIME_CLOSED_PASS\"),$valid.Replace('ok 1 - reconciliation','ok 1 - wrong'))){if((Get-ReconciliationEvidence $bad '' 0).Pass){exit 4}};"+
    "if((Get-ReconciliationEvidence $valid '' 1).Pass){exit 5};if((Get-ReconciliationEvidence $valid '# P8_RECONCILIATION_RUNTIME_PRIVATE' 0).Pass){exit 6};'CLASSIFIER_PASS'";
  const r=spawnSync(pwsh,['-NoProfile','-Command',command],{encoding:'utf8',windowsHide:true,timeout:10000});assert.equal(r.status,0,r.stdout+r.stderr);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'CLASSIFIER_PASS');
});
test('metadata-only preflight refuses corrected unqualified inputs and preserves consumed evidence without SDK or Java',()=>{
  assert.equal(fs.existsSync(root)&&fs.existsSync(outer),true);
  const paths=[root+'/emulator.stdout',root+'/emulator.result.json',outer+'/emulator.stdout',outer+'/emulator.result.json'];
  const before=paths.map(p=>hash(fs.readFileSync(p)));
  const r=spawnSync(pwsh,['-NoProfile','-File',runner,'-PreparationSelfTest','-Executor','CONTROL_ROOM'],{
    encoding:'utf8',windowsHide:true,timeout:45000,env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR}});
  assert.equal(r.status,1,r.stdout+r.stderr);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'P8_RECONCILIATION_RUNTIME_FAIL|PREFLIGHT|EVIDENCE_PRESERVED');
  assert.deepEqual(paths.map(p=>hash(fs.readFileSync(p))),before);
  assert.equal(fs.existsSync(root)&&fs.existsSync(outer),true);
});
test('SDK-scoped hardlink provenance model retains exact path hash length owner and trusted-DACL gates, never symbolic or archive exceptions',()=>{
  const command="$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) '"+runner+"'),[ref]$t,[ref]$e);if($e.Count){exit 2};"+
    "$defs=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Require-ReconciliationSdkFile'},$false));if($defs.Count -ne 1){exit 3};. ([scriptblock]::Create($defs[0].Extent.Text));"+
    "$sdk='C:\\sdk-fixed';$currentSid='SYNTHETIC_OWNER';$path=$sdk+'\\file.json';$script:item=[pscustomobject]@{PSIsContainer=$false;LinkType=$null;FullName=$path;Length=10};$script:owner=$currentSid;$script:hash='fixed-hash';$script:acl=$true;"+
    "function Get-Item{param([string]$LiteralPath,[switch]$Force,[string]$ErrorAction);return $script:item};function Get-OwnerSid{param($path);return $script:owner};function Hash-Of{param($path);return $script:hash};function Require-TrustedAcl{param($label,$path);if($label -cne 'WORKSPACE' -or -not $script:acl){throw 'MODEL_ACL_DENIED'}};"+
    "Require-ReconciliationSdkFile $path 10 'fixed-hash';$script:item.LinkType='HardLink';Require-ReconciliationSdkFile $path 10 'fixed-hash';"+
    "function MustDeny([scriptblock]$f){$denied=$false;try{& $f}catch{$denied=$true};if(-not $denied){throw 'MODEL_ACCEPTED_UNSAFE'}};"+
    "foreach($kind in @('SymbolicLink','Junction','UNKNOWN')){$script:item.LinkType=$kind;MustDeny {Require-ReconciliationSdkFile $path 10 'fixed-hash'}};$script:item.LinkType='HardLink';"+
    "MustDeny {Require-ReconciliationSdkFile 'C:\\unowned\\file.json' 10 'fixed-hash'};MustDeny {Require-ReconciliationSdkFile ($sdk+'\\..\\file.json') 10 'fixed-hash'};"+
    "$script:owner='UNTRUSTED';MustDeny {Require-ReconciliationSdkFile $path 10 'fixed-hash'};$script:owner=$currentSid;"+
    "$script:hash='changed';MustDeny {Require-ReconciliationSdkFile $path 10 'fixed-hash'};$script:hash='fixed-hash';"+
    "$script:item.Length=11;MustDeny {Require-ReconciliationSdkFile $path 10 'fixed-hash'};$script:item.Length=10;"+
    "$script:acl=$false;MustDeny {Require-ReconciliationSdkFile $path 10 'fixed-hash'};$script:acl=$true;"+
    "$script:item.FullName='C:\\different\\file.json';MustDeny {Require-ReconciliationSdkFile $path 10 'fixed-hash'};'SDK_FILE_MODEL_PASS'";
  const r=spawnSync(pwsh,['-NoProfile','-Command',command],{encoding:'utf8',windowsHide:true,timeout:10000});assert.equal(r.status,0,r.stdout+r.stderr);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),'SDK_FILE_MODEL_PASS');
});
