import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const repo=fileURLToPath(new URL('..',import.meta.url));
const matrix=fileURLToPath(new URL('./security-emulator/package8-field-submission-transactions.emulator.test.mjs',import.meta.url));
const worker=fileURLToPath(new URL('../tools/package8-field-read-direct-java-run.ps1',import.meta.url));
const supervisor=fileURLToPath(new URL('../tools/package8-field-read-direct-java-supervised-run.ps1',import.meta.url));
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const source=fs.readFileSync(matrix,'utf8');

test('submission fixture pins all sixteen composition sources and actual completion policy with exact manifest/ownership and fault acceptance',()=>{
  const pins=[...source.matchAll(/'([^']+\.(?:js|json))':'([0-9a-f]{64})'/g)];assert.equal(pins.length,16);
  for(const [,name,sha] of pins)assert.equal(createHash('sha256').update(fs.readFileSync(new URL('../functions/'+name,import.meta.url))).digest('hex'),sha);
  assert.match(source,/assert\.equal\(manifest\.length,24\)/);
  assert.match(source,/new Set\(manifest\)\.size,24/);
  assert.match(source,/for\(const p of owned\).*manifest\.includes\(p\).*db\.doc\(p\)\.delete\(\)/);
  assert.match(source,/Promise\.allSettled/);assert.match(source,/Promise\.all\(\[tracked/);
  assert.match(source,/syntheticCollision:true/);assert.match(source,/attempts,2/);assert.match(source,/authReads-beforeReads,2/);
  assert.match(source,/createdAt instanceof Timestamp/);assert.match(source,/forged-approved/);assert.match(source,/memberUids:\[\]/);
  assert.match(source,/completed-with-defects/);assert.match(source,/needs-review/);assert.match(source,/draft\.status,'draft'/);
  assert.doesNotMatch(source,/synthetic-only-completion-v1|reviewInspection\s*[:=]/);
  assert.match(source,/attestation\.actorUid/);assert.match(source,/attestation_confirmed:'no'/);
  assert.match(source,/incident_description:' '/);assert.match(source,/timeSource:'submission.createdAt'/);
  assert.match(source,/create\(\{db:database,authApi,Timestamp,FieldValue\}\)/);
  assert.doesNotMatch(source,/recursiveDelete|listDocuments|collectionGroup|fetch\(|https?:\/\/|printenv|process\.env\.(?:HOME|GOOGLE_APPLICATION_CREDENTIALS)/);
  const code=fs.readFileSync(worker,'utf8');assert.match(code,/if\(\$SubmissionMatrix\)\{Require-SubmissionSources\}/);
  const gates=code.slice(code.indexOf('function Require-SubmissionSources {'),code.indexOf('function Test-SubmissionEvidence('));
  const files=[...gates.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) ([0-9]+) '([0-9a-f]{64})'/g)];
  assert.equal(files.length,17);assert.equal(new Set(files.map(m=>m[1])).size,17);
  for(const [,file,size,sha] of files){const bytes=fs.readFileSync(new URL('../'+file.replaceAll('\\','/'),import.meta.url));
    assert.equal(bytes.length,Number(size));assert.equal(createHash('sha256').update(bytes).digest('hex'),sha);}
  assert.match(code,/pal-p8-field-submission-direct-java-r02/);
  const parent=fs.readFileSync(supervisor,'utf8');assert.match(parent,/pal-p8-field-submission-supervisor-r02/);
  assert.match(parent,new RegExp('Require-OwnedFile \\$worker '+Buffer.byteLength(code)+" '"+createHash('sha256').update(code).digest('hex')+"'"));
  assert.match(code,/if\(\$SubmissionMatrix\)\{Test-SubmissionEvidence/);
  assert.match(code,/Require-DirectJavaStoppedListeners \$ownedPid \$internalPort/);
});

test('submission fixture refuses wrong host/project before SDK or application initialization',()=>{
  for(const [host,project] of [['127.0.0.1:8095','pal-safety-hub-staging'],['localhost:8095','demo-pal-package8-field-read-transactions'],['127.0.0.1:8080','demo-pal-package8-field-read-transactions']]){
    const result=spawnSync(process.execPath,[matrix],{cwd:repo,encoding:'utf8',timeout:10000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR,FIRESTORE_EMULATOR_HOST:host,GCLOUD_PROJECT:project}});
    assert.notEqual(result.status,0);assert.match(result.stderr,/P8_FIELD_SUBMISSION_DEMO_GUARD_DENIED/);
  }
  assert.ok(source.indexOf('P8_FIELD_SUBMISSION_DEMO_GUARD_DENIED')<source.indexOf("sdk('firebase-admin/app')"));
});

test('actual submission TAP acceptance denies skipped, malformed, duplicate, missing, unordered and nonzero evidence',()=>{
  const code=`$t=$null;$e=$null;$tree=[Management.Automation.Language.Parser]::ParseFile('${worker.replaceAll("'","''")}',[ref]$t,[ref]$e);if($e.Count){exit 1};
    $f=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-SubmissionEvidence'},$false));
    if($f.Count -ne 1){exit 2};. ([scriptblock]::Create($f[0].Extent.Text));
    $name='atomic linked field submission uses actual Firestore creates, contention, replay and rollback';
    $a='# P8_FIELD_SUBMISSION_MATRIX_PASS';$b='# P8_FIELD_SUBMISSION_FIXTURE_CLEANUP_PASS';
    $text=@($a,$b,('ok 1 - '+$name),'# tests 1','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0') -join "\n";
    if(-not (Test-SubmissionEvidence $text 0)){exit 3};if(-not(Test-SubmissionEvidence ($text.Replace("\n","\r\n")) 0)){exit 4};
    foreach($bad in @($text.Replace('# skipped 0','# skipped 1'),$text.Replace('# fail 0','# fail 1'),$text.Replace($a,''),
      $text.Replace($b,''),$text.Replace($a,($a+"\n"+$a)),$text.Replace($a,'# TEMP').Replace($b,$a).Replace('# TEMP',$b),
      ($text+"\n# P8_FIELD_SUBMISSION_EXTRA private token"),($text+"\n# tests 1"),($text+"\nnot ok 2 - failure"),$text.Replace($name,'wrong name'))){
      if(Test-SubmissionEvidence $bad 0){exit 5}
    };if(Test-SubmissionEvidence $text 1){exit 6};Write-Output 'SUBMISSION_TAP_MODEL_PASS'`;
  const child=spawnSync(pwsh,['-NoProfile','-Command',code],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');assert.equal(child.stdout.trim(),'SUBMISSION_TAP_MODEL_PASS');
});

test('submission profile supervised metadata preflight passes without Java, SDK import, matrix or runtime workspace',t=>{
  const roots=['C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-submission-direct-java-r02','C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-submission-supervisor-r02'];
  if(roots.some(root=>fs.existsSync(root))){t.skip('Consumed runtime profile preserved; no repeat launch or cleanup. Fresh profile requires separate preparation.');return;}
  for(const root of roots)assert.equal(fs.existsSync(root),false);
  const child=spawnSync(pwsh,['-NoProfile','-File',supervisor,'-SupervisorSelfTest','-SubmissionMatrix','-Executor','CONTROL_ROOM'],
    {encoding:'utf8',timeout:45000,windowsHide:true});
  assert.equal(child.status,0,child.stdout+child.stderr);assert.equal(child.stderr,'');
  assert.equal(child.stdout.trim(),'P8_FIELD_SUPERVISOR_SELFTEST_PASS|EVIDENCE_PRESERVED');
  for(const root of roots)assert.equal(fs.existsSync(root),false);
});

test('submission profile still requires exact run mode, executor and supervised parent',()=>{
  const env={SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR};
  for(const [file,args,expected] of [
    [supervisor,['-SubmissionMatrix','-Executor','CONTROL_ROOM'],'P8_FIELD_SUPERVISOR_STOP|SPECIFIC_APPROVAL_REQUIRED'],
    [supervisor,['-ApprovedDemoRun','-SubmissionMatrix'],'P8_FIELD_SUPERVISOR_STOP|SPECIFIC_APPROVAL_REQUIRED'],
    [worker,['-ApprovedDemoRun','-SubmissionMatrix','-Executor','CONTROL_ROOM'],'P8_FIELD_DIRECT_STOP|SUPERVISOR_REQUIRED']]){
    const result=spawnSync(pwsh,['-NoProfile','-File',file,...args],{env,encoding:'utf8',timeout:10000,windowsHide:true});
    assert.equal(result.status,1);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),expected);
  }
});
