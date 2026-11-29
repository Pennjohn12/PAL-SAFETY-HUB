import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const matrix=fileURLToPath(new URL('./security-emulator/package8-field-history-transactions.emulator.test.mjs',import.meta.url));
const worker=fileURLToPath(new URL('../tools/package8-field-read-direct-java-run.ps1',import.meta.url));
const supervisor=fileURLToPath(new URL('../tools/package8-field-read-direct-java-supervised-run.ps1',import.meta.url));
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const source=fs.readFileSync(matrix,'utf8'),code=fs.readFileSync(worker,'utf8'),parent=fs.readFileSync(supervisor,'utf8');
test('history matrix pins current nineteen-source composition, exact eighteen-path cleanup and no browser-rules credit',()=>{
  const pins=[...source.matchAll(/'([^']+\.(?:js|json))':'([0-9a-f]{64})'/g)];assert.equal(pins.length,19);
  for(const [,name,sha] of pins)assert.equal(createHash('sha256').update(fs.readFileSync(new URL('../functions/'+name,import.meta.url))).digest('hex'),sha);
  const gate=code.slice(code.indexOf('function Require-HistorySources {'),code.indexOf('function Test-HistoryEvidence('));
  assert.match(gate,/Require-SubmissionSources/);
  const files=[...gate.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) ([0-9]+) '([0-9a-f]{64})'/g)];assert.equal(files.length,4);
  for(const [,file,size,sha] of files){const b=fs.readFileSync(new URL('../'+file.replaceAll('\\','/'),import.meta.url));
    assert.equal(b.length,Number(size));assert.equal(createHash('sha256').update(b).digest('hex'),sha);}
  assert.match(parent,new RegExp('Require-OwnedFile \\$worker '+Buffer.byteLength(code)+" '"+createHash('sha256').update(code).digest('hex')+"'"));
  assert.match(source,/assert\.equal\(manifest\.length,18\)/);assert.match(source,/new Set\(manifest\)\.size,18/);
  assert.match(source,/for\(const p of owned\).*manifest\.includes\(p\).*db\.doc\(p\)\.delete\(\)/);
  assert.match(source,/readIncidentReviewerDecision:provider/);assert.match(source,/reviewerCalls,3/);
  assert.match(source,/attempts,2/);assert.match(source,/authReads-beforeAuth,2/);assert.match(source,/assert\.deepEqual\(await rows\(\),before\)/);
  assert.match(code,/if\(\$HistoryMatrix\)\{Require-HistorySources\}/);assert.match(code,/Test-HistoryEvidence \$text \$test.ExitCode/);
  assert.match(code,/pal-p8-field-history-direct-java-r01/);assert.match(parent,/pal-p8-field-history-supervisor-r01/);
  assert.match(code,/Require-DirectJavaStoppedListeners \$ownedPid \$internalPort/);
  assert.doesNotMatch(source,/rules-unit-testing|assertSucceeds|recursiveDelete|listDocuments|collectionGroup|fetch\(|https?:\/\//);
});
test('wrong host/project denies before SDK or application initialization',()=>{
  for(const [host,project] of [['127.0.0.1:8095','pal-safety-hub-staging'],['localhost:8095','demo-pal-package8-field-read-transactions']]){
    const result=spawnSync(process.execPath,[matrix],{encoding:'utf8',timeout:10000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR,FIRESTORE_EMULATOR_HOST:host,GCLOUD_PROJECT:project}});
    assert.notEqual(result.status,0);assert.match(result.stderr,/P8_FIELD_HISTORY_DEMO_GUARD_DENIED/);
  }
  assert.ok(source.indexOf('P8_FIELD_HISTORY_DEMO_GUARD_DENIED')<source.indexOf("sdk('firebase-admin/app')"));
});
test('actual history classifier rejects counter shrinkage, missing/duplicate/order/foreign markers, nonzero and skipped evidence',()=>{
  const script=`$t=$null;$e=$null;$tree=[Management.Automation.Language.Parser]::ParseFile('${worker.replaceAll("'","''")}',[ref]$t,[ref]$e);if($e.Count){exit 1};
  $f=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-HistoryEvidence'},$false));if($f.Count -ne 1){exit 2};. ([scriptblock]::Create($f[0].Extent.Text));
  $name='linked field history enforces reporter privacy, explicit reviewer decisions and fresh canonical reads';
  $a='# P8_FIELD_HISTORY_MATRIX_PASS';$b='# P8_FIELD_HISTORY_FIXTURE_CLEANUP_PASS';
  $text=@($a,$b,('ok 1 - '+$name),'# tests 1','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0') -join "\n";
  if(-not(Test-HistoryEvidence $text 0)){exit 3};if(-not(Test-HistoryEvidence ($text.Replace("\n","\r\n")) 0)){exit 4};
  foreach($bad in @($text.Replace('# tests 1','# tests 0'),$text.Replace('# pass 1','# pass 0'),$text.Replace('# skipped 0','# skipped 1'),
    $text.Replace($a,''),$text.Replace($b,''),$text.Replace($a,($a+"\n"+$a)),$text.Replace($a,'# TEMP').Replace($b,$a).Replace('# TEMP',$b),
    ($text+"\n# P8_FIELD_SUBMISSION_MATRIX_PASS"),($text+"\n# P8_FIELD_HISTORY_EXTRA"),($text+"\n# tests 1"),($text+"\nnot ok 2 - failed"))){if(Test-HistoryEvidence $bad 0){exit 5}};
  if(Test-HistoryEvidence $text 1){exit 6};Write-Output 'HISTORY_TAP_MODEL_PASS'`;
  const result=spawnSync(pwsh,['-NoProfile','-Command',script],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(result.status,0,result.stdout+result.stderr);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'HISTORY_TAP_MODEL_PASS');
});
test('new history profile supervised metadata-only preflight qualifies without runtime roots, Java or SDK initialization',t=>{
  const roots=['C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-history-direct-java-r01','C:/Users/JVPAN/AppData/Local/Temp/pal-p8-field-history-supervisor-r01'];
  if(roots.some(root=>fs.existsSync(root))){t.skip('Consumed runtime profile preserved; do not relaunch or clean evidence.');return;}
  for(const root of roots)assert.equal(fs.existsSync(root),false);
  const result=spawnSync(pwsh,['-NoProfile','-File',supervisor,'-SupervisorSelfTest','-HistoryMatrix','-Executor','CONTROL_ROOM'],
    {encoding:'utf8',timeout:45000,windowsHide:true});
  assert.equal(result.status,0,result.stdout+result.stderr);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'P8_FIELD_SUPERVISOR_SELFTEST_PASS|EVIDENCE_PRESERVED');
  for(const root of roots)assert.equal(fs.existsSync(root),false);
});
test('conflicting profiles, missing executor and unsupervised worker cannot start the history run',()=>{
  for(const [file,args,expected] of [
    [supervisor,['-ApprovedDemoRun','-HistoryMatrix','-SubmissionMatrix','-Executor','CONTROL_ROOM'],'P8_FIELD_SUPERVISOR_STOP|SPECIFIC_APPROVAL_REQUIRED'],
    [supervisor,['-ApprovedDemoRun','-HistoryMatrix'],'P8_FIELD_SUPERVISOR_STOP|SPECIFIC_APPROVAL_REQUIRED'],
    [worker,['-ApprovedDemoRun','-HistoryMatrix','-Executor','CONTROL_ROOM'],'P8_FIELD_DIRECT_STOP|SUPERVISOR_REQUIRED']]){
    const result=spawnSync(pwsh,['-NoProfile','-File',file,...args],{encoding:'utf8',timeout:10000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR}});
    assert.equal(result.status,1);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),expected);
  }
});
