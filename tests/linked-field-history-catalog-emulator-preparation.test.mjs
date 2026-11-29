import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const runner=fileURLToPath(new URL('../tools/package8-history-catalog-run.ps1',import.meta.url));
const matrix=fileURLToPath(new URL('./security-emulator/package8-history-catalog.emulator.test.mjs',import.meta.url));
const code=fs.readFileSync(runner,'utf8'),source=fs.readFileSync(matrix,'utf8');
const sha=b=>createHash('sha256').update(b).digest('hex');
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const roots=['C:/Users/JVPAN/AppData/Local/Temp/pal-p8-history-catalog-r03','C:/Users/JVPAN/AppData/Local/Temp/pal-p8-history-catalog-supervisor-r03'];
test('consumed catalog r03 remains source-blocked after the successor closure while preserving its exact historical safety contract',()=>{
  const gate=code.slice(code.indexOf('function Require-CatalogSources'),code.indexOf('function Get-CatalogEvidence'));
  const pins=[...gate.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) ([0-9]+) '([0-9a-f]{64})'/g)];assert.equal(pins.length,5);
  const stale=[];
  for(const [,name,size,hash] of pins){const b=fs.readFileSync(new URL('../'+name.replaceAll('\\','/'),import.meta.url));if(b.length!==Number(size)||sha(b)!==hash)stale.push(name);}
  // This is an intentional REFUSAL expectation, not permission to refresh or
  // execute the consumed emulator run. Its other four inputs stay untouched.
  assert.deepEqual(stale,['PAL_CONTROL\\PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json']);
  for(const [,name,size,hash] of code.matchAll(/Import-ReviewedDefinitions \(Join-Path \$repo '([^']+)'\) ([0-9]+) '([0-9a-f]{64})'/g)){
    const b=fs.readFileSync(new URL('../'+name.replaceAll('\\','/'),import.meta.url));assert.equal(b.length,Number(size));assert.equal(sha(b),hash);
  }
  const m=JSON.parse(fs.readFileSync(new URL('../PAL_CONTROL/PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json',import.meta.url)));
  for(const row of m.files)if(row.source!=='generated-candidate-entry')assert.equal(sha(fs.readFileSync(new URL('../'+row.source,import.meta.url))),row.sourceSha256);
  assert.match(source,/assert\.equal\(manifest\.length,93\)/);assert.match(source,/new Set\(manifest\)\.size,93/);
  assert.ok(source.indexOf('assert.deepEqual(rows[i].data(),expected.get(manifest[i]))')<source.indexOf('await db.doc(manifest[i]).delete()'));
  assert.match(source,/every\(r=>!r.exists\).*began=true/);assert.match(source,/db\.terminate\(\)/);assert.match(source,/await deleteApp\(app\)/);
  assert.match(source,/expected\.set\(ref.path,value\);tx\.create/);assert.match(source,/SDK_GUARDS_PASS/);
  assert.doesNotMatch(source,/collectionGroup|recursiveDelete|listDocuments|fetch\(|https?:\/\//);
  assert.match(code,/180000 2097152/);assert.match(code,/90000 2097152/);assert.match(code,/Require-OnlyOwnedJavaListeners \$service/);
  assert.match(code,/Require-DirectJavaStoppedListeners \$ownedPid \$internalPort/);assert.match(code,/if\(\$Worker\)\{Require-ExactWorkspaceAcl \$outerRoot\}else\{Require-Absent \$outerRoot\}/);
  assert.doesNotMatch(code,/npm |pnpm |firebase\.exe|Remove-Item|Invoke-WebRequest|Download|taskkill|Stop-Process/);
});
test('wrong project host or missing one-run marker denies before any SDK load',()=>{
  for(const env of [{FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',GCLOUD_PROJECT:'pal-safety-hub-staging'},
    {FIRESTORE_EMULATOR_HOST:'localhost:8095',GCLOUD_PROJECT:'demo-pal-package8-field-read-transactions'},{}]){
    const result=spawnSync(process.execPath,[matrix],{encoding:'utf8',timeout:10000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR,...env}});
    assert.notEqual(result.status,0);assert.match(result.stderr,/P8_CATALOG_DEMO_GUARD_DENIED/);
  }
  assert.ok(source.indexOf('P8_CATALOG_DEMO_GUARD_DENIED')<source.indexOf("sdk('firebase-admin/app')"));
});
test('actual PowerShell classifier requires exact full ordered markers TAP name counters exit and no foreign evidence',()=>{
  const script=`$t=$null;$e=$null;$tree=[Management.Automation.Language.Parser]::ParseFile('${runner.replaceAll("'","''")}',[ref]$t,[ref]$e);if($e.Count){exit 1};
  $f=@($tree.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-CatalogEvidence'},$false));if($f.Count -ne 1){exit 2};. ([scriptblock]::Create($f[0].Extent.Text));
  $markers=@('GUARD_PASS','SEEDED','SDK_GUARDS_PASS','MINE_PASS','COMPLETED_PASS','STREAMS_PASS','PAGINATION_PASS','REVIEW_PASS','REVOKED_SESSION_PASS','NEGATIVE_RECEIPT_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS')|ForEach-Object{'# P8_HISTORY_CATALOG_'+$_};
  $tail=@('ok 1 - bounded history catalog enforces actual SDK queries sessions grants and receipt privacy','# tests 1','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0');
  $text=(@($markers)+$tail)-join "\n";$v=Get-CatalogEvidence $text '' 0;if(-not $v.Pass -or $v.Phase -cne 'P8_HISTORY_CATALOG_CLOSED_PASS'){exit 3};
  if(-not(Get-CatalogEvidence ($text.Replace("\n","\r\n")) '' 0).Pass){exit 4};
  foreach($bad in @($text.Replace('# tests 1','# tests 0'),$text.Replace('# pass 1','# pass 0'),$text.Replace('# skipped 0','# skipped 1'),
    $text.Replace($markers[2],''),$text.Replace($markers[1],$markers[2]),($text+"\n"+$markers[0]),($text+"\n# P8_HISTORY_CATALOG_EXTRA"),
    ($text+"\n# tests 1"),($text+"\nnot ok 2 - failure"),$text.Replace('bounded history catalog','other catalog'))){if((Get-CatalogEvidence $bad '' 0).Pass){exit 5}};
  if((Get-CatalogEvidence $text '' 1).Pass){exit 6};if((Get-CatalogEvidence $text '# P8_HISTORY_CATALOG_PRIVATE' 0).Phase -cne 'EVIDENCE_INVALID'){exit 7};
  $partial=Get-CatalogEvidence $markers[0] '' 1;if($partial.Pass -or $partial.Phase -cne 'P8_HISTORY_CATALOG_GUARD_PASS'){exit 8};
  if((Get-CatalogEvidence 'sensitive arbitrary text' '' 1).Phase -cne 'NOT_OBSERVED'){exit 9};
  foreach($label in @('UNAUTHENTICATED','FAILED_PRECONDITION','PERMISSION_DENIED','ASSERTION','OTHER')){
    $v=Get-CatalogEvidence ($text+"\n# P8_CATALOG_PRIMARY_FAILURE="+$label) '' 0;if($v.Pass -or $v.Primary -cne $label){exit 10}
  };
  foreach($extra in @('# P8_CATALOG_PRIMARY_FAILURE=private token/path',"# P8_CATALOG_PRIMARY_FAILURE=OTHER\n# P8_CATALOG_PRIMARY_FAILURE=OTHER")){
    if((Get-CatalogEvidence ($text+"\n"+$extra) '' 1).Phase -cne 'EVIDENCE_INVALID'){exit 11}
  };
  $failed=(@($markers[0..4]) + @('# P8_CATALOG_PRIMARY_FAILURE=PERMISSION_DENIED','# P8_HISTORY_CATALOG_FIXTURE_CLEANUP_PASS'))-join "\n";
  $v=Get-CatalogEvidence $failed '' 1;if($v.Pass -or $v.Phase -cne 'EVIDENCE_INVALID' -or $v.Primary -cne 'PERMISSION_DENIED'){exit 12};
  if((Get-CatalogEvidence $failed '' 0).Pass){exit 13};Write-Output 'CATALOG_CLASSIFIER_MODEL_PASS'`;
  const result=spawnSync(pwsh,['-NoProfile','-Command',script],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(result.status,0,result.stdout+result.stderr);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'CATALOG_CLASSIFIER_MODEL_PASS');
});
test('metadata-only native preparation checks exact SDK source tools ACL and free ports without creating run roots',()=>{
  for(const root of roots)assert.equal(fs.existsSync(root),false,'Never reuse/clean a consumed profile');
  const result=spawnSync(pwsh,['-NoProfile','-File',runner,'-PreparationSelfTest','-Executor','CONTROL_ROOM'],{encoding:'utf8',timeout:45000,windowsHide:true});
  assert.equal(result.status,0,result.stdout+result.stderr);assert.equal(result.stderr,'');
  assert.equal(result.stdout.trim(),'P8_HISTORY_CATALOG_PREPARATION_PASS|NO_SDK_OR_JAVA_EXECUTION');
  for(const root of roots)assert.equal(fs.existsSync(root),false);
});
test('missing exact approval conflicting modes and standalone worker refuse without creating runtime roots',()=>{
  for(const [args,marker] of [[[],'SPECIFIC_APPROVAL_REQUIRED'],[['-ApprovedCatalogRun'],'SPECIFIC_APPROVAL_REQUIRED'],
    [['-ApprovedCatalogRun','-PreparationSelfTest','-Executor','CONTROL_ROOM'],'SPECIFIC_APPROVAL_REQUIRED'],
    [['-ApprovedCatalogRun','-Worker','-Executor','CONTROL_ROOM'],'SUPERVISOR_REQUIRED']]){
    const result=spawnSync(pwsh,['-NoProfile','-File',runner,...args],{encoding:'utf8',timeout:10000,windowsHide:true,
      env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR}});
    assert.equal(result.status,1,result.stderr);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'P8_HISTORY_CATALOG_STOP|'+marker);
  }
  for(const root of roots)assert.equal(fs.existsSync(root),false);
});
