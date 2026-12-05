// Source/cleanup/classifier/refusal evidence ONLY. No SDK/emulator invocation.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {validateConnectedSubmissionRows} from './security-emulator/connected-submission-fixture.mjs';
const repo=new URL('../',import.meta.url),read=p=>fs.readFileSync(new URL(p,repo),'utf8');
const runner=fileURLToPath(new URL('tools/package8-submission-callable-run.ps1',repo));
const matrix=fileURLToPath(new URL('tests/security-emulator/package8-submission-callable.emulator.test.mjs',repo));
const code=read('tools/package8-submission-callable-run.ps1'),source=fs.readFileSync(matrix,'utf8');
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const hash=b=>createHash('sha256').update(b).digest('hex');
const roots=['C:/Users/JVPAN/AppData/Local/Temp/pal-p8-submission-callable-r01','C:/Users/JVPAN/AppData/Local/Temp/pal-p8-submission-callable-supervisor-r01'];
const evidenceSnapshot=()=>roots.map(root=>!fs.existsSync(root)?null:Object.fromEntries(
  ['emulator.stdout','emulator.stderr','emulator.result.json'].map(name=>[name,hash(fs.readFileSync(root+'/'+name))])));
function fixture(){
  const seed=new Map(Array.from({length:9},(_,i)=>['users/synthetic-'+i,{value:i}]));
  const groups=[0,1].map(i=>['submission','operation','audit'].map(k=>k+'/synthetic-'+i));
  const planned=new Map(groups.flat().map(p=>[p,{synthetic:p}])),manifest=[...seed.keys(),...groups.flat()];
  const values=new Map([...seed,...[...planned].map(([p,v])=>[p,{...v,createdAt:{seconds:100,nanoseconds:123000}}])]);
  const options=()=>({manifest,seed,planned,groups,rows:manifest.map(p=>({exists:values.has(p),data:()=>values.get(p)})),
    readTimestamp:t=>t,earliestSeconds:99,latestSeconds:101});
  return {values,planned,seed,groups,manifest,options};
}
test('cleanup validates all fifteen exact expected rows and atomic timestamp trios before permitting removals',()=>{
  const f=fixture();assert.doesNotThrow(()=>validateConnectedSubmissionRows(f.options()));
  for(const mutate of [
    g=>g.values.set(g.manifest[0],{value:'changed'}),
    g=>g.values.set(g.groups[0][0],{synthetic:'unknown'}),
    g=>g.values.get(g.groups[0][0]).extra='unowned',
    g=>g.values.get(g.groups[0][0]).createdAt.seconds=102,
    g=>g.values.get(g.groups[0][0]).createdAt.nanoseconds=-1,
    g=>g.values.get(g.groups[0][0]).createdAt.nanoseconds=123001,
    g=>g.values.delete(g.groups[0][0]),
    g=>g.planned.delete(g.groups[0][0]),
    g=>g.manifest[0]=g.manifest[1]
  ]){const g=fixture();mutate(g);let removed=0;
    assert.throws(()=>{validateConnectedSubmissionRows(g.options());removed++;});assert.equal(removed,0);}
  const empty=fixture();empty.values.clear();assert.doesNotThrow(()=>validateConnectedSubmissionRows(empty.options()));
  const rolledBack=fixture();for(const p of rolledBack.groups[0])rolledBack.values.delete(p);
  assert.doesNotThrow(()=>validateConnectedSubmissionRows(rolledBack.options()));
});
test('consumed connected runtime supervisor remains blocked on changed source while preserving its historical safety contract',()=>{
  const pins=[...code.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) ([0-9]+) '([0-9a-f]{64})'/g)];
  assert.equal(pins.length,5);
  const stale=[];
  for(const [,name,size,sha] of pins){const b=fs.readFileSync(new URL(name.replaceAll('\\','/'),repo));if(b.length!==Number(size)||hash(b)!==sha)stale.push(name);}
  assert.deepEqual(stale,['PAL_CONTROL\\PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json']);
  for(const [,name,size,sha] of code.matchAll(/Import-ReviewedDefinitions \(Join-Path \$repo '([^']+)'\) ([0-9]+) '([0-9a-f]{64})'/g)){
    const b=fs.readFileSync(new URL(name.replaceAll('\\','/'),repo));assert.equal(b.length,Number(size));assert.equal(hash(b),sha);}
  const manifest=JSON.parse(read('PAL_CONTROL/PACKAGE_8_10_HISTORY_CATALOG_SOURCE_MANIFEST.json'));
  assert.equal(manifest.files.length,45);assert.equal(manifest.canonicalFiles,27);
  for(const row of manifest.files)if(row.source!=='generated-candidate-entry')assert.equal(hash(fs.readFileSync(new URL(row.source,repo))),row.sourceSha256);
  assert.match(code,/180000 2097152/);assert.match(code,/90000 2097152/);
  for(const token of ['Require-OnlyOwnedJavaListeners $service','Require-DirectJavaStoppedListeners $ownedPid $internalPort',
    'New-RulesAffectedKeysRunLock $control $parent','if($Worker){Require-ExactWorkspaceAcl $outerRoot}else{Require-Absent $outerRoot}',
    "'PAL_APPROVED_SUBMISSION_CALLABLE'='CONTROL_ROOM_ONE_RUN'","$manifest.files.Count -ne 44 -or $manifest.canonicalFiles -ne 26"])
    assert.ok(code.includes(token),token);
  assert.ok(source.indexOf('P8_SUBMISSION_CALLABLE_GUARD_DENIED')<source.indexOf("sdk('firebase-admin/app')"));
  assert.ok(source.indexOf('validateConnectedSubmissionRows({manifest')<source.indexOf('await db.doc(manifest[i]).delete()'));
  for(const token of ['began=true','await db.terminate()','await deleteApp(app)','await absent()',"tokensValidAfterTime=new Date(999000)",
    'createLinkedFieldSubmissionCallableCandidate(options)','createLinkedFieldHistoryCatalogCallableCandidate'])assert.ok(source.includes(token),token);
  assert.doesNotMatch(source,/collectionGroup|recursiveDelete|listDocuments|fetch\(|https?:\/\//);
  assert.doesNotMatch(code,/npm |pnpm |firebase\.exe|Remove-Item|Invoke-WebRequest|Download|taskkill|Stop-Process|history-catalog-r03/);
  const historical=read('tools/package8-history-catalog-run.ps1');
  assert.ok(historical.includes('7b9bafd1a660100ec2454e0e45d4dc6e5f9464eab5fa4d74443b4bc23a5a1d1b'));
});
test('missing marker wrong project or nonexact emulator host refuses before SDK resolution',()=>{
  const before=evidenceSnapshot();
  for(const patch of [{},{FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',GCLOUD_PROJECT:'pal-safety-hub-staging'},
    {FIRESTORE_EMULATOR_HOST:'localhost:8095',GCLOUD_PROJECT:'demo-pal-package8-field-read-transactions',
      GOOGLE_CLOUD_PROJECT:'demo-pal-package8-field-read-transactions',PAL_APPROVED_SUBMISSION_CALLABLE:'CONTROL_ROOM_ONE_RUN'}]){
    const r=spawnSync(process.execPath,[matrix],{encoding:'utf8',timeout:10000,windowsHide:true,env:{SystemRoot:process.env.SystemRoot,...patch}});
    assert.notEqual(r.status,0);assert.match(r.stderr,/P8_SUBMISSION_CALLABLE_GUARD_DENIED/);
  }
  assert.deepEqual(evidenceSnapshot(),before);
});
test('actual supervisor parser classifier and no-approval guard require complete exact evidence without execution',()=>{
  const before=evidenceSnapshot();
  assert.equal(hash(fs.readFileSync(pwsh)),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const script=`$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile('${runner.replaceAll("'","''")}',[ref]$t,[ref]$e);if($e.Count){exit 1};
  $f=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-SubmissionCallableEvidence'},$false));if($f.Count -ne 1){exit 2};. ([scriptblock]::Create($f[0].Extent.Text));
  $m=@('GUARD_PASS','SEEDED','EARLY_GUARDS_PASS','INVALID_DENIALS_PASS','FINAL_PASS','INCIDENT_PASS','CATALOG_PASS','REVOKED_SESSION_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS')|ForEach-Object{'# P8_SUBMISSION_CALLABLE_'+$_};
  $tail=@('ok 1 - connected submission callable persists final and incident receipts and reads authorized history','# tests 1','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0');
  $text=(@($m)+$tail)-join "\n";if(-not(Get-SubmissionCallableEvidence $text '' 0).Pass){exit 3};
  foreach($bad in @($text.Replace($m[4],''),$text.Replace($m[5],$m[4]),($text+"\n"+$m[0]),$text.Replace('# tests 1','# tests 0'),
    $text.Replace('# skipped 0','# skipped 1'),($text+"\nnot ok 2 - failure"),($text+"\n# P8_SUBMISSION_CALLABLE_EXTRA"),$text.Replace('connected submission','wrong submission'))){
    if((Get-SubmissionCallableEvidence $bad '' 0).Pass){exit 4}}
  if((Get-SubmissionCallableEvidence $text '' 1).Pass){exit 5};
  if((Get-SubmissionCallableEvidence $text '# P8_SUBMISSION_CALLABLE_PRIVATE' 0).Phase -cne 'EVIDENCE_INVALID'){exit 6};
  foreach($label in @('UNAUTHENTICATED','FAILED_PRECONDITION','PERMISSION_DENIED','ASSERTION','OTHER')){
    $v=Get-SubmissionCallableEvidence ($m[0]+"\n# P8_SUBMISSION_PRIMARY_FAILURE="+$label) '' 1;
    if($v.Pass -or $v.Primary -cne $label){exit 7}}
  foreach($extra in @('# P8_SUBMISSION_PRIMARY_FAILURE=private token',"# P8_SUBMISSION_PRIMARY_FAILURE=OTHER\n# P8_SUBMISSION_PRIMARY_FAILURE=OTHER")){
    if((Get-SubmissionCallableEvidence ($text+"\n"+$extra) '' 1).Phase -cne 'EVIDENCE_INVALID'){exit 8}}
  'SUBMISSION_CLASSIFIER_AND_PARSE_PASS'`;
  const r=spawnSync(pwsh,['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(r.status,0,r.stderr);assert.equal(r.stdout.trim(),'SUBMISSION_CLASSIFIER_AND_PARSE_PASS');
  const refused=spawnSync(pwsh,['-NoProfile','-NonInteractive','-File',runner],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(refused.status,1);assert.equal(refused.stderr,'');assert.equal(refused.stdout.trim(),'P8_SUBMISSION_CALLABLE_STOP|SPECIFIC_APPROVAL_REQUIRED');
  assert.deepEqual(evidenceSnapshot(),before);
});
