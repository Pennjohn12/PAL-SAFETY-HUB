// Dependency-free models, source guards and native parser/refusal ONLY.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {validateReviewerStatusRows} from './security-emulator/reviewer-status-runtime-fixture.mjs';
const repo=new URL('../',import.meta.url),read=p=>fs.readFileSync(new URL(p,repo));
const sha=b=>createHash('sha256').update(b).digest('hex');
const runner=fileURLToPath(new URL('tools/package8-reviewer-status-runtime-run.ps1',repo));
const matrix=fileURLToPath(new URL('tests/security-emulator/package8-reviewer-status-runtime.emulator.test.mjs',repo));
const code=fs.readFileSync(runner,'utf8'),source=fs.readFileSync(matrix,'utf8');
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const roots=['C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reviewer-status-runtime-r01','C:/Users/JVPAN/AppData/Local/Temp/pal-p8-reviewer-status-runtime-supervisor-r01'];
const evidenceSnapshot=()=>roots.map(root=>Object.fromEntries(['emulator.stdout','emulator.stderr','emulator.result.json']
  .map(name=>[name,sha(fs.readFileSync(root+'/'+name))])));
function fixture(){
  const submissionSeed=new Map(Array.from({length:9},(_,i)=>['users/synthetic-'+i,{value:i}]));
  const seed=new Map([...submissionSeed,['users/synthetic-admin',{value:'admin'}]]);
  const groups=[0,1].map(i=>['submission','operation','audit'].map(k=>k+'/synthetic-'+i));
  const reviewerPaths=['incidentReviewerGrants/grant','incidentReviewerOperations/grant','incidentReviewerAudits/grant',
    'incidentReviewerOperations/revoke','incidentReviewerAudits/revoke'];
  const lookupPaths=[1,2,3].map(i=>'incidentReviewerAudits/lookup_'+i.toString(16).padStart(64,'0'));
  const planned=new Map([...groups.flat(),...reviewerPaths,...lookupPaths].map(p=>[p,{synthetic:p}]));
  const values=new Map([...seed,...[...planned].map(([p,v])=>[p,{...v,[p===reviewerPaths[0]?'updatedAt':'createdAt']:{seconds:100,nanoseconds:123000}}])]);
  const manifest=()=>[...seed.keys(),...groups.flat(),...reviewerPaths,...lookupPaths];
  const options=()=>({seed,submissionSeed,groups,reviewerPaths,lookupPaths,planned,
    rows:manifest().map(p=>({ref:{path:p},exists:values.has(p),data:()=>values.get(p)})),readTimestamp:t=>t,earliestSeconds:99,latestSeconds:101});
  return {seed,submissionSeed,groups,reviewerPaths,lookupPaths,planned,values,options,manifest};
}
test('reviewer cleanup requires complete24-path content and mutation pairs before the first removal',()=>{
  const f=fixture();assert.deepEqual(validateReviewerStatusRows(f.options()),f.manifest());
  for(const mutate of [
    g=>g.values.set('users/synthetic-admin',{value:'foreign'}),
    g=>g.values.get(g.reviewerPaths[0]).extra='foreign',
    g=>g.values.get(g.lookupPaths[0]).createdAt.seconds=102,
    g=>g.values.get(g.reviewerPaths[0]).updatedAt.nanoseconds++,
    g=>g.values.delete(g.reviewerPaths[1]),g=>g.values.delete(g.reviewerPaths[4]),
    g=>g.planned.delete(g.lookupPaths[0]),g=>g.lookupPaths.push(g.lookupPaths[0]),
    g=>g.lookupPaths[0]='incidentReviewerAudits/not-owned',
    g=>g.planned.set('foreign/path',{value:'unowned'}),
    g=>g.values.delete(g.groups[0][0]),g=>g.submissionSeed.set('users/synthetic-0',{value:'wrong'})
  ]){const g=fixture();mutate(g);let deletes=0;
    assert.throws(()=>{validateReviewerStatusRows(g.options());deletes++;});assert.equal(deletes,0);}
  const mismatched=fixture(),o=mismatched.options();o.rows[0].ref.path='foreign/path';assert.throws(()=>validateReviewerStatusRows(o));
  const empty=fixture();empty.values.clear();assert.doesNotThrow(()=>validateReviewerStatusRows(empty.options()));
  const grantOnly=fixture();for(const p of grantOnly.reviewerPaths.slice(3))grantOnly.values.delete(p);
  assert.doesNotThrow(()=>validateReviewerStatusRows(grantOnly.options()));
});
test('reviewer runtime pins47-file source and all local helpers while preserving consumed executables',()=>{
  const pins=[...code.matchAll(/Require-OwnedFile \(Join-Path \$repo '([^']+)'\) ([0-9]+) '([0-9a-f]{64})'/g)];assert.equal(pins.length,6);
  for(const [,p,n,h] of pins){const b=read(p.replaceAll('\\','/'));assert.equal(b.length,Number(n),p);assert.equal(sha(b),h,p);}
  const m=JSON.parse(read('PAL_CONTROL/PACKAGE_8_10_REVIEWER_STATUS_SOURCE_MANIFEST.json'));assert.equal(m.files.length,47);assert.equal(m.canonicalFiles,29);assert.equal(m.callableNames.length,11);
  for(const row of m.files)if(row.source!=='generated-candidate-entry')assert.equal(sha(read(row.source)),row.sourceSha256);
  for(const [,p,n,h] of code.matchAll(/Import-ReviewedDefinitions \(Join-Path \$repo '([^']+)'\) ([0-9]+) '([0-9a-f]{64})'/g)){
    const b=read(p.replaceAll('\\','/'));assert.equal(b.length,Number(n),p);assert.equal(sha(b),h,p);}
  assert.equal(sha(read('tools/package8-submission-callable-run.ps1')),'f1e6631104614543c60afd7710dc4a4c8df2d57e6543764420d769800042654b');
  assert.equal(sha(read('tools/package8-reviewer-status-sdk-run.ps1')),'d8f7ccb59555a58e77bbf86c7626648b22a7400edfbca0c155a8a97c19fb976d');
  for(const token of ['180000 2097152','90000 2097152','Require-OnlyOwnedJavaListeners $service','Require-DirectJavaStoppedListeners $ownedPid $internalPort',
    'New-RulesAffectedKeysRunLock $control $parent','if($Worker){Require-ExactWorkspaceAcl $outerRoot}else{Require-Absent $outerRoot}',
    '$manifest.files.Count -ne 47 -or $manifest.canonicalFiles -ne 29'])assert.ok(code.includes(token),token);
  assert.ok(source.indexOf('P8_REVIEWER_STATUS_RUNTIME_GUARD_DENIED')<source.indexOf("sdk('firebase-admin/app')"));
  assert.ok(source.indexOf('validateReviewerStatusRows({seed')<source.indexOf('await db.doc(manifest[i]).delete()'));
  for(const token of ["await lookup('absent',0)","await lookup('active',1)","await lookup('revoked',2)",'connected-stale-version','connected-self-grant',
    "tokensValidAfterTime=new Date(999000)",'assert.equal(lookupPaths.length,3)','const row=await db.doc(lookupPaths.at(-1)).get()'])assert.ok(source.includes(token),token);
  assert.doesNotMatch(code,/Remove-Item|Invoke-WebRequest|npm |pnpm |firebase\.exe|taskkill|Stop-Process/);
  assert.doesNotMatch(source,/collectionGroup|recursiveDelete|listDocuments|fetch\(|https?:\/\//);
});
test('reviewer runtime refuses absent approval wrong project and nonexact host before SDK resolution',()=>{
  const before=evidenceSnapshot();
  for(const patch of [{},{FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',GCLOUD_PROJECT:'pal-safety-hub-staging'},
    {FIRESTORE_EMULATOR_HOST:'localhost:8095',GCLOUD_PROJECT:'demo-pal-package8-field-read-transactions',
      GOOGLE_CLOUD_PROJECT:'demo-pal-package8-field-read-transactions',PAL_APPROVED_REVIEWER_STATUS_RUNTIME:'CONTROL_ROOM_ONE_RUN'}]){
    const r=spawnSync(process.execPath,[matrix],{encoding:'utf8',timeout:10000,windowsHide:true,env:{SystemRoot:process.env.SystemRoot,...patch}});
    assert.notEqual(r.status,0);assert.match(r.stderr,/P8_REVIEWER_STATUS_RUNTIME_GUARD_DENIED/);
  }
  assert.deepEqual(evidenceSnapshot(),before);
});
test('reviewer actual parser classifier and no-approval refusal reject partial or foreign evidence',()=>{
  const before=evidenceSnapshot();
  assert.equal(sha(fs.readFileSync(pwsh)),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const script=`$t=$null;$e=$null;$ast=[Management.Automation.Language.Parser]::ParseFile('${runner.replaceAll("'","''")}',[ref]$t,[ref]$e);if($e.Count){exit 1};
  $f=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-ReviewerStatusRuntimeEvidence'},$false));if($f.Count -ne 1){exit 2};. ([scriptblock]::Create($f[0].Extent.Text));
  $m=@('GUARD_PASS','SEEDED','EARLY_GUARDS_PASS','INVALID_DENIALS_PASS','FINAL_PASS','INCIDENT_PASS','CATALOG_PASS','STATUS_DENIALS_PASS','STATUS_ABSENT_PASS','STATUS_ACTIVE_CAS_PASS','STATUS_REVOKED_PASS','STATUS_SESSION_DENIAL_PASS','REVOKED_SESSION_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS')|ForEach-Object{'# P8_REVIEWER_STATUS_RUNTIME_'+$_};
  $tail=@('ok 1 - connected reviewer status audits CAS grants revocation and submission history','# tests 1','# pass 1','# fail 0','# cancelled 0','# skipped 0','# todo 0');$text=(@($m)+$tail)-join "\n";
  if(-not(Get-ReviewerStatusRuntimeEvidence $text '' 0).Pass){exit 3};
  foreach($bad in @($text.Replace($m[8],''),$text.Replace($m[9],$m[8]),($text+"\n"+$m[0]),$text.Replace('# tests 1','# tests 0'),$text.Replace('# skipped 0','# skipped 1'),($text+"\nnot ok 2 - bad"),($text+"\n# P8_REVIEWER_STATUS_RUNTIME_EXTRA"))){if((Get-ReviewerStatusRuntimeEvidence $bad '' 0).Pass){exit 4}};
  if((Get-ReviewerStatusRuntimeEvidence $text '' 1).Pass){exit 5};
  foreach($label in @('UNAUTHENTICATED','FAILED_PRECONDITION','PERMISSION_DENIED','ASSERTION','OTHER')){
    $v=Get-ReviewerStatusRuntimeEvidence ($m[0]+"\n# P8_REVIEWER_STATUS_PRIMARY_FAILURE="+$label) '' 1;if($v.Pass -or $v.Primary -cne $label){exit 6}};
  if((Get-ReviewerStatusRuntimeEvidence ($text+"\n# P8_REVIEWER_STATUS_PRIMARY_FAILURE=private credential") '' 1).Phase -cne 'EVIDENCE_INVALID'){exit 7};'REVIEWER_RUNTIME_PARSE_CLASSIFIER_PASS'`;
  const parsed=spawnSync(pwsh,['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(parsed.status,0,parsed.stderr);assert.equal(parsed.stdout.trim(),'REVIEWER_RUNTIME_PARSE_CLASSIFIER_PASS');
  const refused=spawnSync(pwsh,['-NoProfile','-NonInteractive','-File',runner],{encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(refused.status,1);assert.equal(refused.stderr,'');assert.equal(refused.stdout.trim(),'P8_REVIEWER_STATUS_RUNTIME_STOP|SPECIFIC_APPROVAL_REQUIRED');
  assert.deepEqual(evidenceSnapshot(),before);
});
