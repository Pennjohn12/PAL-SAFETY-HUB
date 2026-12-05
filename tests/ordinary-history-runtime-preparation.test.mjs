// Built-in-only fixture/guard preparation. No SDK import or emulator execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {ordinaryRuntimeFixture,cleanupOrdinaryFixture,requireOrdinaryDemoScope,ORDINARY_DEMO_PROJECT,ORDINARY_DEMO_HOST,ORDINARY_RUNTIME_TYPES} from './security-emulator/ordinary-history-runtime-fixture.mjs';
const matrix='tests/security-emulator/package8-ordinary-history.emulator.test.mjs';
const owner='ordinary-'+'a'.repeat(32);
const runner='tools/package8-ordinary-history-r02-run.ps1';
const pwsh='C:/Users/JVPAN/.cache/codex-runtimes/codex-primary-runtime/dependencies/native/powershell/pwsh.exe';
const roots=['C:/Users/JVPAN/AppData/Local/Temp/pal-p8-ordinary-history-runtime-r02',
  'C:/Users/JVPAN/AppData/Local/Temp/pal-p8-ordinary-history-supervisor-r02'];
function preservedRoots(){
  return roots.map(root=>!fs.existsSync(root)?null:{names:fs.readdirSync(root).sort(),
    receipts:fs.readdirSync(root).filter(name=>/\.result\.json$|\.(stdout|stderr)$|^listener-binding\.json$/.test(name)).sort()
      .map(name=>({name,sha256:createHash('sha256').update(fs.readFileSync(root+'/'+name)).digest('hex')}))});
}
const valid={GCLOUD_PROJECT:ORDINARY_DEMO_PROJECT,GOOGLE_CLOUD_PROJECT:ORDINARY_DEMO_PROJECT,FIRESTORE_EMULATOR_HOST:ORDINARY_DEMO_HOST,
  PAL_APPROVED_ORDINARY_HISTORY:'CONTROL_ROOM_ONE_RUN'};

test('ordinary runtime guard refuses live projects, ambiguous hosts, credentials and missing approval before SDK resolution',()=>{
  requireOrdinaryDemoScope(valid);
  for(const env of [{},{...valid,GCLOUD_PROJECT:'pal-safety-hub-staging'},{...valid,FIRESTORE_EMULATOR_HOST:'localhost:8095'},
    {...valid,GOOGLE_APPLICATION_CREDENTIALS:'PRIVATE'},{...valid,PAL_ORDINARY_HISTORY_CURSOR_KEY:'PRIVATE'}])
    assert.throws(()=>requireOrdinaryDemoScope(env),/^Error: P8_ORDINARY_DEMO_GUARD_DENIED$/);
  const result=spawnSync(process.execPath,[matrix],{encoding:'utf8',windowsHide:true,timeout:10000,
    env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR}});
  assert.equal(result.status,1);assert.match(result.stderr,/P8_ORDINARY_DEMO_GUARD_DENIED/);assert.equal(result.stdout,'');
  const code=fs.readFileSync(matrix,'utf8');assert.ok(code.indexOf('requireOrdinaryDemoScope(process.env)')<code.indexOf("sdk('firebase-admin/app')"));
});

test('exact36-path fixture includes two projects, five actors, twelve ordinary positives and separate blocked-record controls',()=>{
  const f=ordinaryRuntimeFixture(owner);assert.equal(f.rows.size,36);assert.equal(f.manifest.length,36);assert.equal(new Set(f.manifest).size,36);
  for(const [path,row] of f.rows){assert.match(path,/^(users\/p8-ordinary-[a-z]+|projects\/p8-ordinary-[ab](\/(fieldForms|reports)\/[A-Za-z0-9_-]+)?)$/);assert.equal(row.fixtureOwner,owner);}
  assert.equal(ORDINARY_RUNTIME_TYPES.length,12);
  assert.deepEqual(new Set([...f.rows].filter(([p])=>/fieldForms\/r(0[0-9]|1[01])$/.test(p)).map(([,r])=>r.formKey)),new Set(ORDINARY_RUNTIME_TYPES));
  assert.deepEqual(f.rows.get('projects/'+f.a).memberUids,[f.uid('employee')]);assert.deepEqual(f.rows.get('projects/'+f.a).foremanUids,[f.uid('foreman')]);
  assert.deepEqual(f.rows.get('projects/'+f.b).memberUids,[f.uid('outsider')]);
  assert.throws(()=>ordinaryRuntimeFixture('other'));
});

test('cleanup validates the entire exact-owner AND expected-content manifest before any removal, including late corruption',async()=>{
  for(const corruption of ['owner','content']){
    const f=ordinaryRuntimeFixture(owner),rows=new Map(structuredClone([...f.rows]));let removes=0;
    const last=f.manifest.at(-1);rows.get(last)[corruption==='owner'?'fixtureOwner':'summary']='FOREIGN';
    await assert.rejects(cleanupOrdinaryFixture(f,async p=>rows.get(p)??null,async p=>{removes++;rows.delete(p);}));assert.equal(removes,0);
  }
  const f=ordinaryRuntimeFixture(owner),rows=new Map([...f.rows].slice(0,5));let reads=0,removes=0;
  await cleanupOrdinaryFixture(f,async p=>{reads++;return rows.get(p)??null;},async p=>{assert.ok(reads>=36);removes++;rows.delete(p);});
  assert.equal(removes,5);assert.equal(rows.size,0);assert.equal(reads,72);
});

test('prepared matrix covers exact-source actual SDK queries and fixed failure without claiming browser or rules evaluation',()=>{
  const code=fs.readFileSync(matrix,'utf8');
  for(const text of ['MEMBERSHIP_PASS','CURSOR_PASS','PRIVACY_PASS','OFFICE_PASS','FRESH_AUTH_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS',
    'assert.deepEqual(bundle.manifest,manifest)','row.sourceSha256','query','revoked=true','memberUids:[]','accountState:\'pending\'',
    'key.fill(0)','await db.terminate()','await deleteApp(app)'])assert.ok(code.includes(text),text);
  assert.match(code,/every\(row=>!row.exists\)\);began=true/);
  assert.match(code,/cleanupOrdinaryFixture\(f,read,p=>db.doc\(p\).delete\(\)\)/);
  assert.doesNotMatch(code,/recursiveDelete|listDocuments|fetch\(|https?:\/\/|credential|signInWith|setCustomUserClaims/);
  assert.match(code,/readProjectId:\(\)=> 'pal-safety-hub-staging'/); // Explicit synthetic application port, not emulator/live project confusion.
});

test('launcher parser and approval/supervisor refusals preserve absent or consumed evidence roots without SDK/Java',()=>{
  assert.equal(createHash('sha256').update(fs.readFileSync(pwsh)).digest('hex'),'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139');
  const before=preservedRoots();
  const command=`$t=$null;$e=$null;$null=[Management.Automation.Language.Parser]::ParseFile('${process.cwd().replaceAll('\\','/')}/${runner}',[ref]$t,[ref]$e);if($e.Count){exit 1};'PARSE_PASS'`;
  const parsed=spawnSync(pwsh,['-NoProfile','-NonInteractive','-Command',command],{encoding:'utf8',windowsHide:true,timeout:10000});
  assert.equal(parsed.status,0,parsed.stdout+parsed.stderr);assert.equal(parsed.stdout.trim(),'PARSE_PASS');
  for(const flags of [[],['-ApprovedOrdinaryHistoryRun','-Worker','-Executor','CONTROL_ROOM']]){
    const result=spawnSync(pwsh,['-NoProfile','-NonInteractive','-File',runner,...flags],{encoding:'utf8',windowsHide:true,timeout:10000,
      env:{SystemRoot:process.env.SystemRoot,WINDIR:process.env.WINDIR}});
    assert.equal(result.status,1);assert.equal(result.stderr,'');
    assert.match(result.stdout,/^P8_ORDINARY_RUNTIME_STOP\|(SPECIFIC_APPROVAL_REQUIRED|SUPERVISOR_REQUIRED)\r?\n$/);
  }
  assert.deepEqual(preservedRoots(),before);
  const source=fs.readFileSync(runner,'utf8');assert.doesNotMatch(source,/CATALOG|Catalog|history-catalog|Remove-Item|Stop-Process|taskkill|Invoke-WebRequest|firebase\.exe|pnpm |npm /);
  for(const token of ['180000 2097152','90000 2097152','Require-OnlyOwnedJavaListeners $service',
    'Require-DirectJavaStoppedListeners $ownedPid $internalPort','Remove-OwnedRulesAffectedKeysRunLock $lock',
    "'PAL_APPROVED_ORDINARY_HISTORY'='CONTROL_ROOM_ONE_RUN'"])assert.ok(source.includes(token));
});

test('strict runtime evidence classifier requires complete ordered markers, exact TAP counters/name and zero exit',()=>{
  const source=fs.readFileSync(runner,'utf8');
  const body=source.slice(source.indexOf('function Get-OrdinaryEvidence'),source.indexOf('\ntry{\n  # Import reviewed'));
  const markers=['GUARD_PASS','SEEDED','SDK_GUARDS_PASS','MEMBERSHIP_PASS','CURSOR_PASS','PRIVACY_PASS','OFFICE_PASS','FRESH_AUTH_PASS','MATRIX_PASS','FIXTURE_CLEANUP_PASS','CLOSED_PASS'];
  const text=markers.map(x=>'# P8_ORDINARY_RUNTIME_'+x).join('\n')+'\nok 1 - ordinary history enforces actual Firestore query membership cursor and privacy boundaries\n# tests 1\n# pass 1\n# fail 0\n# cancelled 0\n# skipped 0\n# todo 0';
  const encode=s=>Buffer.from(s,'utf16le').toString('base64');
  const command=body+`\nfunction Decode([string]$v){[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($v))};
    $valid=Decode '${encode(text)}';if(-not(Get-OrdinaryEvidence $valid '' 0).Pass){exit 2};
    if(-not(Get-OrdinaryEvidence ($valid.Replace("\n","\r\n")) '' 0).Pass){exit 3};
    foreach($v in @($valid.Replace('# pass 1','# pass 0'),$valid.Replace('# skipped 0','# skipped 1'),$valid.Replace('MEMBERSHIP_PASS','OTHER'),
      ($valid+"\n# P8_ORDINARY_RUNTIME_GUARD_PASS"),($valid+"\n# tests 1"),($valid+"\nnot ok 2 - extra"),
      $valid.Replace('ordinary history enforces','other history enforces'),$valid.Replace('# P8_ORDINARY_RUNTIME_SEEDED',''),
      $valid.Replace('MATRIX_PASS','PRIMARY_FAILURE'))){if((Get-OrdinaryEvidence $v '' 0).Pass){exit 4}};
    if((Get-OrdinaryEvidence $valid '' 1).Pass){exit 5};if((Get-OrdinaryEvidence $valid '# P8_ORDINARY_RUNTIME_PRIVATE' 0).Pass){exit 6};
    $partial=Get-OrdinaryEvidence '# P8_ORDINARY_RUNTIME_GUARD_PASS' '' 1;if($partial.Pass -or $partial.Phase -cne 'P8_ORDINARY_RUNTIME_GUARD_PASS'){exit 7};
    'CLASSIFIER_PASS'`;
  const result=spawnSync(pwsh,['-NoProfile','-NonInteractive','-Command',command],{encoding:'utf8',windowsHide:true,timeout:10000});
  assert.equal(result.status,0,result.stdout+result.stderr);assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'CLASSIFIER_PASS');
});

test('metadata-only runtime preparation verifies unused roots or refuses consumed roots without SDK/Java or evidence changes',()=>{
  const before=preservedRoots(),consumed=before.some(Boolean);
  const result=spawnSync(pwsh,['-NoProfile','-NonInteractive','-File',runner,'-PreparationSelfTest','-Executor','CONTROL_ROOM'],
    {encoding:'utf8',windowsHide:true,timeout:45000});
  assert.equal(result.status,consumed?1:0,result.stdout+result.stderr);assert.equal(result.stderr,'');
  assert.equal(result.stdout.trim(),consumed?'P8_ORDINARY_RUNTIME_FAIL|PREFLIGHT|EVIDENCE_PRESERVED':'P8_ORDINARY_RUNTIME_PREPARATION_PASS|NO_SDK_OR_JAVA_EXECUTION');
  assert.deepEqual(preservedRoots(),before);
});
