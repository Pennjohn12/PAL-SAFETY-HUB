// Exact startup-only R02 preparation; read text/hashes, never run the native host.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {STARTUP as C,digest,requireStartupPlan,startupGenerated} from './package6-document-intake-startup-r03.mjs';
import {collectIntakeLocalImports,captureIntakeSourceReads} from './package6-document-intake-runtime-local-plan.mjs';
import {verifyIntakeDependencyAliases} from './package6-document-intake-dependency-aliases.mjs';
const oldRunner=new URL('./package6-document-intake-runtime-local-run-r01.ps1',import.meta.url);
const oldPlan=new URL('./package6-document-intake-runtime-local-plan-r01.json',import.meta.url);
const fail=code=>{throw Error('P6_INTAKE_STARTUP_PREPARE_'+code);};
const once=(s,a,b)=>{if(s.split(a).length!==2)fail('SOURCE_PATTERN');return s.replace(a,()=>b);};
export function buildStartupSupervisor(){
  const b=fs.readFileSync(oldRunner);if(digest(b)!=='cdde319d96e984c3ed7bb55313bfbe041b7efb513d62878dda5787022d56970e')fail('R01_RUNNER');
  let s=b.toString('utf8').replaceAll('\r\n','\n');
  s=once(s,"$Executor -cne 'CONTROL_ROOM'","$Executor -cne 'JR'");
  s=once(s,"PAL_APPROVED_P6_DOCUMENT_INTAKE='CONTROL_ROOM_ONE_RUN'","PAL_APPROVED_P6_DOCUMENT_INTAKE='JR_ONE_RUN'");
  s=once(s,"    if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}",String.raw`    if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}
    $failureSignal=Join-Path $root 'host-failed'
    if(Test-Path -LiteralPath $failureSignal){
      if((Get-Item -LiteralPath $failureSignal).Length -ne 65 -or [IO.File]::ReadAllText($failureSignal) -cne ($PlanSha256+NEWLINE)){throw 'HOST_FAILURE_SIGNAL_INVALID'}
      throw 'HOST_REPORTED_FAILURE'
    }`.replace('NEWLINE','"`n"'));
  s=s.replaceAll('document-intake-r01',C.attempt).replaceAll('pal-p6-document-intake-runtime-r01',C.root.split('/').at(-1))
    .replaceAll('package6-document-intake-runtime-local-run-r01.ps1','package6-document-intake-startup-run-r03.ps1')
    .replaceAll('package6-document-intake-runtime-local-host.mjs','package6-document-intake-startup-host-r03.mjs')
    .replaceAll('package6-document-intake-runtime-local-scope.mjs','package6-document-intake-startup-r03.mjs');
  s=once(s,"$plan.hostMs -ne 210000","$plan.hostMs -ne 180000 -or $plan.closeMs -ne 30000");
  s=once(s,'$plan.fixture.updates -ne 1','$plan.fixture.updates -ne 0');
  s=once(s,'$plan.fixture.commits -ne 2','$plan.fixture.commits -ne 1');
  s=once(s,'$plan.fixture.cases -ne 8','$plan.fixture.cases -ne 0');
  s=once(s,'$plan.fixture.journalLines -ne 5','$plan.fixture.journalLines -ne 3');
  s=s.replaceAll("'HOST_NODE','FIRESTORE_JAVA','CLIENT_NODE'","'HOST_NODE','FIRESTORE_JAVA'")
    .replaceAll("'HOST_NODE,FIRESTORE_JAVA,CLIENT_NODE'","'HOST_NODE,FIRESTORE_JAVA'");
  s=once(s,'$plan.consoleHelper.maxProcesses -ne 3','$plan.consoleHelper.maxProcesses -ne 2');
  s=once(s,'$ConsoleParents.Count -ge 3','$ConsoleParents.Count -ge 2');
  s=once(s,"    elseif($image -ieq $Node -and $LaunchLabel -ceq 'client'){$role='CLIENT_NODE'}\n",'');
  s=once(s,"          'client' {$binary=$Plan.node;$argsExpected=@($binary,($Plan.root+'/candidate/client-main.mjs'))}\n",'');
  const start=s.indexOf("    if($listenersApproved -and -not $clientApproved -and"),end=s.indexOf('    Start-Sleep -Milliseconds 100',start);
  if(start<0||end<start)fail('GATE');
  s=s.slice(0,start)+String.raw`    if($listenersApproved -and -not $listenersRechecked -and (Test-Path -LiteralPath (Join-Path $root 'startup-ready.json'))){
      $marker=Join-Path $root 'startup-ready.json'
      if((Get-Item -LiteralPath $marker).Length -gt 1024){throw 'STARTUP_MARKER_CAP'}
      $ready=[IO.File]::ReadAllText($marker)|ConvertFrom-Json
      if($ready.hostPid -ne $process.Id -or $ready.planSha256 -cne $PlanSha256 -or $ready.startupReady -ne $true){throw 'STARTUP_IDENTITY'}
      $ownedIds=@($job.Pids())
      if(@($ownedIds|Where-Object{-not $seen.Contains([int]$_)}).Count){Start-Sleep -Milliseconds 20;continue}
      $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
      $ownedRows=@($listeners|Where-Object{$_.OwningProcess -in $ownedIds}|Select-Object LocalAddress,LocalPort,OwningProcess)
      [IO.File]::AppendAllText((Join-Path $root 'listener-observations.jsonl'),((@{stage='STARTUP_BEFORE_FAILURE_PROBE';ownedProcessIds=$ownedIds;ownedRows=$ownedRows}|ConvertTo-Json -Depth 5 -Compress)+NEWLINE))
      $firestoreIdentity.LiveKernelBinding=$job.StillOwns($firestoreIdentity.Identity)
      $rechecked=Assert-P6OwnedListenerSet $listeners $ownedIds $process.Id $firestoreIdentity $java $latchedInternalPort
      Write-NewText (Join-Path $root 'listener-recheck.json') ($rechecked|ConvertTo-Json -Depth 4)
      $listenersRechecked=$true;$process.StandardInput.Write(PROBELINE);$process.StandardInput.Flush()
    }
`.replace('NEWLINE','"`n"').replace('PROBELINE','"PROBE $PlanSha256`n"')+s.slice(end);
  s=once(s,'P6_INTAKE_HOST_PASS|SYNTHETIC_ONLY|NO_CLEANUP','P6_INTAKE_STARTUP_PASS|EXPECTED_FAILURE_RECORDED|NO_MATRIX');
  s=once(s,"  $code=0\n",String.raw`  $hostResultPath=Join-Path $root 'host-result.json'
  if((Get-Item -LiteralPath $hostResultPath).Length -gt 16384){throw 'HOST_RESULT_CAP'}
  $h=[IO.File]::ReadAllText($hostResultPath)|ConvertFrom-Json
  if($h.result.passed -ne $true -or $h.result.startupReady -ne $true -or $h.result.expectedFailureReported -ne $true -or
    $h.result.primary -cne 'P6_INTAKE_STARTUP_EXPECTED_PROBE' -or @($h.result.closure).Count -ne 0 -or $h.result.fullMatrixRun -ne $false -or
    $h.journalReadback.lines -ne 3 -or $h.journalReadback.closed -ne $true -or $h.journalReadback.exactReadback -ne $true -or
    $h.bootstrap.phase -cne 'CLOSED' -or $h.bootstrap.native.terminated -ne $true -or $h.bootstrap.network.restored -ne $true){throw 'HOST_RESULT_INVALID'}
  $code=0
`);
  if(s.includes('CLIENT_NODE')||s.includes('client-waiting.json')||s.includes('intake-complete.json'))fail('CLIENT_REMAINS');
  return s;
}
function pin(name){const full=path.resolve(name),stat=fs.lstatSync(full);if(!stat.isFile()||stat.isSymbolicLink())fail('FILE');
  const bytes=fs.readFileSync(full);if(bytes.length!==stat.size)fail('DRIFT');return{path:full.replaceAll('\\','/'),bytes:bytes.length,sha256:digest(bytes)};}
export function buildStartupPlan(){
  if(fs.existsSync(C.root))fail('ROOT_OCCUPIED');const aliases=verifyIntakeDependencyAliases();const raw=fs.readFileSync(oldPlan);
  if(digest(raw)!=='1b07ca342ba8ea0d4b66466fced0e9959f7f06da1fd036e1e2cb3c3b5e7c25c2')fail('R01_PLAN');
  const old=JSON.parse(raw),allowed=new Set(['native-client','owned','controller','server-bootstrap','server-session','http','journal'].map(n=>C.repo+'/tools/package6-document-intake-runtime-'+n+'.mjs'));
  allowed.add(C.repo+'/tools/package6-document-server-client-callable-bridge.mjs');
  const rows=new Map();for(const row of old.files){const current=pin(row.path);
    if(!allowed.has(row.path)&&(current.bytes!==row.bytes||current.sha256!==row.sha256))fail('UNEXPECTED_INPUT_DRIFT');rows.set(row.path,current);}
  const traced=captureIntakeSourceReads(()=>startupGenerated({startedAtMs:1800000000000,nonce:'a'.repeat(32),expectedParentProcessId:100,planSha256:'b'.repeat(64)}));
  const local=collectIntakeLocalImports([C.repo+'/tools/package6-document-intake-startup-host-r03.mjs',fileURLToPath(import.meta.url),...traced.value.manifest.externalHelpers]);
  for(const row of [...local,...traced.pins])rows.set(row.path,row);
  for(const name of ['tools/package6-document-intake-startup-run-r03.ps1','tests/package6-document-intake-startup-r03.test.mjs']){const p=pin(C.repo+'/'+name);rows.set(p.path,p);}
  const supervisor=buildStartupSupervisor(),runner=pin(C.repo+'/'+C.runner);if(runner.sha256!==digest(supervisor))fail('RUNNER_BYTES');
  return requireStartupPlan({...old,executionAttempt:C.attempt,executionSupervisor:C.runner,root:C.root,hostMs:C.hostMs,closeMs:C.closeMs,
    fixture:{records:3,creates:3,updates:0,commits:1,cases:0,journalLines:3,objects:0,deletes:0},
    resources:{paths:old.resources.paths,updatePath:null,cases:[],collectionQueries:false,syntheticOnly:true,actualAuthCalls:0,scannerCalls:0,storageCalls:0},
    files:[...rows.values()].sort((a,b)=>a.path.localeCompare(b.path)),
    consoleHelper:{...old.consoleHelper,maxProcesses:2,parentRoles:['HOST_NODE','FIRESTORE_JAVA']},
    limits:{...old.limits,clientStdoutBytes:0,journalLines:3,maximumOwnedRuntimeProcesses:2,maximumOsConsoleHelpers:2,phaseBytes:16384,phaseRows:48},
    sourceEvidence:{...old.sourceEvidence,retainedAliases:aliases,localStaticModules:local.length,localStaticClosureSha256:digest(JSON.stringify(local)),
      observedSourceReadPaths:traced.paths,generatedFiles:{count:9,externalHelpers:traced.value.manifest.externalHelpers,
        hashes:'DERIVED_AT_APPROVED_RUN_FROM_PINNED_BUILDERS_AND_FRESH_NONCE_START_PARENT; recorded before native release'},
      originalR01Preserved:true,clientClosure:[],purpose:'STARTUP_EXPECTED_FAILURE_AND_SHUTDOWN_ONLY_NO_FULL_MATRIX'},
    executionContext:{...old.executionContext,executor:'JR',commandInterface:'OUTSIDE_COMMAND_SANDBOX_AFTER_EXACT_USER_APPROVAL'},
    approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',executionReady:false});
}
