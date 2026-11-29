// Full intake successor preparation; read text/hashes, never run the native host.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {INTAKE_LOCAL as C,digest,requireIntakeLocalPlan as requireStartupPlan,prepareIntakeLocalGenerated as startupGenerated} from './package6-document-intake-qualification-scope-r09.mjs';
import {collectIntakeLocalImports,captureIntakeSourceReads} from './package6-document-intake-runtime-local-plan.mjs';
import {verifyStartupAliases} from './package6-document-intake-startup-source-io-r04.mjs';
const oldRunner=new URL('./package6-document-intake-runtime-local-run-r01.ps1',import.meta.url);
const oldPlan=new URL('./package6-document-intake-runtime-local-plan-r01.json',import.meta.url);
const fail=code=>{throw Error('P6_INTAKE_STARTUP_PREPARE_'+code);};
const once=(s,a,b)=>{if(s.split(a).length!==2)fail('SOURCE_PATTERN');return s.replace(a,()=>b);};
export function buildStartupSupervisor(){
 const raw=fs.readFileSync(oldRunner);if(digest(raw)!=='cdde319d96e984c3ed7bb55313bfbe041b7efb513d62878dda5787022d56970e')fail('ORIGINAL_RUNNER');
 let s=raw.toString('utf8').replaceAll('\r\n','\n');
 s=once(s,"$Executor -cne 'CONTROL_ROOM'","$Executor -cne 'JR'");
 s=once(s,"PAL_APPROVED_P6_DOCUMENT_INTAKE='CONTROL_ROOM_ONE_RUN'","PAL_APPROVED_P6_DOCUMENT_INTAKE='JR_ONE_RUN'");
 s=s.replaceAll('document-intake-r01',C.attempt).replaceAll('pal-p6-document-intake-runtime-r01',C.root.split('/').at(-1))
   .replaceAll('package6-document-intake-runtime-local-run-r01.ps1','package6-document-intake-qualification-run-r09.ps1')
   .replaceAll('package6-document-intake-runtime-local-host.mjs','package6-document-intake-qualification-host-r09.mjs')
   .replaceAll('package6-document-intake-runtime-local-scope.mjs','package6-document-intake-qualification-scope-r09.mjs');
 s=once(s,'$plan.hostMs -ne 210000','$plan.hostMs -ne 210000 -or $plan.closeMs -ne 20000');
 s=once(s,"    if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}", "    if($stdout.Exceeded -or $stderr.Exceeded){throw 'OUTPUT_CAP'}\n    $signal=Join-Path $root 'host-failed'\n    if(Test-Path -LiteralPath $signal){if((Get-Item -LiteralPath $signal).Length -ne 65 -or [IO.File]::ReadAllText($signal) -cne ($PlanSha256+[char]10)){throw 'HOST_FAILURE_SIGNAL_INVALID'};throw 'HOST_REPORTED_FAILURE'}");
 s=once(s,'  $code=0\n',"  $resultFile=Join-Path $root 'host-result.json'\n  if((Get-Item -LiteralPath $resultFile).Length -gt 16384){throw 'HOST_RESULT_CAP'}\n  $h=[IO.File]::ReadAllText($resultFile)|ConvertFrom-Json\n  if($h.passed -ne $true -or $h.clientCode -ne 0 -or $h.clientEof -ne $true -or $h.result.client.sourceContractComplete -ne $true -or $h.result.client.matchedCases -ne 8 -or $h.journalReadback.lines -ne 5 -or $h.journalReadback.closed -ne $true -or $h.journalReadback.exactReadback -ne $true -or $h.bootstrap.phase -cne 'CLOSED' -or $h.bootstrap.native.terminated -ne $true -or $h.bootstrap.network.restored -ne $true -or $h.clientSession.phase -cne 'CLOSED' -or $h.clientSession.sent -ne 8){throw 'HOST_RESULT_INVALID'}\n  $code=0\n");
 return s;
}
function pin(name){const full=path.resolve(name),stat=fs.lstatSync(full);if(!stat.isFile()||stat.isSymbolicLink())fail('FILE');
  const bytes=fs.readFileSync(full);if(bytes.length!==stat.size)fail('DRIFT');return{path:full.replaceAll('\\','/'),bytes:bytes.length,sha256:digest(bytes)};}
export function buildStartupPlan(){
  if(fs.existsSync(C.root))fail('ROOT_OCCUPIED');const aliases=verifyStartupAliases();const raw=fs.readFileSync(oldPlan);
  if(digest(raw)!=='1b07ca342ba8ea0d4b66466fced0e9959f7f06da1fd036e1e2cb3c3b5e7c25c2')fail('R01_PLAN');
  const old=JSON.parse(raw),allowed=new Set(['native-client','owned','controller','server-bootstrap','http-providers','server-session','http','journal'].map(n=>C.repo+'/tools/package6-document-intake-runtime-'+n+'.mjs'));
  allowed.add(C.repo+'/tools/package6-document-server-client-callable-bridge.mjs');allowed.add(C.repo+'/tools/package6-document-server-client-callable-client.mjs');
  const rows=new Map();for(const row of old.files){const current=pin(row.path);
    if(!allowed.has(row.path)&&(current.bytes!==row.bytes||current.sha256!==row.sha256))fail('UNEXPECTED_INPUT_DRIFT');rows.set(row.path,current);}
  const traced=captureIntakeSourceReads(()=>startupGenerated({startedAtMs:1800000000000,nonce:'a'.repeat(32),expectedParentProcessId:100,planSha256:'b'.repeat(64)}));
  const local=collectIntakeLocalImports([C.repo+'/tools/package6-document-intake-qualification-host-r09.mjs',fileURLToPath(import.meta.url),...traced.value.manifest.externalHelpers]);
  for(const row of [...local,...traced.pins])rows.set(row.path,row);
  for(const name of ['tools/package6-document-intake-qualification-run-r09.ps1','tests/package6-document-intake-qualification-r09.test.mjs']){const p=pin(C.repo+'/'+name);rows.set(p.path,p);}
  const supervisor=buildStartupSupervisor(),runner=pin(C.repo+'/'+C.runner);if(runner.sha256!==digest(supervisor))fail('RUNNER_BYTES');
  return requireStartupPlan({...old,executionAttempt:C.attempt,executionSupervisor:C.runner,root:C.root,hostMs:C.hostMs,closeMs:C.closeMs,
    fixture:{records:3,creates:3,updates:1,commits:2,cases:8,journalLines:5,objects:0,deletes:0},
    resources:{paths:old.resources.paths,updatePath:old.resources.updatePath,cases:old.resources.cases,collectionQueries:false,syntheticOnly:true,actualAuthCalls:0,scannerCalls:0,storageCalls:0},
    files:[...rows.values()].sort((a,b)=>a.path.localeCompare(b.path)),
    consoleHelper:{...old.consoleHelper,maxProcesses:3,parentRoles:['HOST_NODE','FIRESTORE_JAVA','CLIENT_NODE']},
    limits:{...old.limits,clientStdoutBytes:2048,journalLines:5,maximumOwnedRuntimeProcesses:3,maximumOsConsoleHelpers:3,phaseBytes:16384,phaseRows:48},
    sourceEvidence:{...old.sourceEvidence,retainedAliases:aliases,localStaticModules:local.length,localStaticClosureSha256:digest(JSON.stringify(local)),
      observedSourceReadPaths:traced.paths,generatedFiles:{count:13,externalHelpers:traced.value.manifest.externalHelpers,
        hashes:'DERIVED_AT_APPROVED_RUN_FROM_PINNED_BUILDERS_AND_FRESH_NONCE_START_PARENT; recorded before native release'},
      originalR01Preserved:true,clientClosure:old.sourceEvidence.clientClosure,purpose:'EIGHT_CASE_INTAKE_NATIVE_CLIENT_HTTP_APPLICATION_QUALIFICATION'},
    executionContext:{...old.executionContext,executor:'JR',commandInterface:'OUTSIDE_COMMAND_SANDBOX_AFTER_EXACT_USER_APPROVAL'},
    approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',executionReady:false});
}
