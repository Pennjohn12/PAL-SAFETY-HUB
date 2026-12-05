// Source-only successor preparation. No SDK import, runtime, listener or test data.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {buildClientServerRulesCompatibility} from './package6-client-server-rules-compatibility-r08.mjs';
import {LOCAL_RULES as C,digest,normalize,requireLocalPlan} from './package6-client-server-rules-local-host-source-r11.mjs';
import {createExecutionFixture,requirePriorFirestoreResult,R09_RESULT_SHA256,MATRIX_BUDGET} from './package6-client-server-rules-matrix-r11.mjs';
const PREVIOUS_PLAN='2bd06c8e87ddf4936c08adb76b1adf903fcd04d17a249a0a8eda90cfa29acfde';
const R10_RESULT='c3e80f7336a15e768d90a8f1d4c39a4a4c7a8bd4a9c60f0e7cadc9f4335708c3';
const stop=()=>{throw Error('P6_R11_SOURCE_PLAN_DENIED');};
function pin(file){
  const full=path.resolve(file),stat=fs.lstatSync(full);
  if(!stat.isFile()||stat.isSymbolicLink()||fs.realpathSync(full)!==full)stop();
  const bytes=fs.readFileSync(full);return {path:normalize(full),bytes:bytes.length,sha256:digest(bytes)};
}
function closure(entries){
  const found=new Map(),repo=path.resolve(C.repo);
  function visit(file){const full=path.resolve(file),relative=path.relative(repo,full);
    if(relative.startsWith('..')||path.isAbsolute(relative))stop();if(found.has(full))return;
    found.set(full,pin(full));const text=fs.readFileSync(full,'utf8');
    for(const match of text.matchAll(/(?:^|\n)\s*(?:import|export)\s+(?:[^;]*?\sfrom\s*)?['"]([^'"]+)['"]/g)){
      const name=match[1];if(name.startsWith('node:'))continue;if(!name.startsWith('.'))stop();visit(path.resolve(path.dirname(full),name));
    }
  }
  entries.forEach(visit);return [...found.values()].sort((a,b)=>a.path.localeCompare(b.path));
}
export function buildPairedExecutionPlanR11(){
  const previousFile=C.repo+'/tools/package6-client-server-rules-execution-plan-r10.json',previousBytes=fs.readFileSync(previousFile);
  if(digest(previousBytes)!==PREVIOUS_PLAN)stop();
  const previous=JSON.parse(previousBytes),snapshot=buildClientServerRulesCompatibility(),fixture=createExecutionFixture();
  if(previous.version!==C.version||snapshot.manifest.versionSha256!==C.version||
    JSON.stringify(previous.rules)!==JSON.stringify({firestore:snapshot.rules,storage:snapshot.storage})||
    digest(JSON.stringify(fixture))!==previous.fixture.logicalSha256||JSON.stringify(fixture.expected)!==JSON.stringify(previous.fixture.expected)||
    fs.existsSync(C.root))stop();
  const pins=new Map();
  const add=row=>{const key=row.path.toLowerCase(),prior=pins.get(key);if(prior&&JSON.stringify(prior)!==JSON.stringify(row))stop();pins.set(key,row);};
  // Preserve all cache pins from the hash-verified R09 inventory. Unused cache
  // siblings are not re-read merely to prepare a successor; the unchanged host
  // rehashes EVERY actual CJS/ESM load before evaluation. Non-cache inputs and
  // the two required vendor entry points are still rehashed here and at launch.
  const cliCache='C:/Users/JVPAN/.cache/firebase/tools/lib/node_modules/';
  for(const old of previous.files){
    if(old.path.startsWith(cliCache)&&![previous.cliEntry,previous.registryEntry].includes(old.path)){add(old);continue;}
    const current=pin(old.path);
    if(current.bytes!==old.bytes||current.sha256!==old.sha256)throw Error('P6_R11_RETAINED_PIN_DRIFT:'+old.path);add(current);}
  const receiptFile=C.repo+'/tools/package6-client-server-rules-execution-result-r09.json',receipt=pin(receiptFile);
  if(receipt.sha256!==R09_RESULT_SHA256||requirePriorFirestoreResult()!==258)stop();
  const outcome=JSON.parse(fs.readFileSync(receiptFile));
  if(outcome.state!=='APPROVED_CONSUMED_MATRIX_FAILED_AFTER_FIRESTORE_CASES_NO_RETRY'||outcome.approval.consumedInvocations!==1)stop();
  add(receipt);
  // Current pins for the actual retained native result, not an invented receipt.
  for(const old of outcome.evidence){const current=pin(old.path);
    if(current.bytes!==old.bytes||current.sha256!==old.sha256)stop();add(current);}
  const r10Receipt=pin(C.repo+'/tools/package6-client-server-rules-execution-result-r10.json');
  if(r10Receipt.sha256!==R10_RESULT)stop();add(r10Receipt);
  const r10=JSON.parse(fs.readFileSync(r10Receipt.path));
  if(r10.approval.consumedInvocations!==1||r10.state!=='APPROVED_CONSUMED_STORAGE_DEADLINE_NO_RETRY_CLEANUP_UNCONFIRMED')stop();
  for(const old of r10.evidence){const current=pin(old.path);if(current.bytes!==old.bytes||current.sha256!==old.sha256)stop();add(current);}
  const matrix=C.repo+'/tests/security-emulator/package6-client-server-rules-r11.emulator.test.mjs';
  const runtime=closure([matrix,C.repo+'/tools/package6-client-server-rules-local-host-r11.mjs']);
  const active=closure([matrix,C.repo+'/tools/package6-client-server-rules-local-host-r11.mjs',fileURLToPath(import.meta.url)]);
  active.forEach(add);add(pin(previousFile));add(pin(C.repo+'/tools/package6-client-server-rules-local-run-r11.ps1'));
  add(pin(C.repo+'/tests/package6-client-server-rules-source-r11.test.mjs'));
  const plan={...previous,root:C.root,matrix,matrixMs:C.matrixMs,files:[...pins.values()].sort((a,b)=>a.path.localeCompare(b.path)),
    executionAttempt:'paired-synthetic-r11',executionSupervisor:'tools/package6-client-server-rules-local-run-r11.ps1',
    executionPhase:'STORAGE_AND_ORDINARY_WORKFLOWS_ONLY',retainedFirestoreCases:258,
    priorAttempt:previous.priorAttempt,
    immediatePriorAttempt:{state:r10.state,consumedInvocations:1,planSha256:PREVIOUS_PLAN,receipt:r10Receipt,cleanupConfirmed:false},
    matrixBudget:MATRIX_BUDGET,
    sourceEvidence:{...previous.sourceEvidence,localSourceFiles:runtime.length,activeLocalSourcePaths:runtime.map(row=>row.path),
      localRuntimeClosureSha256:digest(JSON.stringify(runtime)),preparationClosureFiles:active.length,
      preparationClosureSha256:digest(JSON.stringify(active)),
      correction:{reason:'QUIESCENT_WORK_CUTOFF_CLEANUP_RESERVE_AND_EXACT_ACTOR_SESSION_REUSE',
        diagnosis:'R10 reached its 120-second host matrix deadline while still evaluating Storage. The test had the same deadline, no graceful cleanup reserve, and created an authenticated context for each row. R11 reuses only exact fixture-actor sessions, stops beginning new cases after 150 seconds at quiescent boundaries, reserves cleanup before 185-second test and 195-second host-matrix deadlines, and retains the 210-second host/240-second outer limits. Hung operations still fail to whole-Job shutdown, never false cleanup.',
        vendorSource:previous.files.filter(row=>['/firebase-tools/lib/emulator/storage/rules/runtime.js','/firebase-tools/lib/emulator/registry.js','/firebase-tools/lib/apiv2.js','/node-fetch/lib/index.js'].some(suffix=>row.path.endsWith(suffix))),
        previousRunStatus:r10.state,receipt:r10Receipt,fixtureAndRulesUnchanged:true,oldArtifactsPreserved:true,
        fixedEndpointAuthority:'UNCHANGED_LITERAL_LOOPBACK_FIXED_PORTS; ONLY_ABSENT_OR_NULL_PIPE_PATH; NO_FD',
        realNativeExecution:false,retainedFirestoreCases:258,firestoreCasesToRun:0,
        remainingCases:{storage:488,ordinaryAllowed:5,ordinaryDenied:2,signedOutNoRequest:1},
        diagnostics:'FINITE_PER_CASE_COMPLETION_COUNTS_AND_ALLOWLISTED_ERROR_CODE_NO_MESSAGES_CAUSES_URLS_TOKENS_OR_BODIES',
        retryBudgetMs:0,uncertainMatrixTermination:'SKIP_ENGINE_CLOSE_AND_REQUIRE_SUPERVISOR_WHOLE_JOB_STOP'}},
    approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',checklistComplete:false};
  return requireLocalPlan(plan);
}
