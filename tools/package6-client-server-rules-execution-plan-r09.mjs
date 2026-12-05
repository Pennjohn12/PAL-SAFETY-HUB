// Source-only successor generation. Never starts a runtime or creates run roots.
// SDK acquisition and every consumed/historical artifact retain their identities.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {buildClientServerRulesCompatibility} from './package6-client-server-rules-compatibility-r08.mjs';
import {LOCAL_RULES as C,digest,normalize,requireLocalPlan} from './package6-client-server-rules-local-host-source-r09.mjs';
import {createExecutionFixture} from './package6-client-server-rules-matrix-r09.mjs';
import {SAME_VERSION as SDK_ACQUISITION_VERSION} from './package6-client-server-rules-run-proposal.mjs';
export const CONSUMED_R08_PLAN_SHA256='e2c546a8a9f895cd2769137d5e8a234e21340f8cb545e92e38cd9a66ea11c263';
const stop=()=>{throw Error('P6_R09_SOURCE_PLAN_DENIED');};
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
export function buildPairedExecutionPlanR09(){
  const previousFile=C.repo+'/tools/package6-client-server-rules-execution-plan-r08.json',previousBytes=fs.readFileSync(previousFile);
  if(digest(previousBytes)!==CONSUMED_R08_PLAN_SHA256)stop();
  const previous=JSON.parse(previousBytes),snapshot=buildClientServerRulesCompatibility(),fixture=createExecutionFixture();
  if(previous.executionStatus!=='NOT_RUN'||previous.version!==C.version||snapshot.manifest.versionSha256!==C.version||
    JSON.stringify(previous.rules)!==JSON.stringify({firestore:snapshot.rules,storage:snapshot.storage})||
    digest(JSON.stringify(fixture))!==previous.fixture.logicalSha256||JSON.stringify(fixture.expected)!==JSON.stringify(previous.fixture.expected)||
    fs.existsSync(C.root))stop();
  const pins=new Map();
  const add=row=>{const key=row.path.toLowerCase(),prior=pins.get(key);if(prior&&JSON.stringify(prior)!==JSON.stringify(row))stop();pins.set(key,row);};
  // Every historical pin remains exact, including the now-consumed r08 source.
  for(const old of previous.files){
    const current=pin(old.path);
    if(current.bytes!==old.bytes||current.sha256!==old.sha256)throw Error('P6_R09_RETAINED_PIN_DRIFT:'+old.path);
    add(current);
  }
  const receiptFile=C.repo+'/tools/package6-client-server-rules-execution-result-r08.json',receipt=pin(receiptFile);
  if(receipt.sha256!=='87840a1a97ee7e0d3c332fbc61cf362c1712421514268f9f71cca200a3ce1064')stop();
  const outcome=JSON.parse(fs.readFileSync(receiptFile));
  if(outcome.state!=='STOPPED_BEFORE_FIXTURE_SEED_AT_STORAGE_REGISTRY_LOOKUP'||outcome.consumedInvocations!==1||outcome.fixtureSeedReached!==false)stop();
  add(receipt);
  const matrix=C.repo+'/tests/security-emulator/package6-client-server-rules-r09.emulator.test.mjs';
  const runtime=closure([matrix,C.repo+'/tools/package6-client-server-rules-local-host-r09.mjs']);
  const active=closure([matrix,C.repo+'/tools/package6-client-server-rules-local-host-r09.mjs',fileURLToPath(import.meta.url)]);
  active.forEach(add);add(pin(previousFile));add(pin(C.repo+'/tools/package6-client-server-rules-local-run-r09.ps1'));
  add(pin(C.repo+'/tests/package6-client-server-rules-source-r09.test.mjs'));
  const plan={...previous,root:C.root,version:C.version,matrix,files:[...pins.values()].sort((a,b)=>a.path.localeCompare(b.path)),
    executionAttempt:'paired-synthetic-r09',executionSupervisor:'tools/package6-client-server-rules-local-run-r09.ps1',
    priorAttempt:{state:'STOPPED_BEFORE_FIXTURE_SEED_AT_STORAGE_REGISTRY_LOOKUP',consumedInvocations:1,planSha256:CONSUMED_R08_PLAN_SHA256},
    sdkAcquisition:{sourceVersion:SDK_ACQUISITION_VERSION,unchanged:true,currentRuntimeSourceVersion:C.version,
      note:'Historical dependency acquisition identity only; receipt is not relabeled as current source acceptance.'},
    sourceEvidence:{...previous.sourceEvidence,localSourceFiles:runtime.length,activeLocalSourcePaths:runtime.map(row=>row.path),
      localRuntimeClosureSha256:digest(JSON.stringify(runtime)),
      localRuntimeClosureDigestSemantics:'SHA256_OF_JSON_ARRAY_OF_PATH_BYTES_SHA256_ROWS_SORTED_BY_PATH_LOCALECOMPARE_HOST_AND_MATRIX_STATIC_ESM_CLOSURE',
      preparationClosureFiles:active.length,preparationClosureSha256:digest(JSON.stringify(active)),
      preparationClosureDigestSemantics:'SAME_ROW_ENCODING_INCLUDING_SOURCE_ONLY_PLAN_GENERATOR_NOT_FOCUSED_TEST',
      correction:{reason:'EXACT_OWNED_STORAGE_REGISTRY_AND_ZERO_STORAGE_RETRY_BUDGET',
        vendorRegistrySource:previous.files.filter(row=>['registry.js','storage/index.js','storage/metadata.js','storage/apis/firebase.js'].some(name=>row.path.endsWith('/lib/emulator/'+name))),
        diagnosis:'Storage bucket and object selfLink constructors require registry.url(storage). Direct StorageEmulator.start omits registry.set; ordinary registry.start sets the exact instance before start.',
        previousRunStatus:'CONSUMED_FAILED_BEFORE_FIXTURE_SEED',receipt,
        previousRuntimeClosureSha256:previous.sourceEvidence.localRuntimeClosureSha256,
        fixtureAndRulesUnchanged:true,networkGuard:'UNCHANGED_NETWORK_R07',oldArtifactsPreserved:true,
        retryBudgetMs:0,retryBudgetIsNotSocketDeadline:true,
        uncertainMatrixTermination:'SKIP_ENGINE_CLOSE_AND_REQUIRE_SUPERVISOR_WHOLE_JOB_STOP'}},
    approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',checklistComplete:false};
  return requireLocalPlan(plan);
}
