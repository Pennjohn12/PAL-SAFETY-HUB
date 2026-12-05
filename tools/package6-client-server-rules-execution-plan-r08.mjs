// Source-only successor generation. Never starts a runtime or creates run roots.
// SDK acquisition and every consumed/historical artifact retain their identities.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {buildClientServerRulesCompatibility,COMPATIBILITY_INPUT_PINS} from './package6-client-server-rules-compatibility-r08.mjs';
import {LOCAL_RULES as C,digest,normalize,requireLocalPlan} from './package6-client-server-rules-local-host-source-r08.mjs';
import {createExecutionFixture} from './package6-client-server-rules-matrix-r08.mjs';
import {SAME_VERSION as SDK_ACQUISITION_VERSION} from './package6-client-server-rules-run-proposal.mjs';
export const SUPERSEDED_R07_PLAN_SHA256='d67403a144d55075fa1da36dd7ac2840c4e35859d6526ea8d2fe8815eb10fcf1';
const JOURNEY='assets/js/security/sensitive-document-journey.js';
const stop=()=>{throw Error('P6_R08_SOURCE_PLAN_DENIED');};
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
export function buildPairedExecutionPlanR08(){
  const previousFile=C.repo+'/tools/package6-client-server-rules-execution-plan-r07.json',previousBytes=fs.readFileSync(previousFile);
  if(digest(previousBytes)!==SUPERSEDED_R07_PLAN_SHA256)stop();
  const previous=JSON.parse(previousBytes),snapshot=buildClientServerRulesCompatibility(),fixture=createExecutionFixture();
  if(previous.executionStatus!=='NOT_RUN'||previous.version!==SDK_ACQUISITION_VERSION||snapshot.manifest.versionSha256!==C.version||
    JSON.stringify(previous.rules)!==JSON.stringify({firestore:snapshot.rules,storage:snapshot.storage})||
    digest(JSON.stringify(fixture))!==previous.fixture.logicalSha256||JSON.stringify(fixture.expected)!==JSON.stringify(previous.fixture.expected)||
    fs.existsSync(C.root)||fs.existsSync(previous.root))stop();
  const pins=new Map();
  const add=row=>{const key=row.path.toLowerCase(),prior=pins.get(key);if(prior&&JSON.stringify(prior)!==JSON.stringify(row))stop();pins.set(key,row);};
  // Validate EVERY retained pin. The one intentional browser correction is
  // validated against the new compatibility input, never silently repinned.
  for(const old of previous.files){
    const current=pin(old.path),isJourney=old.path===C.repo+'/'+JOURNEY;
    if(isJourney){
      if(old.bytes!==9832||old.sha256!=='83f10998f2d839179f501f44110f4ecccd27261fdfeed7488720a677743de023'||
        current.bytes!==COMPATIBILITY_INPUT_PINS[JOURNEY][0]||current.sha256!==COMPATIBILITY_INPUT_PINS[JOURNEY][1])stop();
    }else if(current.bytes!==old.bytes||current.sha256!==old.sha256)throw Error('P6_R08_RETAINED_PIN_DRIFT:'+old.path);
    add(current);
  }
  const matrix=C.repo+'/tests/security-emulator/package6-client-server-rules-r08.emulator.test.mjs';
  const runtime=closure([matrix,C.repo+'/tools/package6-client-server-rules-local-host-r08.mjs']);
  const active=closure([matrix,C.repo+'/tools/package6-client-server-rules-local-host-r08.mjs',fileURLToPath(import.meta.url)]);
  active.forEach(add);add(pin(previousFile));add(pin(C.repo+'/tools/package6-client-server-rules-local-run-r08.ps1'));
  add(pin(C.repo+'/tests/package6-client-server-rules-source-r08.test.mjs'));
  const plan={...previous,root:C.root,version:C.version,matrix,files:[...pins.values()].sort((a,b)=>a.path.localeCompare(b.path)),
    executionAttempt:'paired-synthetic-r08',executionSupervisor:'tools/package6-client-server-rules-local-run-r08.ps1',
    priorAttempt:{state:'SUPERSEDED_UNRUN_SOURCE_CHANGED',consumedInvocations:0,planSha256:SUPERSEDED_R07_PLAN_SHA256},
    sdkAcquisition:{sourceVersion:SDK_ACQUISITION_VERSION,unchanged:true,currentRuntimeSourceVersion:C.version,
      note:'Historical dependency acquisition identity only; receipt is not relabeled as current source acceptance.'},
    sourceEvidence:{...previous.sourceEvidence,localSourceFiles:runtime.length,activeLocalSourcePaths:runtime.map(row=>row.path),
      localRuntimeClosureSha256:digest(JSON.stringify(runtime)),
      localRuntimeClosureDigestSemantics:'SHA256_OF_JSON_ARRAY_OF_PATH_BYTES_SHA256_ROWS_SORTED_BY_PATH_LOCALECOMPARE_HOST_AND_MATRIX_STATIC_ESM_CLOSURE',
      preparationClosureFiles:active.length,preparationClosureSha256:digest(JSON.stringify(active)),
      preparationClosureDigestSemantics:'SAME_ROW_ENCODING_INCLUDING_SOURCE_ONLY_PLAN_GENERATOR_NOT_FOCUSED_TEST',
      supersession:{reason:'BROWSER_STALE_REFRESH_AUTHORITY_RACE_FIX',commit:'941ece8e',previousRunStatus:'NOT_RUN',
        changedInput:{path:JOURNEY,previous:previous.files.find(row=>row.path===C.repo+'/'+JOURNEY),current:pin(C.repo+'/'+JOURNEY)},
        previousRuntimeClosureSha256:previous.sourceEvidence.localRuntimeClosureSha256,
        fixtureAndRulesUnchanged:true,networkGuard:'UNCHANGED_NETWORK_R07',oldArtifactsPreserved:true}},
    approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',checklistComplete:false};
  return requireLocalPlan(plan);
}
