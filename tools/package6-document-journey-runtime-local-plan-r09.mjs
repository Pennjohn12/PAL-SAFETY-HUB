// Source preparation only. Hash existing bytes and parse local imports; never
// link an SDK, create a runtime root, write generated files, or start processes.
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
import {isDeepStrictEqual} from 'node:util';
import {JOURNEY_LOCAL_R09 as C,digest,normalize,requireJourneyLocalPlanR09,prepareJourneyLocalGeneratedR09} from './package6-document-journey-runtime-local-scope-r09.mjs';
import {captureIntakeSourceReads,collectIntakeLocalImports} from './package6-document-intake-runtime-local-plan.mjs';
import {buildDocumentJourneyNativeSupervisorR09Source} from './package6-document-journey-native-supervisor-r09-source.mjs';
import {buildDocumentCertificationSource} from './package6-document-certification-source.mjs';
const receiptFile='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json';
const receiptHash='627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee';
const referenceFile=C.repo+'/tools/package6-client-server-rules-execution-plan-r09.json';
const referenceHash='f78173039a44b36df480f9e7cbf09a26a61aa2be80cde1b6024951e5e8d78564';
const predecessorFile=C.repo+'/tools/package6-document-journey-runtime-local-plan-r08.json';
const predecessorHash='2325b8582b9c1934f784c44f298eb5888ed365839cdbe32bc3d0244a1afd14d6';
const predecessorBuilder=C.repo+'/tools/package6-document-journey-runtime-local-plan-r08.mjs';
const predecessorBuilderHash='59581b2904a10b0e3f539398e2b12c9680e04ba9546edc416e50f56362f9ab00';
const stop=reason=>{throw Error('P6_JOURNEY_LOCAL_PLAN_R09_'+reason);};
function pin(file){
 const actual=normalize(fs.realpathSync(file instanceof URL?fileURLToPath(file):file)),before=fs.lstatSync(actual);
 if(!before.isFile()||before.isSymbolicLink()||before.size>134217728)stop('PLAIN_FILE');
 const bytes=fs.readFileSync(actual),after=fs.lstatSync(actual);
 if(!Buffer.isBuffer(bytes)||bytes.length!==before.size||!after.isFile()||after.isSymbolicLink()||after.dev!==before.dev||after.ino!==before.ino||after.size!==before.size||after.mtimeMs!==before.mtimeMs)stop('PIN_CHANGED');
 return {path:actual,bytes:bytes.length,sha256:digest(bytes)};
}
function freeze(value){if(value&&typeof value==='object'){for(const v of Object.values(value))freeze(v);Object.freeze(value);}return value;}
export function buildDocumentJourneyLocalPlanR09(){
 if(fs.existsSync(C.root))stop('ROOT_OCCUPIED');
 const predecessorPin=pin(predecessorFile),builderPin=pin(predecessorBuilder);
 if(predecessorPin.sha256!==predecessorHash||builderPin.sha256!==predecessorBuilderHash)stop('R08_SNAPSHOT_DRIFT');
 const predecessor=JSON.parse(fs.readFileSync(predecessorFile));
 const referencePin=pin(referenceFile);if(referencePin.sha256!==referenceHash)stop('REFERENCE_PIN');
 const reference=JSON.parse(fs.readFileSync(referenceFile));
 const traced=captureIntakeSourceReads(()=>({generated:prepareJourneyLocalGeneratedR09({startedAtMs:1800000000000}),supervisor:buildDocumentJourneyNativeSupervisorR09Source(),bundle:buildDocumentCertificationSource()}));
 const {generated,supervisor,bundle}=traced.value;
 if(digest(JSON.stringify(bundle))!==C.version||supervisor.manifest.bundleSha256!==C.version)stop('VERSION');
 const generatedFiles=Object.entries(generated.files).map(([name,source])=>{
  if(typeof source!=='string'||!name.endsWith('.mjs')||name.includes('/')||name.includes('\\'))stop('GENERATED_PATH');
  return {name,bytes:Buffer.byteLength(source),sha256:digest(source)};
 });
 if(generatedFiles.length<3||generatedFiles.length>30||generatedFiles.some(row=>row.bytes>1048576))stop('GENERATED_BOUNDS');
 const pins=new Map(),add=row=>{
  const key=row.path.toLowerCase(),prior=pins.get(key);if(prior&&(prior.path!==row.path||prior.bytes!==row.bytes||prior.sha256!==row.sha256))stop('PIN_CONFLICT');pins.set(key,row);
 };
 const local=collectIntakeLocalImports([C.repo+'/tools/package6-document-journey-runtime-local-host-r09.mjs',fileURLToPath(import.meta.url),...generated.manifest.externalHelpers]);local.forEach(add);
 for(const observed of traced.pins){const current=pin(observed.path);if(current.bytes!==observed.bytes||current.sha256!==observed.sha256)stop('CAPTURE_DRIFT');add(current);}
 add(referencePin);add(predecessorPin);add(builderPin);add(pin(C.repo+'/tests/package6-document-journey-runtime-local-plan-r09.test.mjs'));
 for(const name of ['tests/package6-document-journey-native-source-io.test.mjs','tests/package6-document-journey-terminal-failure-source.test.mjs','tests/package6-document-journey-runtime-r05.test.mjs','tests/package6-document-journey-runtime-r08.test.mjs','tests/package6-document-journey-exit-r09.test.mjs','tests/package6-document-journey-runtime-r07.test.mjs','tests/package6-document-journey-transaction-read-source.test.mjs','tests/package6-document-journey-current-owner-composition.test.mjs'])add(pin(C.repo+'/'+name));
 const closurePins=[
  ['host-result.json',6864,'d1aff0bdcae213c0200326538753a4bf925f409ead0f1bb5bf13351de8457ab2'],
  ['supervisor-result.json',140,'baf74c66374e99e0b9294e7ca6a4a6a5892d7c1423686374fbfa4197e8ab88e0'],
  ['listener-stopped.json',136,'e82203ddd9ff94aeb42dc7bf5e70bab2314d9e99fa49cda1b7a0befaf320434f']
 ].map(([name,bytes,sha256])=>{const row=pin(predecessor.root+'/'+name);if(row.bytes!==bytes||row.sha256!==sha256)stop('CLOSURE_RECEIPT');add(row);return row;});
 for(const name of ['tools/package8-current-exit-r01-helper.mjs','tests/package8-current-exit-process.test.mjs'])add(pin(C.repo+'/'+name));
 const driver=generated.files['package6-document-journey-native-direct-runner.mjs'];
 const fixtureMatches=[...driver.matchAll(/'(package6-document-(?:review|journey|server)-fixture\.mjs|sensitive-payroll-review-fixture\.mjs)':'([a-f0-9]{64})'/g)];
 if(fixtureMatches.length!==4||new Set(fixtureMatches.map(row=>row[1])).size!==4)stop('MODEL_FIXTURE_LIST');
 const modeledFixturePins=fixtureMatches.map(([,name,sha256])=>{const row=pin(C.repo+'/tests/helpers/'+name);if(row.sha256!==sha256)stop('MODEL_FIXTURE_PIN');add(row);return row;});
 for(const name of ['PAL_CONTROL/PACKAGE_8_10_DIRECT_JAVA_INTERNAL_PORT_LOCAL_2026_10_24.json','PAL_CONTROL/PACKAGE_8_10_CANONICAL_FIELD_READ_DIRECT_PASS_2026_10_24.json'])add(pin(C.repo+'/'+name));
 const receiptPin=pin(receiptFile);if(receiptPin.bytes!==657554||receiptPin.sha256!==receiptHash)stop('SERVER_RECEIPT');add(receiptPin);
 const retained=JSON.parse(fs.readFileSync(receiptFile));if(retained.files.length!==3112)stop('SERVER_COUNT');
 for(const row of retained.files){
  if(typeof row.path!=='string'||row.path.includes('\\')||row.path.split('/').some(p=>!p||p==='.'||p==='..'))stop('SERVER_PATH');
  const current=pin(retained.root+'/'+row.path);if(current.bytes!==row.bytes||current.sha256!==row.sha256)stop('SERVER_PIN');add(current);
 }
 for(const name of [reference.node,reference.java,reference.powershell,C.firestoreJar,reference.consoleHelper.path]){
  const expected=reference.files.find(row=>row.path===name);if(!expected)stop('TOOL_MISSING');const current=pin(name);
  if(current.path!==name||current.bytes!==expected.bytes||current.sha256!==expected.sha256)stop('TOOL_PIN');add(current);
 }
 if(digest(reference.rules.firestore)!==C.firestoreRules)stop('RULES');

 const timingRoot='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r07';
 const timingPins=[
  ['host-result.json',4109,'3005c132ef3f3808d216b015099d4a7670234c487542c6e9e703f966a2d2f7fd'],
  ['supervisor-result.json',140,'de4dc24b1c3048e5932c8aebf3d1cd6f7c699b44faedcab39e000e56a847f876'],
  ['listener-stopped.json',136,'e489dd2e89b46841dc34b30da46160574768765f5584582f6ad00ef7cacd905e'],
  ['source-metrics.ndjson',36595,'71c01aefd2d1a826835f0ba6daff8a24f0aa434ccc12f4e770ef0aef540e118b']
 ].map(([name,bytes,sha256])=>{const row=pin(timingRoot+'/'+name);if(row.bytes!==bytes||row.sha256!==sha256)stop('TIMING_RECEIPT');add(row);return row;});
 const timingRows=fs.readFileSync(timingRoot+'/source-metrics.ndjson','utf8').trim().split('\n').map(JSON.parse).filter(r=>r.kind==='PHASE');
 const approved=timingRows.find(r=>r.nextPhase==='APPROVED_STATUS'),begin=timingRows.findIndex(r=>r.nextPhase==='ISSUE'),end=timingRows.indexOf(approved);
 if(!approved||begin<0||end<=begin)stop('TIMING_PHASES');
 const ceilMs=n=>Number((n+999999n)/1000000n);let maximum=0n;
 for(let i=begin+1;i<=end;i++){const delta=BigInt(timingRows[i].wallElapsedNs)-BigInt(timingRows[i-1].wallElapsedNs);if(delta<=0n)stop('TIMING_ORDER');maximum=delta>maximum?delta:maximum;}
 if(ceilMs(BigInt(approved.wallElapsedNs))!==1321203||ceilMs(maximum)!==220221)stop('TIMING_VALUE');
 // This is an expected future artifact pin, not a fabricated existing-file row.
 // The caller must compare the written script before launch; its own preflight
 // must compare the same absolute path and raw bytes before any process release.
 const supervisorGenerated={path:C.repo+'/tools/package6-document-journey-runtime-local-run-r09.ps1',
  bytes:Buffer.byteLength(supervisor.source),sha256:digest(supervisor.source),sourceBuilder:'tools/package6-document-journey-native-supervisor-r09-source.mjs',
  materialized:false,materializationRequiredBeforeLaunch:true,verifyOwnPathAndHashBeforeRelease:true};
 const plan={schemaVersion:1,executionAttempt:'document-journey-r09',executionSupervisor:'tools/package6-document-journey-runtime-local-run-r09.ps1',
  root:C.root,project:C.project,backend:C.backend,version:C.version,hostMs:C.hostMs,supervisorMs:C.supervisorMs,
  node:reference.node,java:reference.java,powershell:reference.powershell,firestoreJar:C.firestoreJar,
  ports:{firestore:8095,webchannel:8096,websocket:9152,http:0},
  fixture:{canonicalApplicationWrites:31,intakeSeedWrites:1,actorProfileCreates:3,modeledAuthCreates:3,canonicalPaths:13,auditPaths:8,canonicalStages:13,preAuthorityDenials:3,denialWrites:0,modeledObjects:2,nativeStorageOperations:0,deletes:0},
  resources:{syntheticOnly:true,actorUids:['synthetic-office-1','synthetic-admin-2','synthetic-employee-3'],
   journals:['ACTOR_SETUP.ndjson','OWNED_PATHS.ndjson','OWNED_JOURNEY_PATHS.ndjson'],
   actualAuthCalls:0,actualStorageCalls:0,actualScannerCalls:0,httpListener:false,httpClient:false,browserAcceptance:false,
   globalQueryScope:'EXCLUSIVELY_OWNED_FRESH_LOOPBACK_FIRESTORE_ONLY',nativeProcesses:['HOST_NODE','FIRESTORE_JAVA']},
  cleanup:'NONE_RETAIN_ALL_EVIDENCE',rules:{firestore:reference.rules.firestore},files:[...pins.values()].sort((a,b)=>a.path.localeCompare(b.path)),
  consoleHelper:{...reference.consoleHelper,maxProcesses:2,parentRoles:['HOST_NODE','FIRESTORE_JAVA']},
  internalFirestoreListener:{...reference.internalFirestoreListener,latchedAndRecheckedAfterMatrix:undefined,latchedAndRecheckedAfterJourney:true},
  supervisorGenerated,
  predecessor:{planPath:predecessorFile,planSha256:predecessorHash,sourceBuilderPath:predecessorBuilder,sourceBuilderSha256:predecessorBuilderHash,
   preservedRoot:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r08',reuseExecutionApproval:false,deadlineIncreased:false,versionChanged:false,currentVersion:'47_FILE_14_ROUTE_CERTIFICATION_BUNDLE_CANONICAL_PAYROLL_JOURNEY_ONLY'},
  terminalCompletion:{helper:'tools/package6-document-journey-exit-r09-helper.mjs',flushMs:2000,afterLifecycleAndEvidence:true,actualOwnedStopStillRequired:true},
  closureBasis:{attempt:'R08',hostJourneyPassed:true,overallPassed:false,reason:'HOST_EXIT_NOT_OBSERVED_BEFORE_SUPERVISOR_TIMEOUT',receiptPins:closurePins},
  modelCarrier:{installScannerBeforeNativeFreeze:true,driverRequiresFrozenCarrier:true,sessionTransfer:'EXPLICIT_HOST_ARGUMENT'},
  transportReadIdentity:{transactionTag:'SHARED',attemptTag:'ONE_PER_READ',completedStartRequired:true,distinctDocumentsRequired:true,stableContinuationTokenRequired:true,queryRestartAllowed:false,automaticRetryAllowed:false},
  syntheticSessions:{mode:'EXPLICIT_NAMED_MODEL_SIGN_INS',count:9,tokenLifetimeSeconds:600,mfaPolicyUnchanged:true,refreshDuringRequest:false,actualAuthCalls:0,scannerModelIssuances:1,scannerTokenLifetimeSeconds:600},
  diagnostics:{file:'source-metrics.ndjson',maxRows:128,maxBytes:262144,content:'FIXED_ENUM_PHASE_COUNTS_MONOTONIC_TIMINGS_ONLY'},
  sourceEvidence:{localStaticModules:local.length,localStaticClosureSha256:digest(JSON.stringify(local)),observedSourceReadPaths:traced.paths,modeledFixturePins,
   retainedServerFiles:3112,retainedServerReceiptSha256:receiptHash,generatedFiles:{count:generatedFiles.length,files:generatedFiles,
    externalHelpers:generated.manifest.externalHelpers,factoryEntry:generated.manifest.factoryEntry,nativeClientEntry:generated.manifest.nativeClientEntry,networkEntry:generated.manifest.networkEntry,
    hashes:'EXACT_PREPARATION_BYTES_FROM_PINNED_BUILDERS; FUTURE_HOST_MUST_REGENERATE_AND_MATCH_BEFORE_NATIVE_RELEASE'},
   sourceReadSemantics:'SYNCHRONOUS_TEXT_READS_AND_PARSED_LOCAL_STATIC_IMPORTS_ONLY_NO_SDK_GRAPH_LINK_OR_EVALUATION',
   priorPlan:'READ_ONLY_TOOL_RULE_AND_INTERNAL_PORT_REFERENCE_NOT_REUSED_EXECUTION_AUTHORITY'},
  limits:{streamBytes:C.streamBytes,actorJournalBytes:12288,actorJournalLines:3,seedJournalBytes:131072,seedJournalLines:32,journeyJournalBytes:131072,journeyJournalLines:64,
   maximumOwnedRuntimeProcesses:2,maximumOsConsoleHelpers:2,maximumConnectionAttempts:327,actorReadStreams:6,actorCallOptions:7,canonicalReadStreams:256,canonicalCallOptions:320,canonicalQueryStreams:6,
   nativeObjects:0,modeledObjects:2,deletes:0,retry:0},
  executionContext:{executor:'CONTROL_ROOM',commandInterface:'CURRENT_DEFAULT_EXEC_COMMAND_WITHOUT_PERMISSION_OVERRIDE',nativeJobAndPathPreflightRequired:true,freshRootRequired:true,noInheritedCredentials:true},
  sourceBudgetGate:{phase:'RUNTIME_PREPARE_BEFORE_ACTOR_WRITES',samples:3,modeledScopeCalls:1418,reserveMs:120000,maxRemainingMs:2100000,empiricalFloorMs:1761645,estimateOnly:true,nativeUpperBoundProven:false},
  timingBasis:{attempt:'R07',partialRun:true,receiptPins:timingPins,elapsedToApprovedStatusCeilingMs:1321203,largestCompletedStageCeilingMs:220221,uncompletedStages:2,empiricalFloorMs:1761645,finalValidationReserveMs:120000,nativeUpperBoundProven:false},
  sourcePreparationComplete:true,performanceQualification:'UNRUN_GATED_BEFORE_WRITES',qualificationStatus:'NOT_QUALIFIED',approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false};
 if(fs.existsSync(C.root))stop('ROOT_CREATED_DURING_PREPARATION');
 for(const key of ['project','backend','ports','fixture','limits','resources','rules','consoleHelper','internalFirestoreListener','diagnostics']){
  // JSON canonicalization treats the former optional undefined field exactly as
  // it appeared in the materialized R08 JSON. No prior execution is repeated.
  if(!isDeepStrictEqual(JSON.parse(JSON.stringify(plan[key])),predecessor[key]))stop('R08_BUDGET_OR_SCOPE_CHANGED');
 }
 return freeze(requireJourneyLocalPlanR09(plan));
}
