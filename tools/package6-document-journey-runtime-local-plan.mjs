// Source preparation only. Hash existing bytes and parse local imports; never
// link an SDK, create a runtime root, write generated files, or start processes.
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
import {JOURNEY_LOCAL as C,digest,normalize,requireJourneyLocalPlan,prepareJourneyLocalGenerated} from './package6-document-journey-runtime-local-scope.mjs';
import {captureIntakeSourceReads,collectIntakeLocalImports} from './package6-document-intake-runtime-local-plan.mjs';
import {buildDocumentJourneyNativeSupervisorSource} from './package6-document-journey-native-supervisor-source.mjs';
import {buildDocumentDownloadLockSource} from './package6-document-download-lock-source.mjs';
const receiptFile='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json';
const receiptHash='627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee';
const referenceFile=C.repo+'/tools/package6-client-server-rules-execution-plan-r09.json';
const referenceHash='f78173039a44b36df480f9e7cbf09a26a61aa2be80cde1b6024951e5e8d78564';
const stop=reason=>{throw Error('P6_JOURNEY_LOCAL_PLAN_'+reason);};
function pin(file){
 const actual=normalize(fs.realpathSync(file instanceof URL?fileURLToPath(file):file)),before=fs.lstatSync(actual);
 if(!before.isFile()||before.isSymbolicLink()||before.size>134217728)stop('PLAIN_FILE');
 const bytes=fs.readFileSync(actual),after=fs.lstatSync(actual);
 if(!Buffer.isBuffer(bytes)||bytes.length!==before.size||!after.isFile()||after.isSymbolicLink()||after.dev!==before.dev||after.ino!==before.ino||after.size!==before.size||after.mtimeMs!==before.mtimeMs)stop('PIN_CHANGED');
 return {path:actual,bytes:bytes.length,sha256:digest(bytes)};
}
function freeze(value){if(value&&typeof value==='object'){for(const v of Object.values(value))freeze(v);Object.freeze(value);}return value;}
export function buildDocumentJourneyLocalPlan(){
 if(fs.existsSync(C.root))stop('ROOT_OCCUPIED');
 const referencePin=pin(referenceFile);if(referencePin.sha256!==referenceHash)stop('REFERENCE_PIN');
 const reference=JSON.parse(fs.readFileSync(referenceFile));
 const traced=captureIntakeSourceReads(()=>({generated:prepareJourneyLocalGenerated({startedAtMs:1800000000000}),supervisor:buildDocumentJourneyNativeSupervisorSource(),bundle:buildDocumentDownloadLockSource()}));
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
 const local=collectIntakeLocalImports([C.repo+'/tools/package6-document-journey-runtime-local-host.mjs',fileURLToPath(import.meta.url),...generated.manifest.externalHelpers]);local.forEach(add);
 for(const observed of traced.pins){const current=pin(observed.path);if(current.bytes!==observed.bytes||current.sha256!==observed.sha256)stop('CAPTURE_DRIFT');add(current);}
 add(referencePin);add(pin(C.repo+'/tests/package6-document-journey-runtime-local-plan.test.mjs'));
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
 // This is an expected future artifact pin, not a fabricated existing-file row.
 // The caller must compare the written script before launch; its own preflight
 // must compare the same absolute path and raw bytes before any process release.
 const supervisorGenerated={path:C.repo+'/tools/package6-document-journey-runtime-local-run-r01.ps1',
  bytes:Buffer.byteLength(supervisor.source),sha256:digest(supervisor.source),sourceBuilder:'tools/package6-document-journey-native-supervisor-source.mjs',
  materialized:false,materializationRequiredBeforeLaunch:true,verifyOwnPathAndHashBeforeRelease:true};
 const plan={schemaVersion:1,executionAttempt:'document-journey-r01',executionSupervisor:'tools/package6-document-journey-runtime-local-run-r01.ps1',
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
  sourceEvidence:{localStaticModules:local.length,localStaticClosureSha256:digest(JSON.stringify(local)),observedSourceReadPaths:traced.paths,
   retainedServerFiles:3112,retainedServerReceiptSha256:receiptHash,generatedFiles:{count:generatedFiles.length,files:generatedFiles,
    externalHelpers:generated.manifest.externalHelpers,factoryEntry:generated.manifest.factoryEntry,nativeClientEntry:generated.manifest.nativeClientEntry,networkEntry:generated.manifest.networkEntry,
    hashes:'EXACT_PREPARATION_BYTES_FROM_PINNED_BUILDERS; FUTURE_HOST_MUST_REGENERATE_AND_MATCH_BEFORE_NATIVE_RELEASE'},
   sourceReadSemantics:'SYNCHRONOUS_TEXT_READS_AND_PARSED_LOCAL_STATIC_IMPORTS_ONLY_NO_SDK_GRAPH_LINK_OR_EVALUATION',
   priorPlan:'READ_ONLY_TOOL_RULE_AND_INTERNAL_PORT_REFERENCE_NOT_REUSED_EXECUTION_AUTHORITY'},
  limits:{streamBytes:C.streamBytes,actorJournalBytes:12288,actorJournalLines:3,seedJournalBytes:131072,seedJournalLines:32,journeyJournalBytes:131072,journeyJournalLines:64,
   maximumOwnedRuntimeProcesses:2,maximumOsConsoleHelpers:2,maximumConnectionAttempts:327,actorReadStreams:6,actorCallOptions:7,canonicalReadStreams:256,canonicalCallOptions:320,canonicalQueryStreams:6,
   nativeObjects:0,modeledObjects:2,deletes:0,retry:0},
  executionContext:{executor:'CONTROL_ROOM',commandInterface:'CURRENT_DEFAULT_EXEC_COMMAND_WITHOUT_PERMISSION_OVERRIDE',nativeJobAndPathPreflightRequired:true,freshRootRequired:true,noInheritedCredentials:true},
  sourcePreparationComplete:true,qualificationStatus:'NOT_QUALIFIED',approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false};
 if(fs.existsSync(C.root))stop('ROOT_CREATED_DURING_PREPARATION');
 return freeze(requireJourneyLocalPlan(plan));
}
