// SOURCE PREPARATION ONLY. Parses repository modules; never links/evaluates an
// SDK graph, launches the host, creates runtime evidence, or probes a listener.
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
import {isBuiltin} from 'node:module';
import {INTAKE_LOCAL as C,digest,normalize,requireIntakeLocalPlan,prepareIntakeLocalGenerated} from './package6-document-intake-runtime-local-scope.mjs';
import {prepareDocumentServerClientNativeSource} from './package6-document-server-client-native-source.mjs';
import {buildDocumentInitiationSource} from './package6-document-initiation-source.mjs';
import {buildDocumentIntakeSupervisorSource} from './package6-document-intake-runtime-supervisor-source.mjs';
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';
const stop=reason=>{throw Error('P6_INTAKE_PLAN_'+reason);};
const SERVER_RECEIPT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json';
const SERVER_RECEIPT_PIN='627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee';
const REFERENCE=C.repo+'/tools/package6-client-server-rules-execution-plan-r09.json';
const REFERENCE_PIN='f78173039a44b36df480f9e7cbf09a26a61aa2be80cde1b6024951e5e8d78564';
const HISTORY=['PAL_CONTROL/PACKAGE_8_10_DIRECT_JAVA_INTERNAL_PORT_LOCAL_2026_10_24.json',
 'PAL_CONTROL/PACKAGE_8_10_CANONICAL_FIELD_READ_DIRECT_PASS_2026_10_24.json'];
const canonical=file=>normalize(fs.realpathSync(file instanceof URL?fileURLToPath(file):file));
function pin(file){
 const actual=canonical(file),stat=fs.lstatSync(actual);
 if(!stat.isFile()||stat.isSymbolicLink()||stat.size>134217728)stop('PLAIN_FILE');
 const bytes=fs.readFileSync(actual);if(bytes.length!==stat.size)stop('FILE_CHANGED');
 return {path:actual,bytes:bytes.length,sha256:digest(bytes)};
}
export function collectIntakeLocalImports(entries){
 if(typeof vm.SourceTextModule!=='function')stop('VM_PARSE_FLAG_REQUIRED');
 const found=new Map(),root=path.resolve(C.repo);
 function visit(file){
  const actual=canonical(file),relative=path.relative(root,actual);
  if(!relative||relative.startsWith('..')||path.isAbsolute(relative))stop('LOCAL_IMPORT');
  if(found.has(actual))return;const row=pin(actual);found.set(actual,row);
  if(found.size>300||row.bytes>1048576)stop('LOCAL_CAP');
  // The engine parses only. No link(), evaluate(), import callback or SDK load.
  const parsed=new vm.SourceTextModule(fs.readFileSync(actual,'utf8'),{identifier:actual});
  for(const name of parsed.dependencySpecifiers){
   if(isBuiltin(name))continue;
   if(name.startsWith('file:')){
    const url=new URL(name);if(url.search||url.hash)stop('IMPORT_URL');visit(fileURLToPath(url));
   }else{
    if(!name.startsWith('.'))stop('NONLOCAL_STATIC_IMPORT');
    visit(path.resolve(path.dirname(actual),name));
   }
  }
 }
 entries.forEach(visit);return [...found.values()].sort((a,b)=>a.path.localeCompare(b.path));
}
export function captureIntakeSourceReads(build){
 const descriptor=Object.getOwnPropertyDescriptor(fs,'readFileSync'),reads=new Map();
 if(!descriptor||typeof descriptor.value!=='function'||!descriptor.configurable)stop('READ_PORT');
 const original=descriptor.value;
 const observed=function(file,encoding){
  if(typeof file!=='string'&&!(file instanceof URL))stop('READ_DESCRIPTOR');
  if(encoding!==undefined&&encoding!=='utf8'&&encoding!=='utf-8')stop('READ_ENCODING');
  const full=canonical(file);
  if(!full.startsWith(C.repo+'/')&&!full.startsWith('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-')&&
    !full.startsWith('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/'))stop('READ_SCOPE');
  const raw=Reflect.apply(original,fs,[file]);if(!Buffer.isBuffer(raw)||raw.length>4194304)stop('READ_BYTES');
  const row={path:full,bytes:raw.length,sha256:digest(raw)},prior=reads.get(full);
  if(prior&&(prior.bytes!==row.bytes||prior.sha256!==row.sha256))stop('SOURCE_CHANGED_DURING_CAPTURE');
  reads.set(full,row);if(reads.size>4000)stop('READ_CAP');
  return encoding===undefined?raw:raw.toString('utf8');
 };
 Object.defineProperty(fs,'readFileSync',{...descriptor,value:observed});
 let value,primary;
 try{value=build();if(value&&typeof value.then==='function')stop('ASYNC_CAPTURE');}catch(error){primary=error;}
 const current=Object.getOwnPropertyDescriptor(fs,'readFileSync');
 if(current?.value!==observed){throw Error('P6_INTAKE_PLAN_READ_PORT_DRIFT');}
 Object.defineProperty(fs,'readFileSync',descriptor);
 if(primary)throw primary;const pins=[...reads.values()].sort((a,b)=>a.path.localeCompare(b.path));
 return {value,pins,paths:pins.map(row=>row.path)};
}
export function buildDocumentIntakeLocalPlan(){
 if(fs.existsSync(C.root))stop('ROOT_OCCUPIED');
 const referencePin=pin(REFERENCE);if(referencePin.sha256!==REFERENCE_PIN)stop('REFERENCE_PIN');
 const reference=JSON.parse(fs.readFileSync(REFERENCE));
 const traced=captureIntakeSourceReads(()=>({
  bundle:buildDocumentInitiationSource(),native:prepareDocumentServerClientNativeSource(),
  generated:prepareIntakeLocalGenerated({startedAtMs:1800000000000,nonce:'a'.repeat(32),expectedParentProcessId:100,planSha256:'b'.repeat(64)}),
  supervisor:buildDocumentIntakeSupervisorSource()
 }));
 const {bundle,native,generated,supervisor}=traced.value;
 if(digest(JSON.stringify(bundle))!==C.version||Object.keys(generated.files).length!==13)stop('VERSION');
 const runner=C.repo+'/tools/package6-document-intake-runtime-local-run-r01.ps1';
 if(pin(runner).sha256!==supervisor.manifest.sourceSha256)stop('SUPERVISOR_BYTES');
 const pins=new Map(),add=row=>{
  const key=row.path.toLowerCase(),prior=pins.get(key);
  if(prior&&(prior.path!==row.path||prior.bytes!==row.bytes||prior.sha256!==row.sha256))stop('DUPLICATE_PIN');
  pins.set(key,row);
 };
 const host=C.repo+'/tools/package6-document-intake-runtime-local-host.mjs';
 const local=collectIntakeLocalImports([host,fileURLToPath(import.meta.url),...generated.manifest.externalHelpers]);
 local.forEach(add);
 for(const observed of traced.pins){
  const current=pin(observed.path);if(current.bytes!==observed.bytes||current.sha256!==observed.sha256)stop('SOURCE_CHANGED_AFTER_CAPTURE');add(current);
 }
 add(pin(runner));add(referencePin);
 add(pin(C.repo+'/tests/package6-document-intake-runtime-local-plan.test.mjs'));
 HISTORY.map(name=>pin(C.repo+'/'+name)).forEach(add);
 const receiptPin=pin(SERVER_RECEIPT);if(receiptPin.bytes!==657554||receiptPin.sha256!==SERVER_RECEIPT_PIN)stop('SERVER_RECEIPT');
 add(receiptPin);const retained=JSON.parse(fs.readFileSync(SERVER_RECEIPT));
 if(retained.files.length!==3112)stop('SERVER_CARDINALITY');
 // Reuse the exact enumerated retained inventory. No directory traversal or new
 // broad inventory, SDK import, cache copy, installation or dependency request.
 for(const row of retained.files){
  if(typeof row.path!=='string'||row.path.includes('\\')||row.path.split('/').some(p=>!p||p==='.'||p==='..'))stop('SERVER_PATH');
  const current=pin(retained.root+'/'+row.path);
  if(current.bytes!==row.bytes||current.sha256!==row.sha256)stop('SERVER_PIN');add(current);
 }
 for(const name of [reference.node,reference.java,reference.powershell,C.firestoreJar,reference.consoleHelper.path]){
  const expected=reference.files.find(p=>p.path===name);if(!expected)stop('TOOL_MISSING');
  const current=pin(name);if(current.path!==name||current.bytes!==expected.bytes||current.sha256!==expected.sha256)stop('TOOL_PIN');add(current);
 }
 const firestore=reference.rules.firestore;if(digest(firestore)!==C.firestoreRules)stop('RULES');
 const files=[...pins.values()].sort((a,b)=>a.path.localeCompare(b.path));
 const fixture=createDocumentServerClientIntakeFixture({startedAtMs:1800000000000});
 const plan={schemaVersion:1,executionAttempt:'document-intake-r01',executionSupervisor:'tools/package6-document-intake-runtime-local-run-r01.ps1',
  root:C.root,project:C.project,backend:C.backend,version:C.version,hostMs:C.hostMs,supervisorMs:C.supervisorMs,
  node:reference.node,java:reference.java,powershell:reference.powershell,firestoreJar:C.firestoreJar,
  ports:{firestore:8095,webchannel:8096,websocket:9152,http:8099},
  fixture:{records:3,creates:3,updates:1,commits:2,cases:8,journalLines:5,objects:0,deletes:0},
  resources:{paths:fixture.manifest.seedPaths,updatePath:fixture.manifest.applicationWritePath,
   cases:fixture.cases.map(({id,route})=>({id,route})),collectionQueries:false,
   syntheticOnly:true,actualAuthCalls:0,scannerCalls:0,storageCalls:0},
  cleanup:'NONE_RETAIN_ALL_EVIDENCE',rules:{firestore},files,
  consoleHelper:{...reference.consoleHelper,maxProcesses:3,parentRoles:['HOST_NODE','FIRESTORE_JAVA','CLIENT_NODE']},
  internalFirestoreListener:{...reference.internalFirestoreListener,latchedAndRecheckedAfterMatrix:undefined,latchedAndRecheckedAfterIntake:true},
  sourceEvidence:{localStaticModules:local.length,observedSourceReadPaths:traced.paths,
   localStaticClosureSha256:digest(JSON.stringify(local)),retainedServerFiles:3112,
   clientClosure:native.manifest.clientClosure.map(({path,bytes,sha256})=>({path,bytes,sha256})),
   sourceReadSemantics:'SYNCHRONOUS_EXISTING_BUILDERS_TEXT_READS_ONLY_PLUS_PARSED_LOCAL_STATIC_IMPORT_CLOSURE',
   generatedFiles:{count:13,externalHelpers:generated.manifest.externalHelpers,
    hashes:'DERIVED_AT_APPROVED_RUN_FROM_PINNED_BUILDERS_AND_FRESH_NONCE_START_PARENT; recorded before native release; no fixed future hash claim'},
   nativeSourceInventoryDigestSemantics:'clientInventorySha256 in native manifest is SHA256(JSON.stringify(inventory.files)), not inventory file bytes',
   priorPlan:'READ_ONLY_PINNED_SOURCE_OF_RUNTIME_PATHS_RULES_AND_EXISTING_INTERNAL_PORT_POLICY; no R09 execution or cleanup authority'},
  limits:{streamBytes:C.streamBytes,clientStdoutBytes:C.clientBytes,journalBytes:131072,journalLines:5,objects:0,deletes:0,
   maximumOwnedRuntimeProcesses:3,maximumOsConsoleHelpers:3,retry:0},
  executionContext:{executor:'CONTROL_ROOM',commandInterface:'CURRENT_DEFAULT_EXEC_COMMAND_WITHOUT_PERMISSION_OVERRIDE',
   nativeJobAndPathPreflightRequired:true,freshRootRequired:true,noInheritedCredentials:true},
  sourcePreparationComplete:true,approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',executionReady:false,
  nativeQualified:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false};
 return requireIntakeLocalPlan(plan);
}
