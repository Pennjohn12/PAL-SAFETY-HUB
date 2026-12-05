// Read-only preparation. Parent owns final JSON/spec; no invocation/writes here.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {C,digest,normalize,FIRESTORE_RULES,requireConnectedAuthoringPlan} from './package8-connected-authoring-r04-scope.mjs';
import {buildRetainedProviderSourceManifest} from './package6-retained-provider-source.mjs';
import {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';
import {loadConnectedAuthoringSource} from '../tests/security-emulator/connected-authoring-r04-source-loader.mjs';
import {connectedAuthoringFixture,CONNECTED_AUTHORING_CASES} from '../tests/security-emulator/connected-authoring-r04-matrix.mjs';
const deny=s=>{throw Error('P8_CURRENT_RECOVERY_PLAN_'+s);};
const OWNER='revision-6a1438c90b2d48c5a21f7dc49386e0b1';
export function buildConnectedAuthoringPlan(){
  if(fs.existsSync(C.root))deny('ROOT_OCCUPIED');
  const pins=new Map();
  function pin(name,expected){
    const physical=normalize(fs.realpathSync(name)),logical=normalize(path.resolve(name)),s=fs.lstatSync(physical);
    if(physical!==logical||!s.isFile()||s.isSymbolicLink())deny('PHYSICAL_FILE');
    const raw=fs.readFileSync(physical),row={path:physical,bytes:raw.length,sha256:digest(raw)};
    if(expected&&(row.bytes!==expected.bytes||row.sha256!==expected.sha256))deny('PIN_MISMATCH');
    const old=pins.get(physical.toLowerCase());if(old&&JSON.stringify(old)!==JSON.stringify(row))deny('RACE');
    pins.set(physical.toLowerCase(),row);return raw;
  }
  const priorName=C.repo+'/tools/package6-document-intake-runtime-local-plan-r01.json';
  const prior=JSON.parse(pin(priorName));
  const exact={node:['0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4',86997320],
    java:['1f41cc782de7ddd8824376568f9011413d710cf225047906106d2a01a0e3f7a9',50016],
    powershell:['2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233',301360]};
  for(const [key,[sha256,bytes]]of Object.entries(exact))pin(prior[key],{sha256,bytes});
  pin(C.firestoreJar,{bytes:C.firestoreJarBytes,sha256:C.firestoreJarSha256});
  pin('C:/Windows/System32/conhost.exe',{bytes:1003520,sha256:'dd5c3514132d92052004d302c66c756ffb6beef572de6538b4fc55f62579eb11'});
  const jdk=JSON.parse(pin(C.repo+'/tools/package8-current-recovery-r01-jdk-provenance.json',{
    bytes:151136,sha256:'7e5ba7155d169ec1034190992bc597611fb1f02482be6306e846c98f191e15c9'}));
  if(jdk.fileCount!==486||jdk.extraFiles!==0||jdk.pins.length!==486)deny('JDK_CLOSURE');
  for(const row of jdk.pins)pin(row.path,row);pin(jdk.archive.path,jdk.archive);
  const historical=C.repo+'/PAL_CONTROL/';
  pin(historical+'PACKAGE_8_10_DIRECT_JAVA_INTERNAL_PORT_LOCAL_2026_10_24.json',{bytes:6170,sha256:'9e4f30cda21737609a7c60cb54eb3bfa87022d3c6d776c1762eefe384bfec8d4'});
  pin(historical+'PACKAGE_8_10_CANONICAL_FIELD_READ_DIRECT_PASS_2026_10_24.json',{bytes:4861,sha256:'ed319cf530ac2754baf3f4ee34d51dff0c2b83a6daecfad314d5117b892b9529'});
  const receipt=JSON.parse(pin('C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-firestore-host-r04/retained-source.json',{
    bytes:657554,sha256:'627b0eb5e754c4298eaaffd1418e83e6aa0f0ce545e2875098099753dded20ee'}));
  const savedIdentity=verifyRetainedSourceIdentity(receipt),live=buildRetainedProviderSourceManifest(),identity=verifyRetainedSourceIdentity(live);
  if(identity.identitySha256!==savedIdentity.identitySha256||live.root!==C.sdk+'/node_modules')deny('SDK_IDENTITY');
  for(const row of live.files)pin(live.root+'/'+row.path,row);
  pin(C.sdk+'/package.json');
  const seen=new Set();
  function closure(name){
    if(seen.has(name))return;seen.add(name);const raw=pin(name),text=raw.toString('utf8');
    if(!name.endsWith('.mjs'))return;
    for(const match of text.matchAll(/(?:\bfrom\s*|\bimport\s*)['"]([^'"\r\n]+)['"]/g)){
      const spec=match[1];if(spec.startsWith('node:'))continue;if(!spec.startsWith('.'))deny('STATIC_IMPORT');
      const child=normalize(path.resolve(path.dirname(name),spec));if(!child.startsWith(C.repo+'/'))deny('STATIC_ESCAPE');closure(child);
    }
  }
  for(const name of ['host.mjs','scope.mjs','plan.mjs','run.ps1'])closure(C.repo+'/tools/package8-connected-authoring-r04-'+name);
  const raw=pin(C.repo+'/PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R07.json',{bytes:647692,sha256:'f5388e028bc47c9943f55d01e98a1d4f45a4601a853f8baafaf792d2963f0662'}),source=loadConnectedAuthoringSource(raw);
  const record=JSON.parse(raw),inputs=record.provenance?.inputs;
  if(!Array.isArray(inputs)||inputs.length!==113)deny('CURRENT_INPUTS');
  const inputNames=new Set();
  for(const input of inputs){
    if(typeof input.path!=='string'||!/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/.test(input.path)||
      input.path.split('/').some(p=>p==='.'||p==='..')||inputNames.has(input.path))deny('CURRENT_INPUT_PATH');
    inputNames.add(input.path);pin(C.repo+'/'+input.path,input);
  }
  if(!inputNames.has('projects.html'))deny('CURRENT_APP_INPUT');
  const browserNames=Object.keys(record.provenance.browserImportClosure||{});
  if(browserNames.length!==8||browserNames.some(name=>!inputNames.has('assets/js/'+name)))deny('CURRENT_BROWSER_INPUTS');
  const hostBlockPath='tools/package8-project-signoff-block-r01.txt';
  if(!inputNames.has(hostBlockPath))deny('CURRENT_HOST_INPUT');
  const focusedTestPaths=['tests/package8-connected-authoring-r04-source.test.mjs',
    'tests/package8-submission-settlement.test.mjs','tests/package8-current-delivery-source-r07.test.mjs',
    'tests/daily-safety-signoff-page.test.mjs','tests/daily-safety-signoff-workspace.test.mjs',
    'tests/package8-connected-authoring-r04-invocation.test.ps1',
    'tests/daily-safety-revision-settlement-session.test.mjs','tests/daily-safety-signoff-view-settlement.test.mjs',
    'tests/daily-safety-operation-settlement-session.test.mjs','tests/daily-safety-completion-callable-candidate.test.mjs',
    'tests/helpers/daily-revision-completion-fixture.mjs'];
  for(const name of focusedTestPaths)pin(C.repo+'/'+name);
  const fixture=connectedAuthoringFixture(OWNER,source);
  const plan={schemaVersion:1,executionAttempt:'connected-authoring-r04',executionSupervisor:'tools/package8-connected-authoring-r04-run.ps1',
    root:C.root,project:C.project,backend:'FRESH_LOCAL_FIRESTORE_ONLY',version:C.version,sdk:C.sdk,
    hostMs:C.hostMs,supervisorMs:C.supervisorMs,matrixMs:C.matrixMs,closureMs:C.closureMs,node:prior.node,java:prior.java,powershell:prior.powershell,
    firestoreJar:C.firestoreJar,ports:{firestore:8095,webchannel:8096,websocket:9152},
    fixture:{records:14,creates:14,updates:0,cases:6,objects:0,deletes:0,maximumCallerOperations:12,collectionQueries:0},owner:OWNER,ownedPaths:fixture.manifest,cases:CONNECTED_AUTHORING_CASES,
    cleanup:'NONE_RETAIN_ALL_EVIDENCE',databasePersistence:false,finalSnapshot:{records:14,maximumBytes:C.snapshotBytes,file:'final-owned-records.json',source:'ALREADY_READ_FINAL_OWNED_ROWS'},rules:{firestore:FIRESTORE_RULES},files:[...pins.values()].sort((a,b)=>a.path.localeCompare(b.path)),
    consoleHelper:{path:'C:/Windows/System32/conhost.exe',maxProcesses:2,maxPerRuntimeRole:1,parentRoles:['HOST_NODE','FIRESTORE_JAVA'],creationWindowMs:2000,listenerAuthority:false},
    internalFirestoreListener:{count:1,host:'127.0.0.1',ownerRole:'FIRESTORE_JAVA',portAssignment:'OS_ASSIGNED_BY_GRPC_SERVER',nodeClientAccess:false,requireKernelIdentity:true},
    sdkSourceIdentity:identity.identitySha256,sdkFilesSha256:digest(JSON.stringify(live.files)),
    provenance:{retainedSourceFiles:live.files.length,retainedLinks:live.links.length,jdkFiles:486,
      liveManifestSha256:live.manifestSha256,excludedFiles:live.totals.skippedFiles,
      fullInstallationQualified:false,freshDependencyAudit:false,deferredResources:'PIN_BEFORE_LOAD_OR_READ_FAIL_CLOSED',
      staticClosure:[...seen].sort(),currentSourceFiles:82,currentSourceRecordSha256:digest(raw),currentInputCount:113,
      currentInputsSha256:digest(JSON.stringify(inputs)),currentAppInputs:inputs,
      browserInputCount:8,browserInputPaths:browserNames.map(name=>'assets/js/'+name).sort(),
      hostBlockInput:inputs.find(input=>input.path===hostBlockPath),projectsInput:record.provenance.projects,
      focusedTestPaths,qualificationSpecPinned:false,qualificationSpecReason:'EXPLANATORY_SPEC_REFERENCES_FINAL_PLAN_HASH_NOT_RUNTIME_INPUT',
      historicalRuntimePinsNotAcceptance:true},
    limits:{streamBytes:C.outputBytes,maximumOwnedRuntimeProcesses:2,maximumOsConsoleHelpers:2,automaticRetry:0,
      approvedPlanBytes:C.planBytes,hostMetadataBytes:C.metadataBytes,supervisorMetadataBytes:C.metadataBytes,totalMetadataBytes:1048576,totalEvidenceBytes:C.totalEvidenceBytes},
    executionContext:{executor:'Duke',requiresExactNewApproval:true,outsideCommandSandboxRequested:false,freshRootRequired:true,noInheritedCredentials:true},
    sourcePreparationComplete:true,approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',approved:false,approvalReady:false,executionStatus:'NOT_RUN',executionReady:false,
    nativeQualified:false,processShutdownProven:false,
    limitations:['Synthetic Auth only; no real browser, HTTP, Auth, client rules or cloud qualification.',
      'Fresh service-instance recovery is not an OS restart or durable restart-journal qualification.',
      'Six connected authoring/recovery cases only; old eight completion cases are not repeated.',
      'Current82 server source with synthetic identity, not real browser/Auth/HTTP acceptance.',
      'No database persistence/export. Ephemeral emulator state ends on shutdown; bounded final14-row local snapshot and results are retained.']};
  requireConnectedAuthoringPlan(plan);if(Buffer.byteLength(JSON.stringify(plan,null,2)+'\n')>C.planBytes)deny('PLAN_CAP');return plan;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  deny('PARENT_OWNS_FINAL_PLAN_GENERATION');
}
