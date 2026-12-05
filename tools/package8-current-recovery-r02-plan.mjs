// Read-only preparation except explicit --write of this NEW proposal. No SDK load.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {C,digest,normalize,FIRESTORE_RULES,requireCurrentRecoveryPlan} from './package8-current-recovery-r02-scope.mjs';
import {buildRetainedProviderSourceManifest} from './package6-retained-provider-source.mjs';
import {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';
import {loadCurrentRecoverySource} from '../tests/security-emulator/current-recovery-r01-source-loader.mjs';
import {currentRecoveryFixture,CURRENT_RECOVERY_CASES} from '../tests/security-emulator/current-recovery-r01-fixture.mjs';
const deny=s=>{throw Error('P8_CURRENT_RECOVERY_PLAN_'+s);};
const OWNER='revision-933a7168f24d40cbbd8e5a19ec67d402';
export function buildCurrentRecoveryPlan(){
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
  for(const name of ['host.mjs','scope.mjs','plan.mjs','run.ps1'])closure(C.repo+'/tools/package8-current-recovery-r02-'+name);
  const raw=pin(C.repo+'/PAL_CONTROL/PACKAGE_8_CURRENT_SOURCE_R01.json'),source=loadCurrentRecoverySource(raw);
  const fixture=currentRecoveryFixture(OWNER,source);
  const plan={schemaVersion:1,executionAttempt:'current-recovery-r02',executionSupervisor:'tools/package8-current-recovery-r02-run.ps1',
    root:C.root,project:C.project,backend:'FRESH_LOCAL_FIRESTORE_ONLY',version:C.version,sdk:C.sdk,
    hostMs:C.hostMs,supervisorMs:C.supervisorMs,matrixMs:C.matrixMs,node:prior.node,java:prior.java,powershell:prior.powershell,
    firestoreJar:C.firestoreJar,ports:{firestore:8095,webchannel:8096,websocket:9152},
    fixture:{records:28,creates:28,updates:0,cases:8,objects:0,deletes:0},owner:OWNER,ownedPaths:fixture.manifest,cases:CURRENT_RECOVERY_CASES,
    cleanup:'NONE_RETAIN_ALL_EVIDENCE',databasePersistence:false,finalSnapshot:{records:28,maximumBytes:263168,file:'final-owned-records.json',source:'ALREADY_READ_FINAL_OWNED_ROWS'},rules:{firestore:FIRESTORE_RULES},files:[...pins.values()].sort((a,b)=>a.path.localeCompare(b.path)),
    consoleHelper:{path:'C:/Windows/System32/conhost.exe',maxProcesses:2,maxPerRuntimeRole:1,parentRoles:['HOST_NODE','FIRESTORE_JAVA'],creationWindowMs:2000,listenerAuthority:false},
    internalFirestoreListener:{count:1,host:'127.0.0.1',ownerRole:'FIRESTORE_JAVA',portAssignment:'OS_ASSIGNED_BY_GRPC_SERVER',nodeClientAccess:false,requireKernelIdentity:true},
    sdkSourceIdentity:identity.identitySha256,sdkFilesSha256:digest(JSON.stringify(live.files)),
    provenance:{retainedSourceFiles:live.files.length,retainedLinks:live.links.length,jdkFiles:486,
      liveManifestSha256:live.manifestSha256,excludedFiles:live.totals.skippedFiles,
      fullInstallationQualified:false,freshDependencyAudit:false,deferredResources:'PIN_BEFORE_LOAD_OR_READ_FAIL_CLOSED',
      staticClosure:[...seen].sort(),currentSourceFiles:69,currentSourceRecordSha256:digest(raw)},
    limits:{streamBytes:C.outputBytes,maximumOwnedRuntimeProcesses:2,maximumOsConsoleHelpers:2,automaticRetry:0},
    executionContext:{executor:'JR',requiresExactNewApproval:true,outsideCommandSandboxRequested:true,freshRootRequired:true,noInheritedCredentials:true},
    sourcePreparationComplete:true,approvalStatus:'REQUIRES_NEW_EXACT_USER_APPROVAL',executionStatus:'NOT_RUN',executionReady:false,
    nativeQualified:false,processShutdownProven:false,
    limitations:['Synthetic Auth only; no real browser, HTTP, Auth, client rules or cloud qualification.',
      'Fresh service-instance recovery is not an OS restart or durable restart-journal qualification.',
      'Contention requires actual backend retry and both absent reads; timeout fails without automatic retry.',
      'Current69 source only. Separate delivery-extension candidate is not covered.',
      'No database persistence/export. Ephemeral emulator state ends on shutdown; bounded final28-row local snapshot and results are retained.']};
  requireCurrentRecoveryPlan(plan);return plan;
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  if(process.argv.length!==3||process.argv[2]!=='--write')deny('ARGS');
  const plan=buildCurrentRecoveryPlan(),out=C.repo+'/tools/package8-current-recovery-r02-plan.json';
  fs.writeFileSync(out,JSON.stringify(plan,null,2)+'\n',{flag:'wx'});
  process.stdout.write(JSON.stringify({prepared:true,files:plan.files.length,ownedPaths:plan.ownedPaths.length,sdkFiles:plan.provenance.retainedSourceFiles,execution:'NOT_RUN'})+'\n');
}
