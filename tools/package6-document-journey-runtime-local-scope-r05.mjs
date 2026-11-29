// Inactive scope/assembly for the existing supervisor and complete intake runtime.
// No SDK, native construction, backend, socket, generated file or process on import.
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {prepareJourneyLocalGeneratedR04} from './package6-document-journey-runtime-local-scope-r04.mjs';




export const JOURNEY_LOCAL_R05=Object.freeze({
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r05',
  repo:'C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB',
  project:'pal-safety-hub-staging',backend:'FRESH_LOCAL_FIRESTORE_ONLY',
  version:'4488b3135a1206e7b109ba281b3910568138ba630719f91f5bb5c9cba6c215b1',
  host:'127.0.0.1',firestore:8095,webchannel:8096,websocket:9152,http:0,
  hostMs:1440000,supervisorMs:1500000,streamBytes:2097152,
  firestoreJar:'C:/Users/JVPAN/.cache/firebase/emulators/cloud-firestore-emulator-v1.19.8.jar',
  firestoreJarBytes:63634791,firestoreJarSha256:'9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d',
  firestoreRules:'56ec6b98364b77b0b81faf0c5a3e7057fc0b975cb6e7a76cbf1b6c26d68a78f3'
});
export const digest=value=>createHash('sha256').update(value).digest('hex');
export const normalize=value=>String(value).replaceAll('\\','/');
const denied=reason=>{throw Error('P6_JOURNEY_LOCAL_R05_'+reason);};
export function requireJourneyLocalPlanR05(plan){
  const c=JOURNEY_LOCAL_R05;
  if(!plan||plan.schemaVersion!==1||plan.executionAttempt!=='document-journey-r05'||
    plan.executionSupervisor!=='tools/package6-document-journey-runtime-local-run-r05.ps1'||
    plan.root!==c.root||plan.project!==c.project||plan.backend!==c.backend||plan.version!==c.version||
    plan.hostMs!==c.hostMs||plan.supervisorMs!==c.supervisorMs||plan.cleanup!=='NONE_RETAIN_ALL_EVIDENCE'||
    JSON.stringify(plan.ports)!==JSON.stringify({firestore:8095,webchannel:8096,websocket:9152,http:0})||
    JSON.stringify(plan.fixture)!==JSON.stringify({canonicalApplicationWrites:31,intakeSeedWrites:1,actorProfileCreates:3,modeledAuthCreates:3,canonicalPaths:13,auditPaths:8,canonicalStages:13,preAuthorityDenials:3,denialWrites:0,modeledObjects:2,nativeStorageOperations:0,deletes:0})||
    !Array.isArray(plan.files)||plan.files.length<20||plan.files.length>20000||
    plan.firestoreJar!==c.firestoreJar||typeof plan.rules?.firestore!=='string'||digest(plan.rules.firestore)!==c.firestoreRules)denied('PLAN');
  const seen=new Set();
  for(const row of plan.files){
    if(!row||typeof row.path!=='string'||!/^C:\//.test(row.path)||normalize(row.path)!==row.path||
      /\/(?:\.|\.\.)\//.test(row.path)||seen.has(row.path.toLowerCase())||
      !Number.isSafeInteger(row.bytes)||row.bytes<0||!/^[a-f0-9]{64}$/.test(row.sha256))denied('PIN_SHAPE');
    seen.add(row.path.toLowerCase());
  }
  for(const required of [plan.node,plan.java,plan.powershell,c.firestoreJar,c.repo+'/tools/package6-document-journey-native-supervisor-r05-source.mjs',
    ...['local-host-r05.mjs','local-scope-r05.mjs','local-plan-r05.mjs'].map(s=>c.repo+'/tools/package6-document-journey-runtime-'+s)]){
    if(typeof required!=='string'||!seen.has(required.toLowerCase()))denied('REQUIRED_PIN');
  }
  const jar=plan.files.find(r=>r.path===c.firestoreJar);
  if(jar.bytes!==c.firestoreJarBytes||jar.sha256!==c.firestoreJarSha256)denied('JAR_PIN');
  const supervisor=plan.supervisorGenerated;
  if(JSON.stringify(plan.diagnostics)!==JSON.stringify({file:'source-metrics.ndjson',maxRows:128,maxBytes:262144,content:'FIXED_ENUM_PHASE_COUNTS_MONOTONIC_TIMINGS_ONLY'}))denied('DIAGNOSTICS');
  if(JSON.stringify(plan.syntheticSessions)!==JSON.stringify({mode:'EXPLICIT_NAMED_MODEL_SIGN_INS',count:9,tokenLifetimeSeconds:600,mfaPolicyUnchanged:true,refreshDuringRequest:false,actualAuthCalls:0,scannerModelIssuances:1,scannerTokenLifetimeSeconds:600}))denied('MODEL_SESSION_SCOPE');
  if(supervisor?.verifyOwnPathAndHashBeforeRelease!==true)denied('SUPERVISOR_SELF_PIN');
  if(JSON.stringify(plan.sourceBudgetGate)!==JSON.stringify({phase:'RUNTIME_PREPARE_BEFORE_ACTOR_WRITES',samples:3,modeledScopeCalls:1418,reserveMs:120000,maxRemainingMs:1440000,estimateOnly:true,nativeUpperBoundProven:false}))denied('SOURCE_BUDGET_GATE');
  if(!supervisor||supervisor.sourceBuilder!=='tools/package6-document-journey-native-supervisor-r05-source.mjs'||supervisor.path!==c.repo+'/'+plan.executionSupervisor||supervisor.materializationRequiredBeforeLaunch!==true||supervisor.materialized!==false||!Number.isSafeInteger(supervisor.bytes)||supervisor.bytes<1||!/^[a-f0-9]{64}$/.test(supervisor.sha256))denied('SUPERVISOR_SOURCE');
  return plan;
}
export function journeyFirestoreArgumentsR05(plan){
  return ['-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',plan.firestoreJar,
    '--host','127.0.0.1','--port','8095','--webchannel_port','8096','--websocket_port','9152',
    '--project_id',JOURNEY_LOCAL_R05.project,'--single_project_mode','true','--rules',JOURNEY_LOCAL_R05.root+'/candidate/firestore.p6.rules'];
}
export function prepareJourneyLocalGeneratedR05({startedAtMs}){
 const prior=prepareJourneyLocalGeneratedR04({startedAtMs}),files={...prior.files},edits=[];
 const replace=(name,before,after,count=1)=>{
  if(files[name].split(before).length!==count+1)denied('SOURCE_SHAPE_'+name);
  files[name]=files[name].replaceAll(before,after);edits.push(Object.freeze({name,before,after,count}));
 };
 for(const name of ['package6-document-flow-runtime-plan.mjs','package6-document-journey-actor-io.mjs','package6-document-journey-native-journal-io.mjs'])
  replace(name,'pal-p6-document-journey-runtime-r04','pal-p6-document-journey-runtime-r05');
 // All owner/transport/receipt windows share the host window; per-RPC ten-second
 // deadlines and all application upload/approval/MFA durations stay unchanged.
 for(const [name,count]of [
  ['package6-document-lock-transport.generated.mjs',2],
  ['package6-document-journey-transport.generated.mjs',2],
  ['package6-document-journey-native-controller.mjs',2],
  ['package6-document-journey-native-owned.mjs',2],
  ['journey-native-client.mjs',1]])replace(name,'240000','1440000',count);
 replace('package6-document-journey-actor-ledger.mjs','notAfterMs-startedAtMs>300000','notAfterMs-startedAtMs>1440000');
 replace('journey-native-client.mjs','8640000000000000-600000','8640000000000000-1440000');
 replace('journey-native-client.mjs','Reflect.apply(fromMillis,Timestamp,[startedAtMs+180000])','Reflect.apply(fromMillis,Timestamp,[startedAtMs+1440000])');
 const driver='package6-document-journey-native-direct-runner.mjs';
 const sessionUrl=pathToFileURL(JOURNEY_LOCAL_R05.repo+'/tools/package6-document-journey-model-sessions-r05.mjs').href;
 const sessionImport='import {createJourneyModelSessionsR05,JOURNEY_MODEL_SIGN_INS_R05,installJourneyScannerModelR05} from '+JSON.stringify(sessionUrl)+';\n';
 files[driver]=sessionImport+files[driver];
 replace(driver,'const routes=loadDocumentHost(buildDocumentDownloadLockSource())(carrier),db=runtime.database();','const scannerSession=installJourneyScannerModelR05({fixture:f});const routes=loadDocumentHost(buildDocumentDownloadLockSource())(carrier),db=runtime.database();');
 replace(driver,"const stages=[],denials=[],purpose=","const sessions=createJourneyModelSessionsR05({fixture:f});sessions.begin('DENIALS');\n const stages=[],denials=[],purpose=");
 replace(driver,'const step=async(name,fn)=>{reportPhase(name);health();','const step=async(name,fn)=>{if(JOURNEY_MODEL_SIGN_INS_R05.includes(name))sessions.begin(name);reportPhase(name);health();');
 replace(driver,'return Object.freeze({stages:Object.freeze(stages),','return Object.freeze({scannerModelSession:scannerSession.complete(),modelSignIns:sessions.complete(),stages:Object.freeze(stages),');
 const externalHelpers=Object.freeze([...prior.manifest.externalHelpers,JOURNEY_LOCAL_R05.repo+'/tools/package6-document-journey-model-sessions-r05.mjs'].sort());
 return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({...prior.manifest,
  externalHelpers,generatedFiles:Object.freeze(Object.entries(files).map(([name,text])=>Object.freeze({name,bytes:Buffer.byteLength(text),sha256:digest(text)}))),
  factory:{...prior.manifest.factory,journalRoot:JOURNEY_LOCAL_R05.root},
  adaptation:Object.freeze({edits:Object.freeze(edits),sessionImport,ownerWindowMs:1440000,seedExpiryMs:1440000,explicitModelSignIns:9,productBundleUnchanged:true,perRpcTimeoutMs:10000}),
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
