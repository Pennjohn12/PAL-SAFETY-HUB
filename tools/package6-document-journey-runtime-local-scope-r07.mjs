// Inactive scope/assembly for the existing supervisor and complete intake runtime.
// No SDK, native construction, backend, socket, generated file or process on import.
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {prepareJourneyLocalGeneratedR06,projectJourneyLifecycleEvidence} from './package6-document-journey-runtime-local-scope-r06.mjs';
import {adaptJourneyTransactionReads} from './package6-document-journey-transaction-read-source.mjs';
export {projectJourneyLifecycleEvidence};
import {types} from 'node:util';




export const JOURNEY_LOCAL_R07=Object.freeze({
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r07',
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
const denied=reason=>{throw Error('P6_JOURNEY_LOCAL_R07_'+reason);};
export function requireJourneyLocalPlanR07(plan){
  const c=JOURNEY_LOCAL_R07;
  if(!plan||plan.schemaVersion!==1||plan.executionAttempt!=='document-journey-r07'||
    plan.executionSupervisor!=='tools/package6-document-journey-runtime-local-run-r07.ps1'||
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
  for(const required of [plan.node,plan.java,plan.powershell,c.firestoreJar,c.repo+'/tools/package6-document-journey-native-supervisor-r07-source.mjs',
    ...['local-host-r07.mjs','local-scope-r07.mjs','local-plan-r07.mjs'].map(s=>c.repo+'/tools/package6-document-journey-runtime-'+s)]){
    if(typeof required!=='string'||!seen.has(required.toLowerCase()))denied('REQUIRED_PIN');
  }
  const jar=plan.files.find(r=>r.path===c.firestoreJar);
  if(jar.bytes!==c.firestoreJarBytes||jar.sha256!==c.firestoreJarSha256)denied('JAR_PIN');
  const supervisor=plan.supervisorGenerated;
  if(JSON.stringify(plan.diagnostics)!==JSON.stringify({file:'source-metrics.ndjson',maxRows:128,maxBytes:262144,content:'FIXED_ENUM_PHASE_COUNTS_MONOTONIC_TIMINGS_ONLY'}))denied('DIAGNOSTICS');
  if(JSON.stringify(plan.syntheticSessions)!==JSON.stringify({mode:'EXPLICIT_NAMED_MODEL_SIGN_INS',count:9,tokenLifetimeSeconds:600,mfaPolicyUnchanged:true,refreshDuringRequest:false,actualAuthCalls:0,scannerModelIssuances:1,scannerTokenLifetimeSeconds:600}))denied('MODEL_SESSION_SCOPE');
  if(JSON.stringify(plan.modelCarrier)!==JSON.stringify({installScannerBeforeNativeFreeze:true,driverRequiresFrozenCarrier:true,sessionTransfer:'EXPLICIT_HOST_ARGUMENT'}))denied('MODEL_CARRIER');
  if(JSON.stringify(plan.transportReadIdentity)!==JSON.stringify({transactionTag:'SHARED',attemptTag:'ONE_PER_READ',completedStartRequired:true,distinctDocumentsRequired:true,stableContinuationTokenRequired:true,queryRestartAllowed:false,automaticRetryAllowed:false}))denied('TRANSPORT_READ_IDENTITY');
  if(supervisor?.verifyOwnPathAndHashBeforeRelease!==true)denied('SUPERVISOR_SELF_PIN');
  if(JSON.stringify(plan.sourceBudgetGate)!==JSON.stringify({phase:'RUNTIME_PREPARE_BEFORE_ACTOR_WRITES',samples:3,modeledScopeCalls:1418,reserveMs:120000,maxRemainingMs:1440000,estimateOnly:true,nativeUpperBoundProven:false}))denied('SOURCE_BUDGET_GATE');
  if(!supervisor||supervisor.sourceBuilder!=='tools/package6-document-journey-native-supervisor-r07-source.mjs'||supervisor.path!==c.repo+'/'+plan.executionSupervisor||supervisor.materializationRequiredBeforeLaunch!==true||supervisor.materialized!==false||!Number.isSafeInteger(supervisor.bytes)||supervisor.bytes<1||!/^[a-f0-9]{64}$/.test(supervisor.sha256))denied('SUPERVISOR_SOURCE');
  return plan;
}
export function journeyFirestoreArgumentsR07(plan){
  return ['-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',plan.firestoreJar,
    '--host','127.0.0.1','--port','8095','--webchannel_port','8096','--websocket_port','9152',
    '--project_id',JOURNEY_LOCAL_R07.project,'--single_project_mode','true','--rules',JOURNEY_LOCAL_R07.root+'/candidate/firestore.p6.rules'];
}
export function prepareJourneyLocalGeneratedR07({startedAtMs}){
 const prior=prepareJourneyLocalGeneratedR06({startedAtMs}),files={...prior.files},edits=[];
 const replace=(name,before,after)=>{if(files[name].split(before).length!==2)denied('SOURCE_SHAPE');files[name]=files[name].replace(before,()=>after);edits.push(Object.freeze({name,before,after,count:1}));};
 for(const name of ['package6-document-flow-runtime-plan.mjs','package6-document-journey-actor-io.mjs','package6-document-journey-native-journal-io.mjs'])replace(name,'pal-p6-document-journey-runtime-r06','pal-p6-document-journey-runtime-r07');
 const name='package6-document-journey-transport.generated.mjs',transport=adaptJourneyTransactionReads(files[name]);files[name]=transport.source;
 for(const edit of transport.edits)edits.push(Object.freeze({name,...edit,count:1}));
 return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({...prior.manifest,
  generatedFiles:Object.freeze(Object.entries(files).map(([name,text])=>Object.freeze({name,bytes:Buffer.byteLength(text),sha256:digest(text)}))),
  factory:{...prior.manifest.factory,journalRoot:JOURNEY_LOCAL_R07.root},
  adaptation:Object.freeze({edits:Object.freeze(edits),transactionTagScope:'DISTINCT_DOCUMENTS_AFTER_COMPLETED_START',nativeRequestResponseAssociationProven:false}),
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
