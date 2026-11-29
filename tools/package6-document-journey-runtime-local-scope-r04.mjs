// Inactive scope/assembly for the existing supervisor and complete intake runtime.
// No SDK, native construction, backend, socket, generated file or process on import.
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {buildDocumentJourneyCurrentOwnerSource} from './package6-document-journey-current-owner-source.mjs';
import {prepareDocumentJourneyNativeNetworkSource} from './package6-document-journey-native-network-source.mjs';
import {buildDocumentJourneyNativeClientSource} from './package6-document-journey-native-host-client-source.mjs';




export const JOURNEY_LOCAL_R04=Object.freeze({
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r04',
  repo:'C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB',
  project:'pal-safety-hub-staging',backend:'FRESH_LOCAL_FIRESTORE_ONLY',
  version:'4488b3135a1206e7b109ba281b3910568138ba630719f91f5bb5c9cba6c215b1',
  host:'127.0.0.1',firestore:8095,webchannel:8096,websocket:9152,http:0,
  hostMs:210000,supervisorMs:240000,streamBytes:2097152,
  firestoreJar:'C:/Users/JVPAN/.cache/firebase/emulators/cloud-firestore-emulator-v1.19.8.jar',
  firestoreJarBytes:63634791,firestoreJarSha256:'9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d',
  firestoreRules:'56ec6b98364b77b0b81faf0c5a3e7057fc0b975cb6e7a76cbf1b6c26d68a78f3'
});
export const digest=value=>createHash('sha256').update(value).digest('hex');
export const normalize=value=>String(value).replaceAll('\\','/');
const denied=reason=>{throw Error('P6_JOURNEY_LOCAL_R04_'+reason);};
export function requireJourneyLocalPlanR04(plan){
  const c=JOURNEY_LOCAL_R04;
  if(!plan||plan.schemaVersion!==1||plan.executionAttempt!=='document-journey-r04'||
    plan.executionSupervisor!=='tools/package6-document-journey-runtime-local-run-r04.ps1'||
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
  for(const required of [plan.node,plan.java,plan.powershell,c.firestoreJar,c.repo+'/tools/package6-document-journey-native-supervisor-r04-source.mjs',
    ...['local-host-r04.mjs','local-scope-r04.mjs','local-plan-r04.mjs'].map(s=>c.repo+'/tools/package6-document-journey-runtime-'+s)]){
    if(typeof required!=='string'||!seen.has(required.toLowerCase()))denied('REQUIRED_PIN');
  }
  const jar=plan.files.find(r=>r.path===c.firestoreJar);
  if(jar.bytes!==c.firestoreJarBytes||jar.sha256!==c.firestoreJarSha256)denied('JAR_PIN');
  const supervisor=plan.supervisorGenerated;
  if(JSON.stringify(plan.diagnostics)!==JSON.stringify({file:'source-metrics.ndjson',maxRows:128,maxBytes:262144,content:'FIXED_ENUM_PHASE_COUNTS_MONOTONIC_TIMINGS_ONLY'}))denied('DIAGNOSTICS');
  if(supervisor?.verifyOwnPathAndHashBeforeRelease!==true)denied('SUPERVISOR_SELF_PIN');
  if(JSON.stringify(plan.sourceBudgetGate)!==JSON.stringify({phase:'RUNTIME_PREPARE_BEFORE_ACTOR_WRITES',samples:3,modeledScopeCalls:1418,reserveMs:30000,maxRemainingMs:180000,estimateOnly:true,nativeUpperBoundProven:false}))denied('SOURCE_BUDGET_GATE');
  if(!supervisor||supervisor.sourceBuilder!=='tools/package6-document-journey-native-supervisor-r04-source.mjs'||supervisor.path!==c.repo+'/'+plan.executionSupervisor||supervisor.materializationRequiredBeforeLaunch!==true||supervisor.materialized!==false||!Number.isSafeInteger(supervisor.bytes)||supervisor.bytes<1||!/^[a-f0-9]{64}$/.test(supervisor.sha256))denied('SUPERVISOR_SOURCE');
  return plan;
}
export function journeyFirestoreArgumentsR04(plan){
  return ['-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',plan.firestoreJar,
    '--host','127.0.0.1','--port','8095','--webchannel_port','8096','--websocket_port','9152',
    '--project_id',JOURNEY_LOCAL_R04.project,'--single_project_mode','true','--rules',JOURNEY_LOCAL_R04.root+'/candidate/firestore.p6.rules'];
}
export function prepareJourneyLocalGeneratedR04({startedAtMs}){
 const factory=buildDocumentJourneyCurrentOwnerSource(),network=prepareDocumentJourneyNativeNetworkSource({startedAtMs}),priorClient=buildDocumentJourneyNativeClientSource();
 const before='officeUid,adminUid,employeeUid,factories,assertScope:scope,now});';
 if(priorClient.source.split(before).length!==2)denied('CLIENT_REPORT_SHAPE');
 const clientSource=priorClient.source.replace(before,'officeUid,adminUid,employeeUid,factories,assertScope:scope,now,report});');
 const client={source:clientSource,manifest:{...priorClient.manifest,sourceSha256:digest(clientSource),sourceBytes:Buffer.byteLength(clientSource),ownerPhaseReporting:true}};
 const raw={...factory.files,'journey-network.mjs':network.source,'journey-native-client.mjs':client.source};
 // ea173568 changed exactly the synthetic quarantine path assertion to admit
 // certification too. Its exact inverse reproduces the old fixture hash.
 // Keep the consumed runner/helper untouched and pin the reviewed current bytes.
 const runnerName='package6-document-journey-native-direct-runner.mjs';
 const oldFixture='b89800e04eeb259f8e02f8e8f0a52fdb8c0925c993e5f18f9b11b901a7f65bcf';
 if(raw[runnerName].split(oldFixture).length!==2)denied('CURRENT_FIXTURE_PIN_SHAPE');
 raw[runnerName]=raw[runnerName].replace(oldFixture,'46d9624ceef635782c08cf458be472f44388726a73f59582f03faff202337d9a');
 for(const name of ['package6-document-flow-runtime-plan.mjs','package6-document-journey-actor-io.mjs','package6-document-journey-native-journal-io.mjs']){
   if(raw[name].split('pal-p6-document-journey-current-source-only').length!==2)denied('CURRENT_ROOT');
   raw[name]=raw[name].replace('pal-p6-document-journey-current-source-only','pal-p6-document-journey-runtime-r04');
 }
 const names=new Set(Object.keys(raw)),external=new Set(),files={};
 for(const [name,original]of Object.entries(raw)){
  files[name]=original.replace(/(^|[;\n])(import\s+[^;\n]+?\s+from\s+)(['"])(\.\.?\/[^'"]+)\3/g,(match,start,prefix,quote,spec)=>{
   if(spec.startsWith('./')&&names.has(spec.slice(2)))return match;
   const resolved=normalize(path.win32.resolve(JOURNEY_LOCAL_R04.repo+'/tools',spec));
   if(!resolved.startsWith(JOURNEY_LOCAL_R04.repo+'/')||!(/\.mjs$/.test(resolved)||resolved===JOURNEY_LOCAL_R04.repo+'/functions-public-intake/initial-scan-policy.js'))denied('GENERATED_IMPORT');
   external.add(resolved);return start+prefix+JSON.stringify(pathToFileURL(resolved).href);
  });
  if(!/^[a-z0-9.-]+\.mjs$/.test(name)||Buffer.byteLength(files[name])>262144)denied('GENERATED_FILE');
 }
 return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({factoryEntry:factory.manifest.factoryEntry,
  networkEntry:'journey-network.mjs',nativeClientEntry:'journey-native-client.mjs',externalHelpers:Object.freeze([...external].sort()),
  generatedFiles:Object.freeze(Object.entries(files).map(([name,text])=>Object.freeze({name,bytes:Buffer.byteLength(text),sha256:digest(text)}))),
  factory:{...factory.manifest,journalRoot:JOURNEY_LOCAL_R04.root},network:network.manifest,nativeClient:client.manifest,
  sourceIo:'PINNED_NODE_WINDOWS_REALPATH_NATIVE_WITH_ALL_EXISTING_POSTFLIGHT_CHECKS',
  performanceQualification:'UNRUN_GATED_BEFORE_WRITES',
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
