// Inactive scope/assembly for the existing supervisor and complete intake runtime.
// No SDK, native construction, backend, socket, generated file or process on import.
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {buildDocumentJourneyNativeHostFactoriesSource} from './package6-document-journey-native-host-factories-source.mjs';
import {prepareDocumentJourneyNativeNetworkSource} from './package6-document-journey-native-network-source.mjs';
import {buildDocumentJourneyNativeClientSource} from './package6-document-journey-native-host-client-source.mjs';
import {buildDocumentJourneyR02ControllerSource} from './package6-document-journey-r02-controller-source.mjs';
import {buildDocumentJourneyR02OwnedSource} from './package6-document-journey-r02-owned-source.mjs';
import {buildDocumentJourneyR02SupportSource} from './package6-document-journey-r02-support-source.mjs';
import {buildDocumentJourneyBigIntIoSource} from './package6-document-journey-bigint-io-source.mjs';
export const JOURNEY_LOCAL_R03=Object.freeze({
  root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-journey-runtime-r03',
  repo:'C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB',
  project:'pal-safety-hub-staging',backend:'FRESH_LOCAL_FIRESTORE_ONLY',
  version:'f345046c620d2ccf1cfd090fde1d5edf4a2279ad4f34098ba267af0a970bc446',
  host:'127.0.0.1',firestore:8095,webchannel:8096,websocket:9152,http:0,
  hostMs:210000,supervisorMs:240000,streamBytes:2097152,
  firestoreJar:'C:/Users/JVPAN/.cache/firebase/emulators/cloud-firestore-emulator-v1.19.8.jar',
  firestoreJarBytes:63634791,firestoreJarSha256:'9d43599ed6151199e8d604dc87fac51218e49e5f3a48519b1ae560bbe5e3382d',
  firestoreRules:'56ec6b98364b77b0b81faf0c5a3e7057fc0b975cb6e7a76cbf1b6c26d68a78f3'
});
export const digest=value=>createHash('sha256').update(value).digest('hex');
export const normalize=value=>String(value).replaceAll('\\','/');
const denied=reason=>{throw Error('P6_JOURNEY_LOCAL_R03_'+reason);};
export function requireJourneyLocalPlanR03(plan){
  const c=JOURNEY_LOCAL_R03;
  if(!plan||plan.schemaVersion!==1||plan.executionAttempt!=='document-journey-r03'||
    plan.executionSupervisor!=='tools/package6-document-journey-runtime-local-run-r03.ps1'||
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
  for(const required of [plan.node,plan.java,plan.powershell,c.firestoreJar,c.repo+'/tools/package6-document-journey-native-supervisor-r03-source.mjs',
    ...['local-host-r03.mjs','local-scope-r03.mjs','local-plan-r03.mjs'].map(s=>c.repo+'/tools/package6-document-journey-runtime-'+s)]){
    if(typeof required!=='string'||!seen.has(required.toLowerCase()))denied('REQUIRED_PIN');
  }
  const jar=plan.files.find(r=>r.path===c.firestoreJar);
  if(jar.bytes!==c.firestoreJarBytes||jar.sha256!==c.firestoreJarSha256)denied('JAR_PIN');
  const supervisor=plan.supervisorGenerated;
  if(JSON.stringify(plan.diagnostics)!==JSON.stringify({file:'source-metrics.ndjson',maxRows:128,maxBytes:262144,content:'FIXED_ENUM_PHASE_COUNTS_MONOTONIC_TIMINGS_ONLY'}))denied('DIAGNOSTICS');
  if(supervisor?.verifyOwnPathAndHashBeforeRelease!==true)denied('SUPERVISOR_SELF_PIN');
  if(!supervisor||supervisor.sourceBuilder!=='tools/package6-document-journey-native-supervisor-r03-source.mjs'||supervisor.path!==c.repo+'/'+plan.executionSupervisor||supervisor.materializationRequiredBeforeLaunch!==true||supervisor.materialized!==false||!Number.isSafeInteger(supervisor.bytes)||supervisor.bytes<1||!/^[a-f0-9]{64}$/.test(supervisor.sha256))denied('SUPERVISOR_SOURCE');
  return plan;
}
export function journeyFirestoreArgumentsR03(plan){
  return ['-Duser.language=en','-Djava.net.preferIPv4Stack=true','-jar',plan.firestoreJar,
    '--host','127.0.0.1','--port','8095','--webchannel_port','8096','--websocket_port','9152',
    '--project_id',JOURNEY_LOCAL_R03.project,'--single_project_mode','true','--rules',JOURNEY_LOCAL_R03.root+'/candidate/firestore.p6.rules'];
}
export function prepareJourneyLocalGeneratedR03({startedAtMs}){
 const factory=buildDocumentJourneyNativeHostFactoriesSource(),network=prepareDocumentJourneyNativeNetworkSource({startedAtMs}),client=buildDocumentJourneyNativeClientSource();
 const support=buildDocumentJourneyR02SupportSource(),controller=buildDocumentJourneyR02ControllerSource(),owner=buildDocumentJourneyR02OwnedSource();
 const bigintIo=buildDocumentJourneyBigIntIoSource();if(bigintIo.manifest.root!==JOURNEY_LOCAL_R03.root)denied('BIGINT_ROOT');
 const raw={...factory.files,...support.files,...bigintIo.files,'package6-document-journey-native-controller.mjs':controller.source,'package6-document-journey-native-owned.mjs':owner.source,'journey-network.mjs':network.source,'journey-native-client.mjs':client.source};
 const planName='package6-document-flow-runtime-plan.mjs';
 if(raw[planName].split('pal-p6-document-journey-runtime-r01').length!==2)denied('PLAN_ROOT');
 raw[planName]=raw[planName].replace('pal-p6-document-journey-runtime-r01','pal-p6-document-journey-runtime-r03');
 const names=new Set(Object.keys(raw)),external=new Set(),files={};
 for(const [name,original]of Object.entries(raw)){
  files[name]=original.replace(/(^|[;\n])(import\s+[^;\n]+?\s+from\s+)(['"])(\.\.?\/[^'"]+)\3/g,(match,start,prefix,quote,spec)=>{
   if(spec.startsWith('./')&&names.has(spec.slice(2)))return match;
   const resolved=normalize(path.win32.resolve(JOURNEY_LOCAL_R03.repo+'/tools',spec));
   if(!resolved.startsWith(JOURNEY_LOCAL_R03.repo+'/')||!(/\.mjs$/.test(resolved)||resolved===JOURNEY_LOCAL_R03.repo+'/functions-public-intake/initial-scan-policy.js'))denied('GENERATED_IMPORT');
   external.add(resolved);return start+prefix+JSON.stringify(pathToFileURL(resolved).href);
  });
  if(!/^[a-z0-9.-]+\.mjs$/.test(name)||Buffer.byteLength(files[name])>262144)denied('GENERATED_FILE');
 }
 return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({factoryEntry:factory.manifest.factoryEntry,
  networkEntry:'journey-network.mjs',nativeClientEntry:'journey-native-client.mjs',externalHelpers:Object.freeze([...external].sort()),
  generatedFiles:Object.freeze(Object.entries(files).map(([name,text])=>Object.freeze({name,bytes:Buffer.byteLength(text),sha256:digest(text)}))),
  factory:{...factory.manifest,journalRoot:JOURNEY_LOCAL_R03.root},support:{...support.manifest,files:support.manifest.files.filter(row=>row.name==='package6-document-journey-native-direct-runner.mjs')},bigintIo:bigintIo.manifest,controller:controller.manifest,owner:owner.manifest,network:network.manifest,nativeClient:client.manifest,
  executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
