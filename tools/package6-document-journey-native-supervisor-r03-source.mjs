import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {LOCK_RUNTIME_BUNDLE} from './package6-document-lock-runtime-source.mjs';
// Source-only successor. The consumed R02 artifact stays immutable; no native
// compilation, process launch, artifact materialization, cleanup or approval here.
export const JOURNEY_R03_SUPERVISOR_INPUT=Object.freeze({
 path:'tools/package6-document-journey-runtime-local-run-r02.ps1',bytes:40949,
 sha256:'709dcada8e2d6b17daf6b9a0bc42aae9a658e08a500af41a0f29d4cad13b8c98'});
const hash=s=>createHash('sha256').update(s).digest('hex');
const replacements=Object.freeze([
 ['pal-p6-document-journey-runtime-r02','pal-p6-document-journey-runtime-r03',1],
 ['package6-document-journey-runtime-local-host-r02.mjs','package6-document-journey-runtime-local-host-r03.mjs',1],
 ['package6-document-journey-runtime-local-scope-r02.mjs','package6-document-journey-runtime-local-scope-r03.mjs',1],
 ['package6-document-journey-runtime-local-run-r02.ps1','package6-document-journey-runtime-local-run-r03.ps1',2],
 ['document-journey-r02','document-journey-r03',1],
 ['package6-document-journey-native-supervisor-r02-source.mjs','package6-document-journey-native-supervisor-r03-source.mjs',1],
].map(Object.freeze));
export function buildDocumentJourneyNativeSupervisorR03Source(read=()=>readFileSync(new URL('./package6-document-journey-runtime-local-run-r02.ps1',import.meta.url))){
 const raw=read();
 if(!Buffer.isBuffer(raw)||raw.length!==JOURNEY_R03_SUPERVISOR_INPUT.bytes||hash(raw)!==JOURNEY_R03_SUPERVISOR_INPUT.sha256)throw Error('P6_JOURNEY_R03_SUPERVISOR_INPUT_PIN');
 let source=raw.toString('utf8');
 for(const [before,after,count] of replacements){
  if(source.split(before).length!==count+1)throw Error('P6_JOURNEY_R03_SUPERVISOR_SUBSTITUTION');
  source=source.replaceAll(before,after);
 }
 return Object.freeze({source,manifest:Object.freeze({
  scope:'NATIVE_WINDOWS_JOB_SOURCE_ONLY_FIRESTORE_LOCAL_AUTH_STORAGE_MODELED',
  executionAttempt:'document-journey-r03',bundleSha256:LOCK_RUNTIME_BUNDLE,sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),
  inputSha256:JOURNEY_R03_SUPERVISOR_INPUT.sha256,inputBytes:JOURNEY_R03_SUPERVISOR_INPUT.bytes,
  hostMs:210000,supervisorMs:240000,activeWatchdogMs:217000,successDrainMs:5000,
  jobStopMs:10000,postStopDrainMs:5000,postDisposeDrainMs:1000,hardWallClockBound:false,
  roles:Object.freeze(['HOST_NODE','FIRESTORE_JAVA']),fixedPorts:Object.freeze([8095,8096,9152]),reservedAbsentPort:8099,
  sourcePreparationComplete:true,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
  missing:Object.freeze(['EXACT_NEW_ONE_RUN_APPROVAL','NATIVE_QUALIFICATION_NOT_RUN','ACTUAL_AUTH_STORAGE_SCANNER_ACCEPTANCE'])
 })});
}
