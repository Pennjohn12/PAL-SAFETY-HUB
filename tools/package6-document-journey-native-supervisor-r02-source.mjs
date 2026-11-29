import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {LOCK_RUNTIME_BUNDLE} from './package6-document-lock-runtime-source.mjs';
// Source-only successor. The consumed R01 artifact stays immutable; no native
// compilation, process launch, artifact materialization, cleanup or approval here.
export const JOURNEY_R02_SUPERVISOR_INPUT=Object.freeze({
 path:'tools/package6-document-journey-runtime-local-run-r01.ps1',bytes:40937,
 sha256:'45792dc00a6e564fb2978640465262df0f0b9dce59e6231d4a2ba28bc8a2ccdd'});
const hash=s=>createHash('sha256').update(s).digest('hex');
const replacements=Object.freeze([
 ['pal-p6-document-journey-runtime-r01','pal-p6-document-journey-runtime-r02',1],
 ['package6-document-journey-runtime-local-host.mjs','package6-document-journey-runtime-local-host-r02.mjs',1],
 ['package6-document-journey-runtime-local-scope.mjs','package6-document-journey-runtime-local-scope-r02.mjs',1],
 ['package6-document-journey-runtime-local-run-r01.ps1','package6-document-journey-runtime-local-run-r02.ps1',2],
 ['document-journey-r01','document-journey-r02',1],
 ['package6-document-journey-native-supervisor-source.mjs','package6-document-journey-native-supervisor-r02-source.mjs',1],
].map(Object.freeze));
export function buildDocumentJourneyNativeSupervisorR02Source(read=()=>readFileSync(new URL('./package6-document-journey-runtime-local-run-r01.ps1',import.meta.url))){
 const raw=read();
 if(!Buffer.isBuffer(raw)||raw.length!==JOURNEY_R02_SUPERVISOR_INPUT.bytes||hash(raw)!==JOURNEY_R02_SUPERVISOR_INPUT.sha256)throw Error('P6_JOURNEY_R02_SUPERVISOR_INPUT_PIN');
 let source=raw.toString('utf8');
 for(const [before,after,count] of replacements){
  if(source.split(before).length!==count+1)throw Error('P6_JOURNEY_R02_SUPERVISOR_SUBSTITUTION');
  source=source.replaceAll(before,after);
 }
 return Object.freeze({source,manifest:Object.freeze({
  scope:'NATIVE_WINDOWS_JOB_SOURCE_ONLY_FIRESTORE_LOCAL_AUTH_STORAGE_MODELED',
  executionAttempt:'document-journey-r02',bundleSha256:LOCK_RUNTIME_BUNDLE,sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),
  inputSha256:JOURNEY_R02_SUPERVISOR_INPUT.sha256,inputBytes:JOURNEY_R02_SUPERVISOR_INPUT.bytes,
  hostMs:210000,supervisorMs:240000,activeWatchdogMs:217000,successDrainMs:5000,
  jobStopMs:10000,postStopDrainMs:5000,postDisposeDrainMs:1000,hardWallClockBound:false,
  roles:Object.freeze(['HOST_NODE','FIRESTORE_JAVA']),fixedPorts:Object.freeze([8095,8096,9152]),reservedAbsentPort:8099,
  sourcePreparationComplete:true,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
  missing:Object.freeze(['EXACT_NEW_ONE_RUN_APPROVAL','NATIVE_QUALIFICATION_NOT_RUN','ACTUAL_AUTH_STORAGE_SCANNER_ACCEPTANCE'])
 })});
}
