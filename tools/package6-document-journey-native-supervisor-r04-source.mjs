// Source-only successor of the consumed R03 supervisor. Every process owner,
// guard, limit and shutdown operation remains byte-for-byte except the exact
// attempt/file identifiers and current application bundle pin listed below.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
export const JOURNEY_R04_SUPERVISOR_INPUT=Object.freeze({
  path:'tools/package6-document-journey-runtime-local-run-r03.ps1',bytes:40949,
  sha256:'6f80c559730d394964e6fa46fc712afc84ac3916a20884142e6066b2f64c065c'});
export const JOURNEY_R04_BUNDLE='4488b3135a1206e7b109ba281b3910568138ba630719f91f5bb5c9cba6c215b1';
const hash=value=>createHash('sha256').update(value).digest('hex');
const replacements=Object.freeze([
  ['pal-p6-document-journey-runtime-r03','pal-p6-document-journey-runtime-r04',1],
  ['package6-document-journey-runtime-local-host-r03.mjs','package6-document-journey-runtime-local-host-r04.mjs',1],
  ['package6-document-journey-runtime-local-scope-r03.mjs','package6-document-journey-runtime-local-scope-r04.mjs',1],
  ['package6-document-journey-runtime-local-run-r03.ps1','package6-document-journey-runtime-local-run-r04.ps1',2],
  ['document-journey-r03','document-journey-r04',1],
  ['package6-document-journey-native-supervisor-r03-source.mjs','package6-document-journey-native-supervisor-r04-source.mjs',1],
  ['f345046c620d2ccf1cfd090fde1d5edf4a2279ad4f34098ba267af0a970bc446',JOURNEY_R04_BUNDLE,1],
].map(Object.freeze));
export function buildDocumentJourneyNativeSupervisorR04Source(read=()=>readFileSync(new URL('./package6-document-journey-runtime-local-run-r03.ps1',import.meta.url))){
  const raw=read();
  if(!Buffer.isBuffer(raw)||raw.length!==JOURNEY_R04_SUPERVISOR_INPUT.bytes||hash(raw)!==JOURNEY_R04_SUPERVISOR_INPUT.sha256)throw Error('P6_JOURNEY_R04_SUPERVISOR_INPUT_PIN');
  let source=raw.toString('utf8');
  for(const [before,after,count]of replacements){
    if(source.split(before).length!==count+1)throw Error('P6_JOURNEY_R04_SUPERVISOR_SUBSTITUTION');
    source=source.replaceAll(before,after);
  }
  return Object.freeze({source,manifest:Object.freeze({
    scope:'NATIVE_WINDOWS_JOB_SOURCE_ONLY_FIRESTORE_LOCAL_AUTH_STORAGE_MODELED',executionAttempt:'document-journey-r04',
    bundleSha256:JOURNEY_R04_BUNDLE,sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),
    inputSha256:JOURNEY_R04_SUPERVISOR_INPUT.sha256,inputBytes:JOURNEY_R04_SUPERVISOR_INPUT.bytes,
    hostMs:210000,supervisorMs:240000,activeWatchdogMs:217000,successDrainMs:5000,
    jobStopMs:10000,postStopDrainMs:5000,postDisposeDrainMs:1000,hardWallClockBound:false,
    roles:Object.freeze(['HOST_NODE','FIRESTORE_JAVA']),fixedPorts:Object.freeze([8095,8096,9152]),reservedAbsentPort:8099,
    sourcePreparationComplete:true,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false,
    missing:Object.freeze(['REVIEWED_COMPLETE_CURRENT_ASSEMBLY_AND_EXACT_PLAN','EXACT_NEW_ONE_RUN_APPROVAL','NATIVE_QUALIFICATION_NOT_RUN','ACTUAL_AUTH_STORAGE_SCANNER_ACCEPTANCE'])
  })});
}
