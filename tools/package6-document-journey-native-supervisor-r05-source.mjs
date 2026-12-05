// Fresh local-only successor; consumed R04 bytes are never edited or rerun.
import {createHash} from 'node:crypto';
import {buildDocumentJourneyTerminalFailureSource} from './package6-document-journey-terminal-failure-source.mjs';
export const JOURNEY_R05_SUPERVISOR_EDITS=Object.freeze([
 ['pal-p6-document-journey-runtime-r04','pal-p6-document-journey-runtime-r05',1],
 ['package6-document-journey-runtime-local-host-r04.mjs','package6-document-journey-runtime-local-host-r05.mjs',1],
 ['package6-document-journey-runtime-local-scope-r04.mjs','package6-document-journey-runtime-local-scope-r05.mjs',1],
 ['package6-document-journey-runtime-local-run-r04.ps1','package6-document-journey-runtime-local-run-r05.ps1',2],
 ['document-journey-r04','document-journey-r05',1],
 ['package6-document-journey-native-supervisor-r04-source.mjs','package6-document-journey-native-supervisor-r05-source.mjs',1],
 ['240000','1500000',4],['210000','1440000',1],['217000','1477000',1]
].map(Object.freeze));
export function buildDocumentJourneyNativeSupervisorR05Source(){
 const prior=buildDocumentJourneyTerminalFailureSource();let source=prior.source;
 for(const [before,after,count]of JOURNEY_R05_SUPERVISOR_EDITS){
  if(source.split(before).length!==count+1)throw Error('P6_R05_SUPERVISOR_SHAPE');source=source.replaceAll(before,after);
 }
 return Object.freeze({source,manifest:Object.freeze({
  bundleSha256:'4488b3135a1206e7b109ba281b3910568138ba630719f91f5bb5c9cba6c215b1',
  sourceBytes:Buffer.byteLength(source),sourceSha256:createHash('sha256').update(source).digest('hex'),
  hostMs:1440000,supervisorMs:1500000,activeWatchdogMs:1477000,
  terminalFailureAfterCaptureFlush:true,successDrainMs:5000,jobStopMs:10000,postStopDrainMs:5000,postDisposeDrainMs:1000,
  hardWallClockBound:false,executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false
 })});
}
