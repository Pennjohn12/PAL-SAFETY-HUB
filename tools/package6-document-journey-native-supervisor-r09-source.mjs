// Fresh identity only. Preserve consumed R08 bytes, time limits and owned shutdown.
import fs from 'node:fs';import {createHash} from 'node:crypto';
import {buildDocumentJourneyNativeSupervisorR08Source} from './package6-document-journey-native-supervisor-r08-source.mjs';
export const JOURNEY_R09_SUPERVISOR_EDITS=Object.freeze([
 ['pal-p6-document-journey-runtime-r08','pal-p6-document-journey-runtime-r09',1],
 ['package6-document-journey-runtime-local-host-r08.mjs','package6-document-journey-runtime-local-host-r09.mjs',1],
 ['package6-document-journey-runtime-local-scope-r08.mjs','package6-document-journey-runtime-local-scope-r09.mjs',1],
 ['package6-document-journey-runtime-local-run-r08.ps1','package6-document-journey-runtime-local-run-r09.ps1',2],
 ['document-journey-r08','document-journey-r09',1],
 ['package6-document-journey-native-supervisor-r08-source.mjs','package6-document-journey-native-supervisor-r09-source.mjs',1],
].map(Object.freeze));
const hash=b=>createHash('sha256').update(b).digest('hex');
export function buildDocumentJourneyNativeSupervisorR09Source(){
 const raw=fs.readFileSync(new URL('./package6-document-journey-runtime-local-run-r08.ps1',import.meta.url)),prior=buildDocumentJourneyNativeSupervisorR08Source();
 if(raw.length!==41969||hash(raw)!=='9a54d1482e97e74b249eec767c8b7476e88f6cd46f2f93ddcbc1ff3af6d3ca36'||prior.source!==raw.toString())throw Error('P6_R09_SUPERVISOR_PIN');
 let source=raw.toString();for(const [before,after,count]of JOURNEY_R09_SUPERVISOR_EDITS){if(source.split(before).length!==count+1)throw Error('P6_R09_SUPERVISOR_SHAPE');source=source.replaceAll(before,after);}
 return Object.freeze({source,manifest:Object.freeze({...prior.manifest,executionAttempt:'document-journey-r09',hostMs:2100000,supervisorMs:2160000,activeWatchdogMs:2137000,sourceBytes:Buffer.byteLength(source),sourceSha256:hash(source),executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
