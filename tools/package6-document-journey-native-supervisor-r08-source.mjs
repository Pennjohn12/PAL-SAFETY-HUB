// Fresh time-bounded successor. Preserve consumed R07 bytes and owned shutdown.
import fs from 'node:fs';import {createHash} from 'node:crypto';
import {buildDocumentJourneyNativeSupervisorR07Source} from './package6-document-journey-native-supervisor-r07-source.mjs';
export const JOURNEY_R08_SUPERVISOR_EDITS=Object.freeze([
 ['pal-p6-document-journey-runtime-r07','pal-p6-document-journey-runtime-r08',1],
 ['package6-document-journey-runtime-local-host-r07.mjs','package6-document-journey-runtime-local-host-r08.mjs',1],
 ['package6-document-journey-runtime-local-scope-r07.mjs','package6-document-journey-runtime-local-scope-r08.mjs',1],
 ['package6-document-journey-runtime-local-run-r07.ps1','package6-document-journey-runtime-local-run-r08.ps1',2],
 ['document-journey-r07','document-journey-r08',1],
 ['package6-document-journey-native-supervisor-r07-source.mjs','package6-document-journey-native-supervisor-r08-source.mjs',1],
 ['1440000','2100000',1],['1500000','2160000',4],['1477000','2137000',1]
].map(Object.freeze));
const hash=b=>createHash('sha256').update(b).digest('hex');
export function buildDocumentJourneyNativeSupervisorR08Source(){
 const raw=fs.readFileSync(new URL('./package6-document-journey-runtime-local-run-r07.ps1',import.meta.url)),prior=buildDocumentJourneyNativeSupervisorR07Source();
 if(raw.length!==41969||hash(raw)!=='aea4068c032fa485ecf627940a70ce9729d6ab6c43723d624354743e1ede061b'||prior.source!==raw.toString())throw Error('P6_R08_SUPERVISOR_PIN');
 let source=raw.toString();for(const [before,after,count]of JOURNEY_R08_SUPERVISOR_EDITS){if(source.split(before).length!==count+1)throw Error('P6_R08_SUPERVISOR_SHAPE');source=source.replaceAll(before,after);}
 return Object.freeze({source,manifest:Object.freeze({...prior.manifest,executionAttempt:'document-journey-r08',hostMs:2100000,supervisorMs:2160000,activeWatchdogMs:2137000,sourceBytes:Buffer.byteLength(source),sourceSha256:hash(source),executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
