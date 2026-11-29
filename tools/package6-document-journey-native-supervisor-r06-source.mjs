// Attempt identifiers only. Preserve consumed R05 runtime bounds and shutdown.
import fs from 'node:fs';import {createHash} from 'node:crypto';
import {buildDocumentJourneyNativeSupervisorR05Source} from './package6-document-journey-native-supervisor-r05-source.mjs';
export const JOURNEY_R06_SUPERVISOR_EDITS=Object.freeze([
 ['pal-p6-document-journey-runtime-r05','pal-p6-document-journey-runtime-r06',1],
 ['package6-document-journey-runtime-local-host-r05.mjs','package6-document-journey-runtime-local-host-r06.mjs',1],
 ['package6-document-journey-runtime-local-scope-r05.mjs','package6-document-journey-runtime-local-scope-r06.mjs',1],
 ['package6-document-journey-runtime-local-run-r05.ps1','package6-document-journey-runtime-local-run-r06.ps1',2],
 ['document-journey-r05','document-journey-r06',1],
 ['package6-document-journey-native-supervisor-r05-source.mjs','package6-document-journey-native-supervisor-r06-source.mjs',1]
].map(Object.freeze));
const hash=b=>createHash('sha256').update(b).digest('hex');
export function buildDocumentJourneyNativeSupervisorR06Source(){
 const raw=fs.readFileSync(new URL('./package6-document-journey-runtime-local-run-r05.ps1',import.meta.url)),prior=buildDocumentJourneyNativeSupervisorR05Source();
 if(raw.length!==41969||hash(raw)!=='339584b0ef9241c06d8f5f7274c38913a93d55a58b63e34a9c16f3f9a40a2861'||prior.source!==raw.toString())throw Error('P6_R06_SUPERVISOR_PIN');
 let source=raw.toString();for(const [before,after,count]of JOURNEY_R06_SUPERVISOR_EDITS){if(source.split(before).length!==count+1)throw Error('P6_R06_SUPERVISOR_SHAPE');source=source.replaceAll(before,after);}
 return Object.freeze({source,manifest:Object.freeze({...prior.manifest,executionAttempt:'document-journey-r06',sourceBytes:Buffer.byteLength(source),sourceSha256:hash(source),executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
