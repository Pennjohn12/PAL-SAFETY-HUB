// Attempt identifiers only. Preserve consumed R06 runtime bounds and shutdown.
import fs from 'node:fs';import {createHash} from 'node:crypto';
import {buildDocumentJourneyNativeSupervisorR06Source} from './package6-document-journey-native-supervisor-r06-source.mjs';
export const JOURNEY_R07_SUPERVISOR_EDITS=Object.freeze([
 ['pal-p6-document-journey-runtime-r06','pal-p6-document-journey-runtime-r07',1],
 ['package6-document-journey-runtime-local-host-r06.mjs','package6-document-journey-runtime-local-host-r07.mjs',1],
 ['package6-document-journey-runtime-local-scope-r06.mjs','package6-document-journey-runtime-local-scope-r07.mjs',1],
 ['package6-document-journey-runtime-local-run-r06.ps1','package6-document-journey-runtime-local-run-r07.ps1',2],
 ['document-journey-r06','document-journey-r07',1],
 ['package6-document-journey-native-supervisor-r06-source.mjs','package6-document-journey-native-supervisor-r07-source.mjs',1]
].map(Object.freeze));
const hash=b=>createHash('sha256').update(b).digest('hex');
export function buildDocumentJourneyNativeSupervisorR07Source(){
 const raw=fs.readFileSync(new URL('./package6-document-journey-runtime-local-run-r06.ps1',import.meta.url)),prior=buildDocumentJourneyNativeSupervisorR06Source();
 if(raw.length!==41969||hash(raw)!=='2af1f8977a83e70ff35f471a215eb519ff2d131e30f75202c40f938ef968fedb'||prior.source!==raw.toString())throw Error('P6_R07_SUPERVISOR_PIN');
 let source=raw.toString();for(const [before,after,count]of JOURNEY_R07_SUPERVISOR_EDITS){if(source.split(before).length!==count+1)throw Error('P6_R07_SUPERVISOR_SHAPE');source=source.replaceAll(before,after);}
 return Object.freeze({source,manifest:Object.freeze({...prior.manifest,executionAttempt:'document-journey-r07',sourceBytes:Buffer.byteLength(source),sourceSha256:hash(source),executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false})});
}
