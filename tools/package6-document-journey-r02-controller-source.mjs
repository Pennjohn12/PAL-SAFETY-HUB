// Source-only successor of the exact R01 plan-pinned controller. No mutation of
// R01 sources/evidence, SDK evaluation, runtime assembly or native operation.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const pin='dd88b1b2f101828efa287ca1ea87edf5ded5c6335fd25fa08461961231c886e1';
const hash=value=>createHash('sha256').update(value).digest('hex');
const before="function health(){scope();if(transport&&transport.assertCurrent()!==true)fail('TRANSPORT');for(const c of [host,ledger,journal,seedJournal,binding])if(c){const d=c.diagnostic();if(d.unsafe||d.closed)fail('COMPONENT');}scope();}";
const after="function health(){if(transport){if(transport.assertCurrent()!==true)fail('TRANSPORT');}else scope();for(const c of [host,ledger,journal,seedJournal,binding])if(c){const d=c.diagnostic();if(d.unsafe||d.closed)fail('COMPONENT');}scope();}";
export function buildDocumentJourneyR02ControllerSource(read=()=>fs.readFileSync(new URL('./package6-document-journey-native-controller.mjs',import.meta.url))){
 const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length!==12771||hash(bytes)!==pin)throw Error('P6_JOURNEY_R02_CONTROLLER_SOURCE_DENIED');
 const original=bytes.toString('utf8');if(original.split(before).length!==2)throw Error('P6_JOURNEY_R02_CONTROLLER_SOURCE_DENIED');
 const source=original.replace(before,after);
 return Object.freeze({source,manifest:Object.freeze({inputSha256:pin,inputBytes:bytes.length,sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),
  exportName:'createDocumentJourneyNativeController',scope:'SINGLE_HEALTH_ENTRY_CHECK_CONSOLIDATION_SOURCE_ONLY',
  requiredTransportContract:'assertCurrent synchronously checks controller scope before backend callback, then terminal/backend/channel/hook postflight',
  authorityChecksPerHealthBefore:4,authorityChecksPerHealthAfter:3,
  cacheVerdictsAcrossAwait:false,loaderSourceChanged:false,providerSourceChanged:false,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false})});
}
