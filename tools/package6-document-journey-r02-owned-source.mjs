// Two synchronous READY forwarders only; derives exact R01 bytes without edits.
// Canonical's private frozen database/assertReady ports must retain health()
// before access, including owner scope and post-callback checks. No await cache.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const pin='a1c287c911489f782f0d4afca6aa7ab2c902ad6ccf0c967fb80a9f28cff27d15';
const hash=v=>createHash('sha256').update(v).digest('hex');
export function buildDocumentJourneyR02OwnedSource(read=()=>fs.readFileSync(new URL('./package6-document-journey-native-owned.mjs',import.meta.url))){
 const bytes=read();if(!Buffer.isBuffer(bytes)||bytes.length!==8702||hash(bytes)!==pin)throw Error('P6_JOURNEY_R02_OWNED_SOURCE_DENIED');
 let source=bytes.toString('utf8');
 for(const name of ['database','assertReady']){
  const before=`${name}(){scope();if(phase!=='READY')fail('READY');return canonical.${name}();}`;
  const after=`${name}(){if(phase!=='READY')fail('READY');return canonical.${name}();}`;
  if(source.split(before).length!==2)throw Error('P6_JOURNEY_R02_OWNED_SOURCE_DENIED');source=source.replace(before,after);
 }
 return Object.freeze({source,manifest:Object.freeze({inputSha256:pin,inputBytes:bytes.length,sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),exportName:'createDocumentJourneyOwnedRuntime',
  scope:'TWO_SYNCHRONOUS_READY_FORWARDERS_SOURCE_ONLY',requiredCanonicalContract:'Private frozen canonical database/assertReady calls health before return, including owner scope and post-callback checks',
  authorityChecksPerReadyBefore:5,authorityChecksPerReadyWithR02Controller:3,cacheVerdictsAcrossAwait:false,loaderSourceChanged:false,providerSourceChanged:false,
  nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false})});
}
