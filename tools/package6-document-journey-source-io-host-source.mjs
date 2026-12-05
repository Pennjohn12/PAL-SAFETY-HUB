// Exact source adaptation only. Does not execute/import the consumed R03 host.
// A new scope, plan, supervisor and approval are required before any invocation.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const hash=value=>createHash('sha256').update(value).digest('hex');
const inputPin='6dce3b593c8c7d15ae2621f8eb0cf25ad157183d86de129d0558b48a8f7f7be8';
const marker="import {createDocumentJourneyR02Metrics} from './package6-document-journey-r02-metrics.mjs';";
const before='metrics=createDocumentJourneyR02Metrics({native:fs,nowNs:';
const after='metrics=createDocumentJourneyR02Metrics({native:createDocumentJourneyNativeSourceIo({nativeFs:fs}).io,nowNs:';
export function buildDocumentJourneySourceIoHostSource(read=()=>fs.readFileSync(new URL('./package6-document-journey-runtime-local-host-r03.mjs',import.meta.url))){
  const bytes=read();
  if(!Buffer.isBuffer(bytes)||bytes.length!==13441||hash(bytes)!==inputPin)throw Error('P6_JOURNEY_SOURCE_IO_HOST_PIN');
  let source=bytes.toString('utf8');
  if(source.split(marker).length!==2||source.split(before).length!==2)throw Error('P6_JOURNEY_SOURCE_IO_HOST_SHAPE');
  const newline=source.includes('\r\n')?'\r\n':'\n';
  source=source.replace(marker,marker+newline+"import {createDocumentJourneyNativeSourceIo} from './package6-document-journey-native-source-io.mjs';")
    .replace(before,after);
  return Object.freeze({source,manifest:Object.freeze({inputSha256:inputPin,inputBytes:bytes.length,sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),
    helper:'tools/package6-document-journey-native-source-io.mjs',changes:2,
    sourceGuardChanged:false,loaderChanged:false,checkCadenceChanged:false,cachedObservations:0,
    freshScopePlanSupervisorRequired:true,nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false})});
}
