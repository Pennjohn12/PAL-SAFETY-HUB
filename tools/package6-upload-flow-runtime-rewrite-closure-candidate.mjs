// Isolated SOURCE candidate only. Does not overwrite the pending SDK check's
// witness or pins. Native host/adoption/qualification require a separate batch.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
const PIN='589d3c4c71ab76b13802bb20de8f8dc4df590faed97e0c0b680e4fb3327ffb10';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const deny=()=>{throw Error('P6_UPLOAD_REWRITE_CLOSURE_SOURCE_DENIED');};
export function buildUploadRewriteClosureCandidate(read=()=>fs.readFileSync(new URL('./package6-upload-flow-runtime-rewrite-witness.mjs',import.meta.url))){
  const raw=read();if(!Buffer.isBuffer(raw)||raw.length!==5677||sha(raw)!==PIN)return deny();
  const original=raw.toString('utf8'),before='if(unsafe)throw denied();';
  if(original.split(before).length!==3||original.split('export function createUploadFlowRewriteWitness(').length!==2)return deny();
  const source=original.replaceAll(before,'if(unsafe||closed)throw denied();')
    .replace('export function createUploadFlowRewriteWitness(','export function createUploadFlowRewriteClosureCandidate(');
  new vm.Script(source.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,''));
  return Object.freeze({source,manifest:Object.freeze({baseSha256:PIN,sha256:sha(source),factory:'createUploadFlowRewriteClosureCandidate',
    closureChecksAdded:2,pendingOriginalModified:false,adopted:false,nativeQualified:false,executionReady:false,cleanupReady:false})});
}
