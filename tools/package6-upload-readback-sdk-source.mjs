// Future one-run SOURCE preparation. Does not execute native code or create IO.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P6_READBACK_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return deny();return s.replace(a,()=>b);};
export function buildUploadReadbackSdkSource(read=name=>fs.readFileSync(new URL('./'+name,import.meta.url))){
  const specs=[['package6-upload-methods-r04-check.mjs',19006,'fc3bff5622b9a0a4396e84af4fa15d566aedaf50bc4bb5ba3c8931afa906fb3a'],
    ['package6-upload-methods-r04-proof.ps1',7988,'a23f3a67ac02606c9eab297e1dfbec3670103f7e5d0d359002ecf23b2c08241c'],
    ['package6-upload-methods-r04-run.ps1',16485,'b6b136884168295663ce6dd347799fa34501cda23467b76ca72f6e15ccd2efc8']];
  const raw=specs.map(([p,n,h])=>{const b=read(p);if(b.length!==n||sha(b)!==h)return deny();return b.toString();});
  const root=s=>s.replaceAll('pal-p6-upload-methods-sdk-r04','pal-p6-upload-readback-sdk-r01');
  let child=root(raw[0]);
  const oldImports="import {qualifyUploadCopyClosureMethod} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-flow-runtime-storage-closure-qualifier.mjs';\nimport {qualifyUploadOwnedMethods} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-flow-runtime-owned-method-qualifier.mjs';";
  child=once(child,oldImports,"import {qualifyUploadReadbackMethods} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-readback-sdk-qualifier.mjs';");
  child=once(child,"await qualifyUploadCopyClosureMethod({apps,storage,Timestamp:firestore.Timestamp,syntheticCredential:credential});\n      await qualifyUploadOwnedMethods({apps,storage,Timestamp:firestore.Timestamp,syntheticCredential:credential});",
    'await qualifyUploadReadbackMethods({apps,storage,Timestamp:firestore.Timestamp,syntheticCredential:credential});');
  const oldDetail=child.split('\n').filter(line=>line.includes('(/^P6_UPLOAD_COPY_CLOSURE_PRIMARY_'));
  if(oldDetail.length!==1)return deny();
  child=once(child,oldDetail[0],"      /^P6_UPLOAD_READBACK_PRIMARY_(INITIAL|APP|PROVIDER|SOURCE_READ|SCAN_READ|BINDING_CLOSE|STREAM_CLOSE|NONE)\\|CLOSURE_(PASS|FAILED)\\|ASSERTION_(INITIAL|INSTANCE|BIND|READ|METADATA_REQUEST|METADATA_CALLBACK|STREAM_REQUEST|STREAM_RESPONSE|RESULT)$/.test(d.value))detail='|'+d.value;");
  const oldResult='METHOD_CASES_5|INTERCEPTED_REPLIES_4|STREAM_BYTES_9|CONTINUATION_DENIAL_1|CANCEL_DENIAL_1|';
  const result='READBACK_CASES_2|METADATA_REPLIES_4|STREAM_REPLIES_2|STREAM_BYTES_18|';
  child=once(child,oldResult,result).replaceAll('P6_UPLOAD_METHODS','P6_UPLOAD_READBACK').replaceAll('--approved-p6-upload-methods-sdk','--approved-p6-upload-readback-sdk');
  const proof=root(raw[1]);
  let runner=root(raw[2]).replaceAll('ApprovedP6UploadMethodsSdkCheck','ApprovedP6UploadReadbackSdkCheck')
    .replaceAll('P6_UPLOAD_METHODS','P6_UPLOAD_READBACK').replaceAll('--approved-p6-upload-methods-sdk','--approved-p6-upload-readback-sdk');
  for(const suffix of ['check.mjs','proof.ps1','run.ps1'])runner=runner.replaceAll('package6-upload-methods-r04-'+suffix,'package6-upload-readback-sdk-'+suffix);
  runner=once(runner,oldResult.replaceAll('|','\\|'),result.replaceAll('|','\\|'));
  runner=once(runner,"19006 '"+specs[0][2]+"'",`${Buffer.byteLength(child)} '${sha(child)}'`);
  const oldProof="7988 '"+specs[1][2]+"'";if(runner.split(oldProof).length!==3)return deny();runner=runner.replaceAll(oldProof,`${Buffer.byteLength(proof)} '${sha(proof)}'`);
  const added=['package6-upload-readback-sdk-qualifier.mjs','package6-upload-flow-runtime-owned-readback.mjs'].map(p=>{const b=read(p);if(b.length>16384)return deny();return {path:'tools/'+p,bytes:b.length,sha256:sha(b)};});
  const pins=added.map(row=>`    Require-OwnedFile (Join-Path $repo '${row.path.replaceAll('/','\\')}') ${row.bytes} '${row.sha256}'`).join('\n');
  runner=once(runner,'  function Require-ReviewSources {','  function Require-ReviewSources {\n'+pins);
  return Object.freeze({child,proof,runner,added:Object.freeze(added),files:Object.freeze([
    {path:'tools/package6-upload-readback-sdk-check.mjs',bytes:Buffer.byteLength(child),sha256:sha(child)},
    {path:'tools/package6-upload-readback-sdk-proof.ps1',bytes:Buffer.byteLength(proof),sha256:sha(proof)},
    {path:'tools/package6-upload-readback-sdk-run.ps1',bytes:Buffer.byteLength(runner),sha256:sha(runner)}]),executed:false});
}
