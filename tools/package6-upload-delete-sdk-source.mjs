// Source-only derivative of the exact consumed readback runner. Never invokes
// a process/SDK, creates an evidence root or consumes an execution approval.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_DELETE_SDK_SOURCE_DENIED');};
const once=(source,before,after)=>{if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);};
const BASE=[['check.mjs',18601,'a6c0fa463cdf3e8b2286918c33831ed7714af810e4bc55b5c7f68f7d4d1c4688'],
  ['proof.ps1',7989,'535f56761d70ab57f878cadcd01abadc84ca0d3cc6eb9273747dc3b12b7c62dc'],
  ['run.ps1',16808,'3e385de3dbe962fc559ecbab3b10bb4dbb8a7a9ac344d4e748c0757420800159']];
export function buildUploadDeleteSdkSource(read=name=>fs.readFileSync(new URL('./'+name,import.meta.url))){
  const raw=BASE.map(([suffix,size,hash])=>{const value=read('package6-upload-readback-sdk-'+suffix);if(!Buffer.isBuffer(value)||value.length!==size||sha(value)!==hash)return deny();return value.toString();});
  const replace=source=>source.replaceAll('package6-upload-readback-sdk','package6-upload-delete-sdk')
    .replaceAll('pal-p6-upload-readback-sdk-r01','pal-p6-upload-delete-sdk-r02')
    .replaceAll('P6_UPLOAD_READBACK','P6_UPLOAD_DELETE').replaceAll('ApprovedP6UploadReadbackSdkCheck','ApprovedP6UploadDeleteSdkCheck')
    .replaceAll('--approved-p6-upload-readback-sdk','--approved-p6-upload-delete-sdk').replaceAll('qualifyUploadReadbackMethods','qualifyUploadDeleteMethods');
  let child=replace(raw[0]);
  child=once(child,'(INITIAL|APP|PROVIDER|SOURCE_READ|SCAN_READ|BINDING_CLOSE|STREAM_CLOSE|NONE)',
    '(INITIAL|APP|PROVIDER|SOURCE_DELETE|SCAN_DELETE|BINDING_CLOSE|NONE)');
  child=once(child,'(INITIAL|INSTANCE|BIND|READ|METADATA_REQUEST|METADATA_CALLBACK|STREAM_REQUEST|STREAM_RESPONSE|RESULT)',
    '(INITIAL|INSTANCE|BIND|REMOVE|RESULT|AUTH_CONTEXT|REQUEST_KEYS|REQUEST_TARGET|HEADER_KEYS|HEADER_VALUE|HEADER_TOKEN|HEADER_ASSOCIATION|QUERY|METHOD|CALLBACK_DELIVERY)');
  const oldResult='READBACK_CASES_2|METADATA_REPLIES_4|STREAM_REPLIES_2|STREAM_BYTES_18|';
  const newResult='DELETE_CASES_2|DELETE_REPLIES_2|METADATA_404_REPLIES_2|';
  child=once(child,oldResult,newResult);
  const proof=replace(raw[1]);let runner=replace(raw[2]);
  runner=once(runner,oldResult.replaceAll('|','\\|'),newResult.replaceAll('|','\\|'));
  runner=once(runner,`${BASE[0][1]} '${BASE[0][2]}'`,`${Buffer.byteLength(child)} '${sha(child)}'`);
  const oldProof=`${BASE[1][1]} '${BASE[1][2]}'`;if(runner.split(oldProof).length!==3)return deny();
  runner=runner.replaceAll(oldProof,`${Buffer.byteLength(proof)} '${sha(proof)}'`);
  const added=['package6-upload-delete-sdk-qualifier.mjs','package6-upload-flow-runtime-owned-delete.mjs','package6-upload-flow-runtime-delete-contract.mjs'].map(name=>{
    const bytes=read(name);if(!Buffer.isBuffer(bytes)||bytes.length>32768)return deny();return {path:'tools/'+name,bytes:bytes.length,sha256:sha(bytes)};
  });
  const qualifier=added[0];runner=once(runner,"5697 '42cd0db7b7afdfdcc4f12f812ddd52fea6eeed74d7522ee9217a6e0a16520313'",`${qualifier.bytes} '${qualifier.sha256}'`);
  const pins=added.slice(1).map(row=>`    Require-OwnedFile (Join-Path $repo '${row.path.replaceAll('/','\\')}') ${row.bytes} '${row.sha256}'`).join('\n');
  runner=once(runner,'  function Require-ReviewSources {','  function Require-ReviewSources {\n'+pins);
  if(child.includes('qualifyUploadReadbackMethods')||child.includes(oldResult)||runner.includes('pal-p6-upload-readback-sdk-r01'))return deny();
  return Object.freeze({child,proof,runner,added:Object.freeze(added.map(Object.freeze)),
    files:Object.freeze([['check.mjs',child],['proof.ps1',proof],['run.ps1',runner]].map(([suffix,value])=>Object.freeze({path:'tools/package6-upload-delete-sdk-'+suffix,bytes:Buffer.byteLength(value),sha256:sha(value)}))),
    executed:false,executionReady:false,root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-delete-sdk-r02'});
}
