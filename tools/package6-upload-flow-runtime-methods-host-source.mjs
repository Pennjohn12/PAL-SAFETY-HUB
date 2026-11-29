// SOURCE ONLY. Derive a separate combined method proposal from reviewed host
// definitions. Does not execute/import the native child, create roots or relax
// tool pins. Existing narrow proposals/evidence remain untouched.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const base=Object.freeze({
  'storage-closure-check.mjs':[17979,'8546b20ccf9b001d9286360117feef26e219ece2ae0c083289dfacb4e136a923'],
  'storage-closure-proof.ps1':[7993,'df41be6ab61b66a2bfc52ba07a3eeb397ffbe31519b25d4cbe732ad35a56ca73'],
  'storage-closure-run.ps1':[14415,'0799eeb1b497bd07d93771066530e97cd41a209b5164a3101be4cc7f81f632f5']
});
const prefix='package6-upload-flow-runtime-',sha=b=>createHash('sha256').update(b).digest('hex');
const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
const denied=()=>{throw Error('P6_UPLOAD_METHODS_HOST_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return denied();return s.replace(a,()=>b);};
export function buildUploadOwnedMethodsHostSource(reader=read){
  const old={};
  for(const [suffix,[bytes,hash]]of Object.entries(base)){
    const raw=reader(prefix+suffix);if(!Buffer.isBuffer(raw)||raw.length!==bytes||sha(raw)!==hash)return denied();old[suffix]=raw.toString('utf8');
  }
  const childName=prefix+'methods-check.mjs',proofName=prefix+'methods-proof.ps1',runName=prefix+'methods-run.ps1';
  let child=old['storage-closure-check.mjs'].replaceAll('pal-p6-upload-copy-closure-sdk-r01','pal-p6-upload-methods-sdk-r01')
    .replaceAll('--approved-p6-upload-copy-closure-sdk','--approved-p6-upload-methods-sdk');
  const anchor="import {qualifyUploadCopyClosureMethod} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-flow-runtime-storage-closure-qualifier.mjs';";
  child=once(child,anchor,anchor+"\nimport {qualifyUploadOwnedMethods} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-flow-runtime-owned-method-qualifier.mjs';");
  const invocation="stage='QUALIFICATION';await qualifyUploadCopyClosureMethod({apps,storage,Timestamp:firestore.Timestamp,syntheticCredential:credential});";
  child=once(child,invocation,invocation+"\n      await qualifyUploadOwnedMethods({apps,storage,Timestamp:firestore.Timestamp,syntheticCredential:credential});");
  const detail="/^P6_UPLOAD_COPY_CLOSURE_PRIMARY_(INITIAL|APP|PROVIDERS|COPY_SUCCESS|COPY_CONTINUATION|COPY_CANCELED|NONE)\\|CLOSURE_(PASS|FAILED)$/.test(d.value)";
  child=once(child,detail,"("+detail+"||/^P6_UPLOAD_OWNED_METHOD_PRIMARY_(INITIAL|APP|PROVIDER|CREATE|METADATA|OBSERVER_CLOSE|NONE)\\|CLOSURE_(PASS|FAILED)$/.test(d.value))");
  child=child.replaceAll('P6_UPLOAD_COPY_CLOSURE_FAIL','P6_UPLOAD_METHODS_FAIL');
  child=once(child,'P6_UPLOAD_COPY_CLOSURE_PASS|COPY_CASES_3|INTERCEPTED_REPLIES_2|',
    'P6_UPLOAD_METHODS_PASS|METHOD_CASES_5|INTERCEPTED_REPLIES_4|STREAM_BYTES_9|');
  const proof=old['storage-closure-proof.ps1'].replaceAll('pal-p6-upload-copy-closure-sdk-r01','pal-p6-upload-methods-sdk-r01');
  let runner=old['storage-closure-run.ps1'].replaceAll('ApprovedP6UploadCopyClosureSdkCheck','ApprovedP6UploadMethodsSdkCheck')
    .replaceAll('pal-p6-upload-copy-closure-sdk-r01','pal-p6-upload-methods-sdk-r01')
    .replaceAll(prefix+'storage-closure-check.mjs',childName).replaceAll(prefix+'storage-closure-proof.ps1',proofName)
    .replaceAll('--approved-p6-upload-copy-closure-sdk','--approved-p6-upload-methods-sdk')
    .replaceAll('P6_UPLOAD_COPY_CLOSURE','P6_UPLOAD_METHODS');
  runner=once(runner,'COPY_CASES_3\\|INTERCEPTED_REPLIES_2\\|','METHOD_CASES_5\\|INTERCEPTED_REPLIES_4\\|STREAM_BYTES_9\\|');
  for(const [suffix,body]of [['storage-closure-check.mjs',child],['storage-closure-proof.ps1',proof]]){
    const [bytes,hash]=base[suffix],needle=bytes+" '"+hash+"'",expected=suffix.endsWith('proof.ps1')?2:1;
    // Proof is pinned both at file preflight and reviewed-definition import.
    if(runner.split(needle).length!==expected+1)return denied();
    runner=runner.replaceAll(needle,Buffer.byteLength(body)+" '"+sha(body)+"'");
  }
  const added=['creation-envelope.mjs','mutation-contract.mjs','mutation-witness.mjs','owned-file-binding.mjs','owned-create-scope.mjs','owned-method-qualifier.mjs','methods-host-source.mjs'].map(suffix=>{
    const name=prefix+suffix,b=reader(name);if(!Buffer.isBuffer(b)||b.length>65536)return denied();return Object.freeze({path:'tools/'+name,bytes:b.length,sha256:sha(b)});
  });
  const guards=added.map(row=>"    Require-OwnedFile (Join-Path $repo '"+row.path.replaceAll('/','\\')+"') "+row.bytes+" '"+row.sha256+"'").join('\n');
  runner=once(runner,'  function Require-ReviewSources {','  function Require-ReviewSources {\n'+guards);
  const files=Object.freeze({[childName]:child,[proofName]:proof,[runName]:runner});
  return Object.freeze({files,manifest:Object.freeze({state:'SOURCE_PREPARED_TOOL_PROVENANCE_AND_AST_BLOCKED_NOT_APPROVAL_READY',
    root:'C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-methods-sdk-r01',approved:false,executed:false,executionReady:false,
    sourceLimitMs:120000,sdkLimitMs:30000,sourceStreamBytes:1048576,sdkStreamBytes:65536,
    methods:5,injectedReplies:4,streamBytes:9,storageRpc:false,objectOperations:false,
    sourceInputs:Object.freeze(added),files:Object.freeze(Object.entries(files).map(([path,value])=>Object.freeze({path,bytes:Buffer.byteLength(value),sha256:sha(value)}))),
    requiredPwshSha256:'362a356ce7f0940ec74f73a8fc2c990a2cc24a38a11c90bbd8eca947110ad139',
    missing:Object.freeze(['SUPPORTED_TOOL_PROVENANCE_AND_PERMITTED_ADOPTION','POWERSHELL_AST_QUALIFICATION','FRESH_EXACT_EXECUTION_APPROVAL'])})});
}
