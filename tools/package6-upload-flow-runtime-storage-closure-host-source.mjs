// Separate corrected SOURCE proposal. Generates no process, SDK evaluation,
// runtime root, marker or permission change. Original method proposal preserved.
import fs from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
import {buildUploadCopyMethodHostSource} from './package6-upload-flow-runtime-storage-host-source.mjs';
import {buildUploadRewriteClosureCandidate} from './package6-upload-flow-runtime-rewrite-closure-candidate.mjs';
const sha=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P6_COPY_CLOSURE_HOST_SOURCE_DENIED');};
const once=(s,a,b)=>{if(s.split(a).length!==2)return deny();return s.replace(a,()=>b);};
const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
const MODEL='package6-upload-flow-runtime-rewrite-closure-model.mjs',QUALIFIER='package6-upload-flow-runtime-storage-closure-qualifier.mjs';
const CHILD='package6-upload-flow-runtime-storage-closure-check.mjs',PROOF='package6-upload-flow-runtime-storage-closure-proof.ps1',RUNNER='package6-upload-flow-runtime-storage-closure-run.ps1';
const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-copy-closure-sdk-r01';
const finish=s=>s.replace(/\n*$/,'\n');
export function buildUploadCopyClosureHostSource(reader=read){
  const baseRaw=reader('package6-upload-flow-runtime-storage-host-source.mjs');
  const qualifierRaw=reader('package6-upload-flow-runtime-storage-method-qualifier.mjs');
  if(!Buffer.isBuffer(baseRaw)||baseRaw.length!==5922||sha(baseRaw)!=='eeca6e27dd60f679ea117a185afacd6f5c5542be4b7f0cd0195d642574782eb9'
    ||!Buffer.isBuffer(qualifierRaw)||qualifierRaw.length!==5390||sha(qualifierRaw)!=='c81f8711a31e364c1ca909c867f734985d1d2724ccab70cdd07147b8bf3c429c')return deny();
  const base=buildUploadCopyMethodHostSource(),candidate=buildUploadRewriteClosureCandidate(),model=finish(candidate.source);
  let qualifier=qualifierRaw.toString('utf8');
  qualifier=once(qualifier,"import {createUploadFlowRewriteWitness} from './package6-upload-flow-runtime-rewrite-witness.mjs';",
    "import {createUploadFlowRewriteClosureCandidate as createUploadFlowRewriteWitness} from './"+MODEL+"';");
  qualifier=qualifier.replaceAll('qualifyUploadCopyMethod','qualifyUploadCopyClosureMethod').replaceAll('P6_UPLOAD_COPY_METHOD','P6_UPLOAD_COPY_CLOSURE')
    .replaceAll('pal-p6-upload-copy-method','pal-p6-upload-copy-closure');
  qualifier=once(qualifier,'requests=0,denials=0;','requests=0,denials=0,cancelDenials=0;');
  qualifier=once(qualifier,"for(const continuation of [false,true]){\n      stage=continuation?'COPY_CONTINUATION':'COPY_SUCCESS';let calls=0;",
    "for(const mode of ['success','continuation','cancel']){\n      const continuation=mode==='continuation',cancelBeforeDispatch=mode==='cancel';\n      stage=cancelBeforeDispatch?'COPY_CANCELED':continuation?'COPY_CONTINUATION':'COPY_SUCCESS';let calls=0;");
  qualifier=once(qualifier,'journal:()=>true,request:',"journal:()=>{if(cancelBeforeDispatch)active.cancel();return true;},request:");
  qualifier=once(qualifier,'      if(calls!==1)return deny();\n      if(continuation){',
    "      if(cancelBeforeDispatch){\n        const state=active.diagnostic();\n        if(calls!==0||error?.code!=='P6_UPLOAD_REWRITE_WITNESS_DENIED'||!state.closed||!state.unsafe)return deny();\n        cancelDenials++;continue;\n      }\n      if(calls!==1)return deny();\n      if(continuation){");
  qualifier=once(qualifier,'requests!==2||denials!==1)','requests!==2||denials!==1||cancelDenials!==1)');
  qualifier=once(qualifier,'copyMethodCases:2,injectedReplies:2,continuationDenials:1,appsRemaining:0',
    'copyMethodCases:3,injectedReplies:2,continuationDenials:1,cancelBeforeDispatchDenials:1,appsRemaining:0');
  qualifier=finish(qualifier);
  const oldChild='package6-upload-flow-runtime-storage-method-check.mjs',oldProof='package6-upload-flow-runtime-storage-method-proof.ps1';
  const oldRunner='package6-upload-flow-runtime-storage-method-run.ps1';
  let child=base.files[oldChild];
  child=child.replaceAll('qualifyUploadCopyMethod','qualifyUploadCopyClosureMethod').replaceAll('package6-upload-flow-runtime-storage-method-qualifier.mjs',QUALIFIER)
    .replaceAll('pal-p6-upload-copy-method-sdk-r01','pal-p6-upload-copy-closure-sdk-r01')
    .replaceAll('--approved-p6-upload-copy-method-sdk','--approved-p6-upload-copy-closure-sdk')
    .replaceAll('P6_UPLOAD_COPY_METHOD','P6_UPLOAD_COPY_CLOSURE').replaceAll('COPY_CASES_2','COPY_CASES_3');
  child=once(child,'COPY_SUCCESS|COPY_CONTINUATION|NONE','COPY_SUCCESS|COPY_CONTINUATION|COPY_CANCELED|NONE');
  child=once(child,'CONTINUATION_DENIAL_1|NO_STORAGE_RPC','CONTINUATION_DENIAL_1|CANCEL_DENIAL_1|NO_STORAGE_RPC');child=finish(child);
  const proof=finish(base.files[oldProof].replaceAll('pal-p6-upload-copy-method-sdk-r01','pal-p6-upload-copy-closure-sdk-r01'));
  let runner=base.files[oldRunner].replaceAll('ApprovedP6UploadCopyMethodSdkCheck','ApprovedP6UploadCopyClosureSdkCheck')
    .replaceAll('pal-p6-upload-copy-method-sdk-r01','pal-p6-upload-copy-closure-sdk-r01')
    .replaceAll(oldChild,CHILD).replaceAll(oldProof,PROOF)
    .replaceAll('--approved-p6-upload-copy-method-sdk','--approved-p6-upload-copy-closure-sdk')
    .replaceAll('P6_UPLOAD_COPY_METHOD','P6_UPLOAD_COPY_CLOSURE').replaceAll('COPY_CASES_2','COPY_CASES_3');
  runner=once(runner,'CONTINUATION_DENIAL_1\\|NO_STORAGE_RPC','CONTINUATION_DENIAL_1\\|CANCEL_DENIAL_1\\|NO_STORAGE_RPC');
  for(const [oldName,body]of [[oldChild,child],[oldProof,proof]]){
    const previous=base.manifest.files.find(row=>row.path===oldName);
    runner=runner.replaceAll(previous.bytes+" '"+previous.sha256+"'",Buffer.byteLength(body)+" '"+sha(body)+"'");
  }
  const added=[{path:'tools/'+MODEL,bytes:Buffer.byteLength(model),sha256:sha(model)},
    {path:'tools/'+QUALIFIER,bytes:Buffer.byteLength(qualifier),sha256:sha(qualifier)},
    ...['package6-upload-flow-runtime-rewrite-closure-candidate.mjs','package6-upload-flow-runtime-storage-closure-host-source.mjs'].map(name=>{
      const b=fs.readFileSync(new URL('./'+name,import.meta.url));return {path:'tools/'+name,bytes:b.length,sha256:sha(b)};
    })];
  const pins=added.map(row=>"    Require-OwnedFile (Join-Path $repo '"+row.path.replaceAll('/','\\')+"') "+row.bytes+" '"+row.sha256+"'").join('\n');
  runner=finish(once(runner,'  function Require-ReviewSources {','  function Require-ReviewSources {\n'+pins));
  new vm.Script(model.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,''));
  const files={[MODEL]:model,[QUALIFIER]:qualifier,[CHILD]:child,[PROOF]:proof,[RUNNER]:runner};
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({root:ROOT,sourceLimitMs:120000,sdkLimitMs:30000,
    preparedOnly:true,approved:false,nativeQualified:false,executionReady:false,cleanupReady:false,
    scope:'THREE_NATIVE_COPY_METHOD_CASES_TWO_INJECTED_REPLIES_ZERO_STORAGE_RPC_NOT_ENABLED_UPLOAD',
    witnessSourceSha256:candidate.manifest.sha256,baseSources:base.manifest.sources,
    addedSources:Object.freeze(added.map(Object.freeze)),files:Object.freeze(Object.entries(files).map(([path,value])=>Object.freeze({path,bytes:Buffer.byteLength(value),sha256:sha(value)})))})});
}
