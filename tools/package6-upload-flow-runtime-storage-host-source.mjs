// Generates reviewed host/supervisor adaptations IN MEMORY ONLY. No SDK import,
// process, root/marker creation, ACL change, credential or actual request.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
const sha=value=>createHash('sha256').update(value).digest('hex');
const PINS={
  'package6-upload-provider-check.mjs':'ae26aa7ffe5914c85c94e99ffab126d8cf73345e3dc1088f0e32ba2bd73b8d0f',
  'package6-upload-provider-sdk-run.ps1':'155410f10e94bf7a3a78b8d15eecbaf6ea2a47ed25af597b88d893bcdb0ec936',
  'package6-upload-provider-process-proof.ps1':'0b5cce3801dc63d14ad2426ce2bfd8e26b00e7977eea0727a7624d413d02a6ff'};
const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-copy-method-sdk-r01';
const NEW_CHILD='package6-upload-flow-runtime-storage-method-check.mjs',NEW_PROOF='package6-upload-flow-runtime-storage-method-proof.ps1';
const NEW_RUNNER='package6-upload-flow-runtime-storage-method-run.ps1';
const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
const fail=()=>{throw Error('P6_COPY_HOST_SOURCE_DENIED');};
function once(source,before,after){if(source.split(before).length!==2)return fail();return source.replace(before,()=>after);}
export function buildUploadCopyMethodHostSource(reader=read){
  const inputs={};for(const [name,pin]of Object.entries(PINS)){const bytes=reader(name);if(!Buffer.isBuffer(bytes)||sha(bytes)!==pin)return fail();inputs[name]=bytes.toString('utf8').replace(/\r\n/g,'\n');}
  let child=inputs['package6-upload-provider-check.mjs'];
  child=once(child,"import {qualifyUploadNativeProviders} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-provider-qualifier.mjs';",
    "import {qualifyUploadCopyMethod} from 'file:///C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tools/package6-upload-flow-runtime-storage-method-qualifier.mjs';");
  child=once(child,"const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-provider-sdk-r01';","const root='"+ROOT+"';");
  child=child.replaceAll('--approved-p6-upload-provider-sdk','--approved-p6-upload-copy-method-sdk');
  child=once(child,",https=load('firebase-functions/v2/https')",'');
  child=once(child,'await qualifyUploadNativeProviders({bundle,apps,firestore,storage,https,syntheticCredential:credential});',
    'await qualifyUploadCopyMethod({apps,storage,Timestamp:firestore.Timestamp,syntheticCredential:credential});');
  child=once(child,'P6_UPLOAD_PROVIDER_PRIMARY_(SOURCE|APP|PROVIDERS|REGISTRATION|DISABLED|MISSING_GRANT|NONE)',
    'P6_UPLOAD_COPY_METHOD_PRIMARY_(INITIAL|APP|PROVIDERS|COPY_SUCCESS|COPY_CONTINUATION|NONE)');
  child=child.replaceAll('P6_UPLOAD_PROVIDER_FAIL|','P6_UPLOAD_COPY_METHOD_FAIL|');
  child=once(child,'P6_UPLOAD_PROVIDER_PASS|NATIVE_BINDINGS_2|DISABLED_1|MISSING_GRANT_1|NO_RPC|APPS_0',
    'P6_UPLOAD_COPY_METHOD_PASS|COPY_CASES_2|INTERCEPTED_REPLIES_2|CONTINUATION_DENIAL_1|NO_STORAGE_RPC|APPS_0');
  let proof=inputs['package6-upload-provider-process-proof.ps1'].replaceAll('pal-p6-upload-provider-sdk-r01','pal-p6-upload-copy-method-sdk-r01');
  let runner=inputs['package6-upload-provider-sdk-run.ps1'];
  runner=runner.replaceAll('ApprovedP6UploadProviderSdkCheck','ApprovedP6UploadCopyMethodSdkCheck')
    .replaceAll('pal-p6-upload-provider-sdk-r01','pal-p6-upload-copy-method-sdk-r01')
    .replaceAll('package6-upload-provider-check.mjs',NEW_CHILD)
    .replaceAll('package6-upload-provider-process-proof.ps1',NEW_PROOF)
    .replaceAll('--approved-p6-upload-provider-sdk','--approved-p6-upload-copy-method-sdk');
  runner=runner.replaceAll("17924 '"+PINS['package6-upload-provider-check.mjs']+"'",Buffer.byteLength(child)+" '"+sha(child)+"'")
    .replaceAll("7989 '"+PINS['package6-upload-provider-process-proof.ps1']+"'",Buffer.byteLength(proof)+" '"+sha(proof)+"'");
  runner=once(runner,'P6_UPLOAD_PROVIDER_PASS\\|NATIVE_BINDINGS_2\\|DISABLED_1\\|MISSING_GRANT_1\\|NO_RPC\\|APPS_0',
    'P6_UPLOAD_COPY_METHOD_PASS\\|COPY_CASES_2\\|INTERCEPTED_REPLIES_2\\|CONTINUATION_DENIAL_1\\|NO_STORAGE_RPC\\|APPS_0');
  runner=runner.replaceAll('P6_UPLOAD_PROVIDER_SDK_','P6_UPLOAD_COPY_METHOD_SDK_');
  const sourcePaths=['tools/package6-upload-flow-runtime-storage-method-qualifier.mjs','tools/package6-upload-flow-runtime-plan.mjs',
    'tools/package6-upload-flow-runtime-rewrite-witness.mjs','tools/package6-upload-flow-runtime-copy-contract.mjs',
    'tools/package6-upload-flow-runtime-object-readback.mjs','tools/package6-upload-flow-runtime-storage-host-source.mjs',
    'functions-public-intake/initial-scan-policy.js','functions-public-intake/sensitive-vault-policy.js'];
  const sources=sourcePaths.map(path=>{const bytes=fs.readFileSync(new URL('../'+path,import.meta.url));return {path,bytes:bytes.length,sha256:sha(bytes)};});
  const pins=sources.map(row=>"    Require-OwnedFile (Join-Path $repo '"+row.path.replaceAll('/','\\')+"') "+row.bytes+" '"+row.sha256+"'").join('\n');
  runner=once(runner,'  function Require-ReviewSources {','  function Require-ReviewSources {\n'+pins);
  // Existing secure-workspace, source-loader, network/load denial, budget,
  // process receipt, independent PID absence and no-cleanup helpers unchanged.
  if(child.includes('qualifyUploadNativeProviders')||child.includes("load('firebase-functions/v2/https')")
    ||runner.includes("17924 '"+PINS['package6-upload-provider-check.mjs']+"'"))return fail();
  const files={[NEW_CHILD]:child,[NEW_PROOF]:proof,[NEW_RUNNER]:runner};
  return Object.freeze({files:Object.freeze(files),manifest:Object.freeze({root:ROOT,executionReady:false,
    sourceLimitMs:120000,sdkLimitMs:30000,scope:'NATIVE_COPY_METHOD_WITH_INJECTED_REPLIES_NOT_UPLOAD_OR_STORAGE_OWNERSHIP',
    reusedPins:Object.freeze({...PINS}),sources:Object.freeze(sources.map(Object.freeze)),
    files:Object.freeze(Object.entries(files).map(([path,value])=>Object.freeze({path,bytes:Buffer.byteLength(value),sha256:sha(value)})))})});
}
