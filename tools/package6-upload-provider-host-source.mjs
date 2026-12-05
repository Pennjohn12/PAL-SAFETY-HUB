// SOURCE PREPARATION ONLY. Returns an in-memory child/proof source candidate.
// Does not write artifacts, import SDKs, generate keys, run processes or timers.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildUploadScanQueueSource} from './package6-upload-scan-queue-source.mjs';
const hash=v=>createHash('sha256').update(v).digest('hex');
const CHILD='package6-payroll-review-provider-check.mjs',PROOF='package6-review-provider-process-proof.ps1';
const PINS=Object.freeze({[CHILD]:'1e18f2882e3a2276bd882d7cb56e5c6a6554e9a5b02870bf711bbf5d028b6032',
  [PROOF]:'99dce91d73bfca5ca2ee10ee2c4e47c0a8cc466a245094b2a4b364716c47c96c'});
const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
const fail=()=>{throw Error('P6_UPLOAD_HOST_SOURCE_DENIED');};
function once(source,before,after){if(source.split(before).length!==2)return fail();return source.replace(before,()=>after);}
export function buildUploadProviderHostSource(reader=read){
  const inputs={};for(const name of [CHILD,PROOF]){const bytes=reader(name);if(!Buffer.isBuffer(bytes)||hash(bytes)!==PINS[name])return fail();inputs[name]=bytes.toString('utf8');}
  const bundle=buildUploadScanQueueSource(),bundleSha256=hash(JSON.stringify(bundle));
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-upload-provider-sdk-r01';
  let child=inputs[CHILD];
  child=once(child,"import {buildPayrollReviewRuntimeSource} from './package6-payroll-review-runtime-source.mjs';","import {buildUploadScanQueueSource} from './package6-upload-scan-queue-source.mjs';");
  child=once(child,"import {qualifyPayrollReviewNativeProviders} from './package6-payroll-review-provider-qualifier.mjs';","import {qualifyUploadNativeProviders} from './package6-upload-provider-qualifier.mjs';");
  child=once(child,"const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-review-provider-sdk-r04';","const root='"+root+"';");
  child=once(child,"'--approved-p6-review-provider-sdk'","'--approved-p6-upload-provider-sdk'");
  child=once(child,"const bundle=buildPayrollReviewRuntimeSource(),manifestPath=path.join(root,'retained-source.json');",
    "const bundle=buildUploadScanQueueSource();if(sha(JSON.stringify(bundle))!=='"+bundleSha256+"')deny();const manifestPath=path.join(root,'retained-source.json');");
  child=once(child,",auth=load('firebase-admin/auth')",'');
  child=once(child,'await qualifyPayrollReviewNativeProviders({bundle,apps,firestore,auth,storage,https,syntheticCredential:credential});',
    'await qualifyUploadNativeProviders({bundle,apps,firestore,storage,https,syntheticCredential:credential});');
  child=once(child,'verifyPayrollReviewSdkInputs();sourceGuard.postflight();',
    "verifyPayrollReviewSdkInputs();if(sha(JSON.stringify(buildUploadScanQueueSource()))!=='"+bundleSha256+"')deny();sourceGuard.postflight();");
  child=once(child,'P6_PROVIDER_PRIMARY_(INITIAL|APP|PROVIDERS|RUNTIME|DISABLED|ENABLED_REFUSAL|NONE)',
    'P6_UPLOAD_PROVIDER_PRIMARY_(SOURCE|APP|PROVIDERS|REGISTRATION|DISABLED|MISSING_GRANT|NONE)');
  child=child.replaceAll('P6_PROVIDER_FAIL|','P6_UPLOAD_PROVIDER_FAIL|');
  child=once(child,'P6_PROVIDER_PASS|NATIVE_BINDINGS_3|SYNTHETIC_REFUSAL_1|NO_RPC|APPS_0',
    'P6_UPLOAD_PROVIDER_PASS|NATIVE_BINDINGS_2|DISABLED_1|MISSING_GRANT_1|NO_RPC|APPS_0');
  // Future host can write this exact pinned child into its NEW private root.
  // Imports remain bound to this reviewed repo, not a search path or SDK alias.
  child=child.replace(/^import (.+) from '(\.\/[^']+)';$/gm,(_,names,spec)=>"import "+names+" from '"+new URL(spec,import.meta.url).href+"';");
  if(/^import .+ from '\.\//m.test(child)||child.includes('qualifyPayrollReviewNativeProviders')||child.includes('buildPayrollReviewRuntimeSource'))return fail();
  // Reuse the reviewed process proof unchanged EXCEPT its exact fresh-root scope
  // and explanatory comment. No broad root parameter or old-state authority.
  let proof=once(inputs[PROOF],"$expectedRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p6-review-provider-sdk-r04'",
    "$expectedRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p6-upload-provider-sdk-r01'");
  proof=once(proof,'# Fresh r04 proposal: same120s source budget, no authority to retry r01-r03.',
    '# Fresh upload r01 proposal: same120s source budget; no authority to reuse any review run.');
  return Object.freeze({childSource:child,proofSource:proof,manifest:Object.freeze({state:'SOURCE_ONLY_NOT_EXECUTION_READY',executionReady:false,
    root,bundleSha256,childSha256:hash(child),proofSha256:hash(proof),sourceLimitMs:120000,sdkLimitMs:30000,
    supervisorPrepared:true,runtimeQualified:false,reusedInputs:Object.freeze({...PINS}),
    missing:Object.freeze(['separate one-run runtime/evidence creation approval','native process/guard/closure evidence'])})});
}
