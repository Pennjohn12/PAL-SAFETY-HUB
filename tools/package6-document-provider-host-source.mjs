// Source preparation only: reuse reviewed child/ownership/process/stream proof.
// No child import, SDK, keygen, process, root, marker or ACL operation here.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentServerSource} from './package6-document-server-source.mjs';
const PINS=Object.freeze({
  'package6-payroll-review-provider-check.mjs':'1e18f2882e3a2276bd882d7cb56e5c6a6554e9a5b02870bf711bbf5d028b6032',
  'package6-review-provider-process-proof.ps1':'99dce91d73bfca5ca2ee10ee2c4e47c0a8cc466a245094b2a4b364716c47c96c',
  'package6-upload-provider-sdk-run.ps1':'155410f10e94bf7a3a78b8d15eecbaf6ea2a47ed25af597b88d893bcdb0ec936'
});
const sha=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P6_DOCUMENT_HOST_SOURCE_DENIED');};
function once(source,before,after){if(source.split(before).length!==2)return deny();return source.replace(before,()=>after);}
const read=name=>fs.readFileSync(new URL('./'+name,import.meta.url));
export function buildDocumentProviderHostSource(reader=read){
  const inputs={};for(const [name,pin]of Object.entries(PINS)){const raw=reader(name);if(!Buffer.isBuffer(raw)||sha(raw)!==pin)return deny();inputs[name]=raw.toString('utf8');}
  const bundle=buildDocumentServerSource(),bundleSha256=sha(JSON.stringify(bundle));
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-document-provider-sdk-r01',winRoot=root.replaceAll('/','\\');
  let child=inputs['package6-payroll-review-provider-check.mjs'].replaceAll('\r\n','\n');
  child=once(child,"import {buildPayrollReviewRuntimeSource} from './package6-payroll-review-runtime-source.mjs';","import {buildDocumentServerSource} from './package6-document-server-source.mjs';");
  child=once(child,"import {qualifyPayrollReviewNativeProviders} from './package6-payroll-review-provider-qualifier.mjs';","import {qualifyDocumentNativeProviders} from './package6-document-provider-qualifier.mjs';");
  child=once(child,"const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p6-review-provider-sdk-r04';","const root='"+root+"';");
  child=once(child,"'--approved-p6-review-provider-sdk'","'--approved-p6-document-provider-sdk'");
  child=once(child,"const bundle=buildPayrollReviewRuntimeSource(),manifestPath=path.join(root,'retained-source.json');",
    "const bundle=buildDocumentServerSource();if(sha(JSON.stringify(bundle))!=='"+bundleSha256+"')deny();const manifestPath=path.join(root,'retained-source.json');");
  const sdkLoad="https=load('firebase-functions/v2/https');";
  child=once(child,sdkLoad,sdkLoad+"const oauthPath='.pnpm/google-auth-library@11.3.0/node_modules/google-auth-library/build/src/index.js',oauthRow=retained.files.find(row=>row.path===oauthPath);if(oauthRow?.bytes!==7586||oauthRow.sha256!=='2944d790f00cec86d7b00d7ea0ad8d26fe8c718f79f8e49fede5a7ba041c1a42')deny();const {OAuth2Client}=load(path.join(retained.root,oauthPath));");
  child=once(child,'await qualifyPayrollReviewNativeProviders({bundle,apps,firestore,auth,storage,https,syntheticCredential:credential});',
    'await qualifyDocumentNativeProviders({bundle,apps,firestore,auth,storage,https,OAuth2Client,syntheticCredential:credential});');
  child=once(child,'verifyPayrollReviewSdkInputs();sourceGuard.postflight();',
    "verifyPayrollReviewSdkInputs();if(sha(JSON.stringify(buildDocumentServerSource()))!=='"+bundleSha256+"')deny();sourceGuard.postflight();");
  child=once(child,'P6_PROVIDER_PRIMARY_(INITIAL|APP|PROVIDERS|RUNTIME|DISABLED|ENABLED_REFUSAL|NONE)',
    'P6_DOCUMENT_PROVIDER_PRIMARY_(SOURCE|APP|PROVIDERS|REGISTRATION|DISABLED|NONE)');
  child=child.replaceAll('P6_PROVIDER_FAIL|','P6_DOCUMENT_PROVIDER_FAIL|');
  child=once(child,'P6_PROVIDER_PASS|NATIVE_BINDINGS_3|SYNTHETIC_REFUSAL_1|NO_RPC|APPS_0','P6_DOCUMENT_PROVIDER_PASS|NATIVE_BINDINGS_3|ROUTES_10|DISABLED_10|NO_RPC|APPS_0');
  child=child.replace(/^import (.+) from '(\.\/[^']+)';$/gm,(_,names,spec)=>"import "+names+" from '"+new URL(spec,import.meta.url).href+"';");
  if(/^import .+ from '\.\//m.test(child)||child.includes('qualifyPayrollReviewNativeProviders')||child.includes('buildPayrollReviewRuntimeSource'))return deny();
  let proof=once(inputs['package6-review-provider-process-proof.ps1'].replaceAll('\r\n','\n'),"$expectedRoot='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p6-review-provider-sdk-r04'","$expectedRoot='"+winRoot+"'");
  proof=once(proof,'# Fresh r04 proposal: same120s source budget, no authority to retry r01-r03.','# Fresh document r01 proposal: same120s/30s budgets; no authority to repeat old checks.');
  let supervisor=inputs['package6-upload-provider-sdk-run.ps1'].replaceAll('\r\n','\n').replace('# SOURCE-ONLY upload adaptation','# SOURCE-ONLY document adaptation').replace('# Fresh proposed upload r01 source budget120s, SDK30s. Requires a NEW approval.','# Fresh proposed document r01 source budget120s, SDK30s. Requires a NEW approval.');
  supervisor=once(supervisor,"$root='C:\\Users\\JVPAN\\AppData\\Local\\Temp\\pal-p6-upload-provider-sdk-r01'","$root='"+winRoot+"'");
  const childPin="17924 'ae26aa7ffe5914c85c94e99ffab126d8cf73345e3dc1088f0e32ba2bd73b8d0f'";
  supervisor=once(supervisor,childPin,Buffer.byteLength(child)+" '"+sha(child)+"'");
  const proofPin="7989 '0b5cce3801dc63d14ad2426ce2bfd8e26b00e7977eea0727a7624d413d02a6ff'";
  if(supervisor.split(proofPin).length!==3)return deny();supervisor=supervisor.replaceAll(proofPin,Buffer.byteLength(proof)+" '"+sha(proof)+"'");
  supervisor=supervisor.replaceAll('ApprovedP6UploadProviderSdkCheck','ApprovedP6DocumentProviderSdkCheck')
    .replaceAll('package6-upload-provider-check.mjs','package6-document-provider-check.mjs')
    .replaceAll('package6-upload-provider-process-proof.ps1','package6-document-provider-process-proof.ps1')
    .replaceAll('--approved-p6-upload-provider-sdk','--approved-p6-document-provider-sdk').replaceAll('P6_UPLOAD_PROVIDER','P6_DOCUMENT_PROVIDER');
  supervisor=once(supervisor,'NATIVE_BINDINGS_2\\|DISABLED_1\\|MISSING_GRANT_1','NATIVE_BINDINGS_3\\|ROUTES_10\\|DISABLED_10');
  // Keep every existing reviewed helper/tool/dependency pin; additionally pin
  // all new builder inputs and every on-disk file in the current43-file closure.
  const names=new Set(['tools/package6-document-provider-host-source.mjs','tools/package6-document-server-source.mjs','tools/package6-document-provider-qualifier.mjs',
    'tools/package6-vault-routes-source.mjs','tools/package6-public-intake-view-source.mjs','tools/package6-public-intake-update-source.mjs']);
  const virtual=new Set(['sensitive-vault-routes-candidate.js','public-intake-minimized-candidate.js','public-intake-update-minimized-candidate.js',
    'public-upload-recovery-runtime-candidate.js','public-upload-finalizer-candidate.js'].map(name=>'functions-public-intake/'+name));
  for(const name of Object.keys(bundle.files))if(!virtual.has(name))names.add(name);
  const sourcePins=[...names].sort().map(name=>{const url=new URL('../'+name,import.meta.url),s=fs.lstatSync(url);if(!s.isFile()||s.isSymbolicLink()||s.size>262144)return deny();const raw=fs.readFileSync(url);return {path:name,bytes:raw.length,sha256:sha(raw)};});
  const pinLines=sourcePins.map(row=>"    Require-OwnedFile (Join-Path $repo '"+row.path.replaceAll('/','\\')+"') "+row.bytes+" '"+row.sha256+"'").join('\n');
  supervisor=once(supervisor,'  function Require-ReviewSources {\n','  function Require-ReviewSources {\n'+pinLines+'\n');
  return Object.freeze({childSource:child,proofSource:proof,supervisorSource:supervisor,manifest:Object.freeze({
    state:'SOURCE_PREPARED_NO_EXECUTION_APPROVAL',executionReady:false,root,bundleSha256,files:bundle.manifest.files,sourcePins:Object.freeze(sourcePins),
    childBytes:Buffer.byteLength(child),childSha256:sha(child),proofBytes:Buffer.byteLength(proof),proofSha256:sha(proof),supervisorBytes:Buffer.byteLength(supervisor),supervisorSha256:sha(supervisor),
    sourceLimitMs:120000,sdkLimitMs:30000,sourceBytesPerStream:1048576,sdkBytesPerStream:65536,
    reusedInputs:PINS,requiredBeforeExecution:Object.freeze(['reviewed generated-source/AST/model checks','one exact fresh execution approval','native guard/registration/closure/shutdown evidence'])})});
}
