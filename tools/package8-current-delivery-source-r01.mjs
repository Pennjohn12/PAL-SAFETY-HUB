// NEW inactive delivery extension. No SDK/app imports or configured export change.
import {readCurrentSourceInput,validateCurrentSourceClosure,sha} from './package8-current-source-r01.mjs';
export const BASE_PATH='PAL_CONTROL/PACKAGE_8_CURRENT_SOURCE_R01.json';
export const BASE_SHA='c3a534872ff40461ed1434de563612967ad5b6b1ca6a716fd3587c539266be2c';
export const BASE_VERSION='142d359d7e5f4f5df3e46c7a4d7bf9d11be8e7a36a76384367f0e603133c202c';
export const DELIVERY_PINS=Object.freeze({
  [BASE_PATH]:BASE_SHA,
  'tools/package8-current-source-r01.mjs':'bc214a5375c767c772329b2bc98ac6002cedabf9ec1d23bcce93353ed8563e42',
  'functions/daily-safety-completion-production-binding.js':'5512ae47823801ad73c32eb6c7257b72b5fb3e1bddc159354d574b4002be632f',
  'functions/daily-safety-completion-callable-candidate.js':'07e14238d078e584a0287e4dd66256e54f06483f01873ed3be00604f9068b8d4',
  'functions/daily-safety-signoff-view-service.js':'d8adda8e5a35f776067700b161cbd5ccd3656458fd2f8ea5428a86691aeabac7',
  'functions/daily-safety-revision-signature-v2-service.js':'ae58b3cc80da5682de6b3ff18294736b24e9de410fd98c05022878526b78dabb',
  'assets/js/daily-safety-completion-sdk-ports.js':'fbe39b0b3b9890d394a8fab7a8fbcb114c57358220ba345322c527a47f32405c',
  'assets/js/daily-safety-signoff-workspace.js':'c25befb569eb3fbbc25b6dde1015ecfdb560381c347ae02248e917b7359da218'
});
export const DELIVERY_ROUTES=Object.freeze(['getDailySafetyRevisionBaseV1','createDailySafetyRevisionV1',
  'reconcileDailySafetyRevisionV1','assignDailySafetyRevisionAttendeeV1','reconcileDailySafetyRevisionAttendeeAssignmentV1',
  'signDailySafetyRevisionV2','reconcileDailySafetyRevisionSignatureV2','finalizeDailySafetyRevisionV1',
  'reconcileDailySafetyRevisionCompletionV1','getMyDailySafetySignoffV1']);
export const DELIVERY_FACTORY='daily-safety-delivery-inactive.js';
const factory=`'use strict';
const {createDailySafetyCompletionCallableCandidate}=require('./linked-field/daily-safety-completion-callable-candidate');
const {canUseLegacyFieldForm}=require('./linked-field/legacy-field-form-boundary');
// NOT the configured main; only a future qualified trusted host may call this.
// The classifier is fixed server source, never an injected browser/HTTP field.
module.exports=options=>{
  const deny=()=>{throw Error('DAILY_DELIVERY_FACTORY_UNAVAILABLE');};
  const keys=['onCall','HttpsError','db','authApi','Timestamp','FieldValue','now','readActivationMode','serviceAccount'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
  const values=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [k,d.value];}));
  return createDailySafetyCompletionCallableCandidate({...values,canUseLegacyFieldForm});
};
`;
const fail=()=>{throw Error('P8_CURRENT_DELIVERY_SOURCE_R01_DENIED');};
function once(body,a,b){if(body.split(a).length!==2)return fail();return body.replace(a,()=>b);}
function rewrite(body,source,rewrites){
  for(const name of ['activation-mode','callable-error']){
    const from="require('../functions-employee-link/"+name+"')",to="require('../"+name+"')";
    if(body.includes(from)){body=once(body,from,to);rewrites.push({source,from,to});}
  }
  return body;
}
export function buildCurrentDeliverySourceR01(read=readCurrentSourceInput){try{
  const sources={},inputs=[];
  for(const [name,pin]of Object.entries(DELIVERY_PINS)){
    const b=read(name);if(!Buffer.isBuffer(b)||b.length>1048576||sha(b)!==pin)return fail();
    const body=b.toString('utf8');if(!Buffer.from(body).equals(b))return fail();sources[name]=body;
    inputs.push({path:name,bytes:b.length,sha256:pin});
  }
  const base=JSON.parse(sources[BASE_PATH]);
  if(base.sourceVersion!==BASE_VERSION||sha(JSON.stringify(base.manifest))!==BASE_VERSION||base.manifest.files.length!==69
    ||Object.keys(base.files).length!==69||base.manifest.callableNames.length!==17||base.acceptance.activationEnabled!==false)return fail();
  for(const row of base.manifest.files)if(typeof base.files[row.path]!=='string'||sha(base.files[row.path])!==row.sha256
    ||Buffer.byteLength(base.files[row.path])!==row.bytes)return fail();
  // Recheck every current canonical/template input pinned by the immutable base.
  // New output does not inherit provenance merely by trusting saved output bytes.
  for(const row of base.provenance.inputs){const b=read(row.path);
    if(!Buffer.isBuffer(b)||b.length!==row.bytes||sha(b)!==row.sha256)return fail();}
  const files={...base.files},manifest=structuredClone(base.manifest),rewrites=[];
  const signature='functions/daily-safety-revision-signature-v2-service.js';
  const transformed=rewrite(sources[signature],signature,rewrites);
  if(transformed!==files['linked-field/daily-safety-revision-signature-v2-service.js'])return fail();
  const add=(name,body,source,pin)=>{
    if(Object.hasOwn(files,name))return fail();files[name]=body;
    manifest.files.push({path:name,bytes:Buffer.byteLength(body),sha256:sha(body),source,sourceSha256:pin});
  };
  for(const source of ['functions/daily-safety-completion-production-binding.js',
    'functions/daily-safety-completion-callable-candidate.js','functions/daily-safety-signoff-view-service.js']){
    add('linked-field/'+source.slice('functions/'.length),rewrite(sources[source],source,rewrites),source,DELIVERY_PINS[source]);
  }
  add(DELIVERY_FACTORY,factory,'GENERATED_FIXED_DELIVERY_FACTORY',sha(factory));
  validateCurrentSourceClosure(files);
  const browserFiles=Object.fromEntries(Object.entries(sources).filter(([name])=>name.startsWith('assets/js/')));
  for(const [name,body]of Object.entries(browserFiles)){
    if(/\bimport\s*\(|\brequire\s*\(/.test(body))return fail();
    const imports=[...body.matchAll(/^import\s+[^;]+?from\s+'([^']+)';$/gm)].map(m=>m[1]);
    if(name.endsWith('/daily-safety-completion-sdk-ports.js')&&imports.length!==0)return fail();
    if(name.endsWith('/daily-safety-signoff-workspace.js')&&JSON.stringify(imports)!==JSON.stringify(['./daily-safety-completion-sdk-ports.js']))return fail();
  }
  if(!browserFiles['assets/js/daily-safety-signoff-workspace.js'].includes("PAL_DAILY_SAFETY_SIGNOFF_MODE='disabled'"))return fail();
  manifest.files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
  manifest.requireRewrites.push(...rewrites);
  manifest.scope='CURRENT_DELIVERY_R01_INACTIVE_EXTENSION_NO_RUNTIME_OR_RELEASE_CREDIT';
  manifest.qualification='69 base outputs preserved exactly. Four new inactive server outputs; ten routes available only through injected trusted factory. Existing main/17 default routes unchanged. Browser source pinned, not mounted or exercised in real browser/Auth/HTTP.';
  manifest.deliveryFactory=DELIVERY_FACTORY;manifest.deliveryCallableNames=[...DELIVERY_ROUTES];
  manifest.canonicalFiles+=3;
  if(manifest.files.length!==73||Object.keys(files).length!==73)return fail();
  const browserManifest=Object.entries(browserFiles).map(([path,body])=>({path,bytes:Buffer.byteLength(body),sha256:sha(body)}));
  const sourceVersion=sha(JSON.stringify({manifest,browserManifest}));
  return {format:'pal-package8-current-delivery-source-r01',sourceVersion,baseSourceVersion:BASE_VERSION,
    files,manifest,browserFiles,browserManifest,
    provenance:{baseRecord:{path:BASE_PATH,sha256:BASE_SHA},preservedBaseOutputs:69,addedServerOutputs:4,
      canonicalSignatureV2MatchesBundled:true,canonicalSignatureV2Source:signature,inputs,
      baseInputsVerified:base.provenance.inputs.length,historicalEvidenceReconstructed:false},
    acceptance:{sourcePrepared:true,sdkExecuted:false,nativeExecuted:false,browserExecuted:false,httpExecuted:false,
      realAuthExecuted:false,executionApproved:false,activationEnabled:false,defaultExportsChanged:false,
      signedOriginalsChanged:false,releaseReady:false,packageComplete:false}};
}catch{return fail();}}
