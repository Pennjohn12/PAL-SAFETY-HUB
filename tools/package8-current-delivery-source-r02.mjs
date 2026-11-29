// Pure NEW source assembly. Never rebuilds or rewrites archived R01/browser bytes.
import {readCurrentSourceInput,validateCurrentSourceClosure,sha} from './package8-current-source-r01.mjs';
export const BASE_PATH='PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R01.json';
export const BASE_SHA='3c7ddacfd1575da6b9d4a374d62401c056dfb096410fea6332c935d0dbb80546';
export const BASE_VERSION='ac5a5d27bb6c16c6a3970d1446090369e2e8762650ef17ef375c970ce01b011a';
export const DELIVERY_FACTORY='daily-safety-delivery-recovery-inactive.js';
export const DELIVERY_ROUTES=Object.freeze(['getDailySafetyRevisionBaseV1','createDailySafetyRevisionV1','reconcileDailySafetyRevisionV1',
  'assignDailySafetyRevisionAttendeeV1','reconcileDailySafetyRevisionAttendeeAssignmentV1','signDailySafetyRevisionV2',
  'reconcileDailySafetyRevisionSignatureV2','finalizeDailySafetyRevisionV1','reconcileDailySafetyRevisionCompletionV1','getMyDailySafetySignoffV1',
  'recoverMyDailySafetySignatureV1','recoverMyDailySafetyCompletionV1']);
export const DELIVERY_PINS=Object.freeze({
  [BASE_PATH]:BASE_SHA,
  'tools/package8-current-source-r01.mjs':'bc214a5375c767c772329b2bc98ac6002cedabf9ec1d23bcce93353ed8563e42',
  'tools/package8-current-delivery-source-r01.mjs':'0b7304243c533973c2d855e53dd0fd259c89b35d49819ed6631eccba895d196f',
  'functions/daily-safety-signoff-recovery-service.js':'ed1a04e2b223f1a1592038fd416a95dd70ebe93b34e4928b4a0a9aad726164ec',
  'functions/daily-safety-signoff-recovery-callable-candidate.js':'10144e008af4bf3d4f3337736b822923434a58a5666cc9b09109d0c2eef0bcb5',
  'assets/js/daily-safety-completion-sdk-ports.js':'fbe39b0b3b9890d394a8fab7a8fbcb114c57358220ba345322c527a47f32405c',
  'assets/js/daily-safety-signoff-workspace.js':'b06ca8c9aae729b615772d542e736dd1f60f6e6bbcd724f1af9bbc80230848b9',
  'assets/js/daily-safety-signoff-page.js':'9e8771de648793f5a3562a2aaf70b1bccafaea8d243df04b6d2287f66970b122',
  'assets/js/daily-safety-signoff-recovery-store.js':'aa8dfeb68d9adfbf925dd586a44eda055e39c348fb365b7550928a118335a9fd'
});
const factory=`'use strict';
const delivery=require('./daily-safety-delivery-inactive');
const {createDailySafetySignoffRecoveryCallableCandidate}=require('./linked-field/daily-safety-signoff-recovery-callable-candidate');
const {canUseLegacyFieldForm}=require('./linked-field/legacy-field-form-boundary');
// Not configured main. No activation, SDK import or new identity source.
module.exports=options=>{
  const deny=()=>{throw Error('DAILY_DELIVERY_RECOVERY_FACTORY_UNAVAILABLE');};
  const keys=['onCall','HttpsError','db','authApi','Timestamp','FieldValue','now','readActivationMode','serviceAccount'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
  const v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return[k,d.value];}));
  return Object.freeze({...delivery(v),...createDailySafetySignoffRecoveryCallableCandidate({...v,canUseLegacyFieldForm})});
};
`;
const fail=()=>{throw Error('P8_CURRENT_DELIVERY_SOURCE_R02_DENIED');};
function validateRecord(record,count,version){
  if(record.sourceVersion!==version||Object.keys(record.files).length!==count||record.manifest.files.length!==count
    ||new Set(record.manifest.files.map(r=>r.path)).size!==count||record.acceptance.activationEnabled!==false)return fail();
  for(const row of record.manifest.files)if(typeof record.files[row.path]!=='string'||sha(record.files[row.path])!==row.sha256
    ||Buffer.byteLength(record.files[row.path])!==row.bytes)return fail();
}
export function buildCurrentDeliverySourceR02(read=readCurrentSourceInput){try{
  const inputs=new Map(),sources={};
  function pinned(name,pin,bytes){const b=read(name);if(!Buffer.isBuffer(b)||b.length>1048576||bytes!==undefined&&b.length!==bytes||sha(b)!==pin)return fail();
    const text=b.toString('utf8');if(!Buffer.from(text).equals(b))return fail();inputs.set(name,{path:name,bytes:b.length,sha256:pin});return text;}
  for(const [name,pin]of Object.entries(DELIVERY_PINS))sources[name]=pinned(name,pin);
  const base=JSON.parse(sources[BASE_PATH]);validateRecord(base,73,BASE_VERSION);
  if(sha(JSON.stringify({manifest:base.manifest,browserManifest:base.browserManifest}))!==BASE_VERSION
    ||base.manifest.callableNames.length!==17||JSON.stringify(base.manifest.deliveryCallableNames)!==JSON.stringify(DELIVERY_ROUTES.slice(0,10)))return fail();
  // Canonical server dependencies must still match. Old browser bytes are
  // validated against the archived record, then explicitly superseded below.
  for(const row of base.provenance.inputs)if(!row.path.startsWith('assets/js/daily-safety-'))pinned(row.path,row.sha256,row.bytes);
  const prior=JSON.parse(pinned(base.provenance.baseRecord.path,base.provenance.baseRecord.sha256));
  validateRecord(prior,69,base.baseSourceVersion);
  if(sha(JSON.stringify(prior.manifest))!==prior.sourceVersion)return fail();
  for(const row of prior.provenance.inputs)pinned(row.path,row.sha256,row.bytes);
  for(const row of prior.manifest.files)if(base.files[row.path]!==prior.files[row.path])return fail();
  const files={...base.files},manifest=structuredClone(base.manifest),rewrites=[];
  function add(name,body,source,pin){if(Object.hasOwn(files,name))return fail();files[name]=body;
    manifest.files.push({path:name,bytes:Buffer.byteLength(body),sha256:sha(body),source,sourceSha256:pin});}
  for(const source of ['functions/daily-safety-signoff-recovery-service.js','functions/daily-safety-signoff-recovery-callable-candidate.js']){
    let body=sources[source];
    for(const n of ['activation-mode','callable-error']){const from="require('../functions-employee-link/"+n+"')",to="require('../"+n+"')";
      if(body.includes(from)){if(body.split(from).length!==2)return fail();body=body.replace(from,to);rewrites.push({source,from,to});}}
    add('linked-field/'+source.slice('functions/'.length),body,source,DELIVERY_PINS[source]);
  }
  add(DELIVERY_FACTORY,factory,'GENERATED_FIXED_DELIVERY_RECOVERY_FACTORY',sha(factory));validateCurrentSourceClosure(files);
  const browserFiles=Object.fromEntries(Object.entries(sources).filter(([name])=>name.startsWith('assets/js/'))),browserTransitions=[];
  for(const row of base.browserManifest){const body=base.browserFiles[row.path];if(typeof body!=='string'||sha(body)!==row.sha256||Buffer.byteLength(body)!==row.bytes)return fail();
    const oldPin=base.provenance.inputs.find(r=>r.path===row.path);if(!oldPin||oldPin.sha256!==row.sha256||oldPin.bytes!==row.bytes)return fail();
    browserTransitions.push({path:row.path,priorSha256:row.sha256,currentSha256:sha(browserFiles[row.path]),
      treatment:row.sha256===sha(browserFiles[row.path])?'UNCHANGED':'SUPERSEDED_SOURCE_ONLY_NO_INHERITED_ACCEPTANCE'});}
  const imports={
    'daily-safety-completion-sdk-ports.js':[],
    'daily-safety-signoff-workspace.js':['./daily-safety-completion-sdk-ports.js'],
    'daily-safety-signoff-page.js':['./daily-safety-signoff-workspace.js'],
    'daily-safety-signoff-recovery-store.js':[]};
  for(const [name,body]of Object.entries(browserFiles)){
    if(/\bimport\s*\(|\brequire\s*\(/.test(body))return fail();
    const found=[...body.matchAll(/^import\s+[^;]+?from\s+'([^']+)';\r?$/gm)].map(m=>m[1]);
    if(JSON.stringify(found)!==JSON.stringify(imports[name.slice('assets/js/'.length)]))return fail();
  }
  if(!browserFiles['assets/js/daily-safety-signoff-workspace.js'].includes("PAL_DAILY_SAFETY_SIGNOFF_MODE='disabled'")
    ||!browserFiles['assets/js/daily-safety-signoff-page.js'].includes("PAL_DAILY_SAFETY_SIGNOFF_PAGE_MODE='disabled'"))return fail();
  manifest.files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);manifest.requireRewrites.push(...rewrites);manifest.canonicalFiles+=2;
  manifest.scope='CURRENT_DELIVERY_R02_INACTIVE_RECOVERY_EXTENSION_NO_RUNTIME_OR_RELEASE_CREDIT';
  manifest.qualification='All 73 archived server outputs unchanged. Two recovery sources and one inactive aggregate factory; 12 factory-only routes. Current four browser modules pinned. Existing configured main/17 routes untouched. No native/browser/Auth/HTTP/client-rules or release credit.';
  manifest.deliveryFactory=DELIVERY_FACTORY;manifest.deliveryCallableNames=[...DELIVERY_ROUTES];
  if(Object.keys(files).length!==76||manifest.files.length!==76||Object.keys(browserFiles).length!==4)return fail();
  const browserManifest=Object.entries(browserFiles).map(([path,body])=>({path,bytes:Buffer.byteLength(body),sha256:sha(body)}));
  const builderPath='tools/package8-current-delivery-source-r02.mjs',builder=read(builderPath);
  if(!Buffer.isBuffer(builder)||builder.length>1048576)return fail();inputs.set(builderPath,{path:builderPath,bytes:builder.length,sha256:sha(builder)});
  return {format:'pal-package8-current-delivery-source-r02',sourceVersion:sha(JSON.stringify({manifest,browserManifest})),baseSourceVersion:BASE_VERSION,
    files,manifest,browserFiles,browserManifest,
    provenance:{baseRecord:{path:BASE_PATH,sha256:BASE_SHA},preservedBaseOutputs:73,preservedOriginalOutputs:69,addedServerOutputs:3,
      inputs:[...inputs.values()],baseInputsVerified:prior.provenance.inputs.length,browserTransitions,
      addedBrowserSources:['assets/js/daily-safety-signoff-page.js','assets/js/daily-safety-signoff-recovery-store.js'],
      archivedR01Rebuilt:false,historicalEvidenceReconstructed:false},
    acceptance:{sourcePrepared:true,sdkExecuted:false,nativeExecuted:false,browserExecuted:false,httpExecuted:false,realAuthExecuted:false,
      executionApproved:false,activationEnabled:false,defaultExportsChanged:false,signedOriginalsChanged:false,releaseReady:false,packageComplete:false}};
}catch{return fail();}}
