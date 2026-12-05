// Separate connected source record. No historical builder is invoked and no
// retained source, configured export, runtime, SDK or browser is executed.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {readCurrentSourceInput,validateCurrentSourceClosure,sha} from './package8-current-source-r01.mjs';
export const BASE_PATH='PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R02.json';
export const BASE_SHA='c5f5230519b647658b22c04c6a391deaaad5972015a6509513b9072d3e151d1d';
export const BASE_VERSION='102b9d978ae9d1eba489958ee415c16d941ac3c5f5ee69cbf20fd4cd1b10ee00';
export const DELIVERY_FACTORY='daily-safety-delivery-authoring-recovery-inactive.js';
export const HOST_PATH='tools/package8-project-signoff-block-r01.txt';
export const PROJECT_SHA='6e6241e13800946fe39c9f04d3a1b84342c1701f38e8b3e67598230293f268f8';
export const OUTSIDE_SHA='d9e655421dc1abd78ebd7ec8c64f339c37ceb7c568a91d0cf098bbb18e7c426e';
export const DELIVERY_ROUTES=Object.freeze(['getDailySafetyRevisionBaseV1','createDailySafetyRevisionV1','reconcileDailySafetyRevisionV1',
  'assignDailySafetyRevisionAttendeeV1','reconcileDailySafetyRevisionAttendeeAssignmentV1','signDailySafetyRevisionV2',
  'reconcileDailySafetyRevisionSignatureV2','finalizeDailySafetyRevisionV1','reconcileDailySafetyRevisionCompletionV1','getMyDailySafetySignoffV1',
  'recoverMyDailySafetySignatureV1','recoverMyDailySafetyCompletionV1','recoverMyDailySafetyRevisionV1']);
export const DELIVERY_PINS=Object.freeze({
  [BASE_PATH]:BASE_SHA,
  'tools/package8-current-source-r01.mjs':'bc214a5375c767c772329b2bc98ac6002cedabf9ec1d23bcce93353ed8563e42',
  'tools/package8-current-delivery-source-r02.mjs':'d7790ed21cb27144420b8d1f42cb06e8c09806ff879182d34acbcb5f8bf13b31',
  'functions/daily-safety-revision-recovery-service.js':'cb112a09854ebe1cea80a4624dc9d7c6a964eeb3595bf81f39cd437820e4bb09',
  'functions/daily-safety-revision-recovery-callable-candidate.js':'a8345f8f2ebe14033801a9d0f11241937ee1848b8a7c904b595f5af4df98a98a',
  'assets/js/daily-safety-project-revision.js':'9237969a0b39dd48bb614a326c7622a28e91a2f9c3578f8fa877fe1dc00a2102',
  'assets/js/daily-safety-project-panel.js':'466841ad5a117a963b0f51ba0191030ae59b449b3f7572c85f9da970308e3e9e',
  'assets/js/daily-safety-revision-recovery-store.js':'ce80743a06a6d3b3a5384267651b7a1a78972fc29ceded10fdef79822ae8ce39',
  [HOST_PATH]:'ac776b4847cf79506ca3b014bf02864534aca60dda423c4cbd2322cb5b3f980c',
  'tools/package8-authoring-reload-r01.json':'2c43b7c1965b1be7f9a84c39f607590dc9a5fa4dc308b3e368ff6750eda81061',
  'projects.html':PROJECT_SHA
});
const fail=()=>{throw Error('P8_CURRENT_DELIVERY_SOURCE_R03_DENIED');};
export function readConnectedSourceInput(name){
  if(!['projects.html','tests/daily-safety-project-revision.test.mjs','tests/daily-safety-project-panel.test.mjs',
    'tests/daily-safety-revision-recovery-store.test.mjs','tests/daily-safety-revision-recovery.test.mjs','tests/package8-project-host.test.mjs'].includes(name))return readCurrentSourceInput(name);
  const root=fileURLToPath(new URL('../',import.meta.url)),target=path.join(root,name),stat=fs.lstatSync(target);
  let part=root;for(const segment of name.split('/')){part=path.join(part,segment);if(fs.lstatSync(part).isSymbolicLink())return fail();}
  if(!stat.isFile()||stat.size>1048576||path.relative(fs.realpathSync(root),fs.realpathSync(target)).replaceAll('\\','/')!==name)return fail();
  return fs.readFileSync(target);
}
const factory=`'use strict';
const delivery=require('./daily-safety-delivery-recovery-inactive');
const {createDailySafetyRevisionRecoveryCallableCandidate}=require('./linked-field/daily-safety-revision-recovery-callable-candidate');
const {canUseLegacyFieldForm}=require('./linked-field/legacy-field-form-boundary');
// Inactive factory only. Configured main and default routes are unchanged.
module.exports=options=>{
  const deny=()=>{throw Error('DAILY_DELIVERY_AUTHORING_FACTORY_UNAVAILABLE');};
  const keys=['onCall','HttpsError','db','authApi','Timestamp','FieldValue','now','readActivationMode','serviceAccount'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
  const v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return[k,d.value];}));
  return Object.freeze({...delivery(v),...createDailySafetyRevisionRecoveryCallableCandidate({...v,canUseLegacyFieldForm})});
};
`;
export function buildCurrentDeliverySourceR03(read=readConnectedSourceInput){try{
  const inputs=new Map(),sources={};
  function pin(name,expected,bytes){const b=read(name);if(!Buffer.isBuffer(b)||b.length>1048576||bytes!==undefined&&b.length!==bytes||sha(b)!==expected)return fail();
    const s=b.toString('utf8');if(!Buffer.from(s).equals(b))return fail();inputs.set(name,{path:name,bytes:b.length,sha256:expected});return s;}
  for(const [name,expected]of Object.entries(DELIVERY_PINS))sources[name]=pin(name,expected);
  const base=JSON.parse(sources[BASE_PATH]);
  if(base.sourceVersion!==BASE_VERSION||sha(JSON.stringify({manifest:base.manifest,browserManifest:base.browserManifest}))!==BASE_VERSION||
    Object.keys(base.files).length!==76||base.manifest.files.length!==76||new Set(base.manifest.files.map(r=>r.path)).size!==76||
    base.manifest.callableNames.length!==17||JSON.stringify(base.manifest.deliveryCallableNames)!==JSON.stringify(DELIVERY_ROUTES.slice(0,12))||base.acceptance.activationEnabled!==false)return fail();
  for(const row of base.manifest.files)if(typeof base.files[row.path]!=='string'||sha(base.files[row.path])!==row.sha256||Buffer.byteLength(base.files[row.path])!==row.bytes)return fail();
  // Read and validate retained canonical inputs, never execute/rebuild them.
  for(const row of base.provenance.inputs)pin(row.path,row.sha256,row.bytes);
  const files={...base.files},manifest=structuredClone(base.manifest),rewrites=[];
  function add(name,body,source,pin){if(Object.hasOwn(files,name))return fail();files[name]=body;manifest.files.push({path:name,bytes:Buffer.byteLength(body),sha256:sha(body),source,sourceSha256:pin});}
  for(const source of ['functions/daily-safety-revision-recovery-service.js','functions/daily-safety-revision-recovery-callable-candidate.js']){
    let body=sources[source];
    const expected=source.endsWith('-service.js')?['activation-mode']:['activation-mode','callable-error'];
    for(const name of expected){const from="require('../functions-employee-link/"+name+"')",to="require('../"+name+"')";
      if(body.split(from).length!==2)return fail();body=body.replace(from,to);rewrites.push({source,from,to});}
    if(body.includes('../functions-employee-link/'))return fail();
    add('linked-field/'+source.slice('functions/'.length),body,source,DELIVERY_PINS[source]);
  }
  add(DELIVERY_FACTORY,factory,'GENERATED_FIXED_AUTHORING_RECOVERY_FACTORY',sha(factory));validateCurrentSourceClosure(files);
  const browserFiles={};
  if(base.browserManifest.length!==4||Object.keys(base.browserFiles).length!==4)return fail();
  for(const row of base.browserManifest){const current=pin(row.path,row.sha256,row.bytes);
    if(current!==base.browserFiles[row.path])return fail();browserFiles[row.path]=current;}
  for(const name of Object.keys(DELIVERY_PINS).filter(p=>p.startsWith('assets/js/')))browserFiles[name]=sources[name];
  const imports={
    'daily-safety-completion-sdk-ports.js':[],
    'daily-safety-signoff-workspace.js':['./daily-safety-completion-sdk-ports.js'],
    'daily-safety-signoff-page.js':['./daily-safety-signoff-workspace.js'],
    'daily-safety-signoff-recovery-store.js':[],
    'daily-safety-project-revision.js':[],
    'daily-safety-project-panel.js':['./daily-safety-project-revision.js','./daily-safety-signoff-page.js'],
    'daily-safety-revision-recovery-store.js':[]};
  for(const [name,body]of Object.entries(browserFiles)){
    if(/\bimport\s*\(|\brequire\s*\(/.test(body))return fail();
    const found=[...body.matchAll(/^import\s+[^;]+?from\s+'([^']+)';\r?$/gm)].map(m=>m[1]);
    if(JSON.stringify(found)!==JSON.stringify(imports[name.slice('assets/js/'.length)]))return fail();
    for(const spec of found)if(!Object.hasOwn(browserFiles,'assets/js/'+spec.slice(2)))return fail();
  }
  for(const [name,label]of [['daily-safety-signoff-workspace.js','PAL_DAILY_SAFETY_SIGNOFF_MODE'],['daily-safety-signoff-page.js','PAL_DAILY_SAFETY_SIGNOFF_PAGE_MODE'],
    ['daily-safety-project-revision.js','PAL_DAILY_SAFETY_PROJECT_REVISION_MODE'],['daily-safety-project-panel.js','PAL_DAILY_SAFETY_PROJECT_PANEL_MODE']]){
    if(!browserFiles['assets/js/'+name].includes(label+"='disabled'"))return fail();}
  const hostBlock=sources[HOST_PATH],normalized=hostBlock.replace(/\r\n/g,'\n').trimEnd()+'\n\n';
  if(!hostBlock.includes('const PAL_DAILY_SIGNOFF_PROJECT_UI_ENABLED = false;'))return fail();
  const hostImports=[...hostBlock.matchAll(/^  import\s+[^;]+?from\s+'([^']+)';\r?$/gm)].map(m=>m[1]);
  if(JSON.stringify(hostImports)!==JSON.stringify(['./assets/js/daily-safety-project-panel.js','./assets/js/daily-safety-signoff-recovery-store.js','./assets/js/daily-safety-revision-recovery-store.js']))return fail();
  for(const spec of hostImports)if(!Object.hasOwn(browserFiles,spec.slice(2)))return fail();
  const page=sources['projects.html'],rawBlock=normalized.replace(/\n/g,'\r\n'),at=page.indexOf(rawBlock);
  if(at<0||page.indexOf(rawBlock,at+1)!==-1||sha(page.slice(0,at)+page.slice(at+rawBlock.length))!==OUTSIDE_SHA)return fail();
  const evidence=JSON.parse(sources['tools/package8-authoring-reload-r01.json']);
  if(evidence.projects.afterSha256!==PROJECT_SHA||evidence.projects.outsideByteEquality!==true)return fail();
  for(const row of evidence.files)pin(row.path,row.sha256,row.bytes);
  manifest.files.sort((a,b)=>a.path.localeCompare(b.path));manifest.requireRewrites.push(...rewrites);manifest.canonicalFiles+=2;
  manifest.deliveryFactory=DELIVERY_FACTORY;manifest.deliveryCallableNames=[...DELIVERY_ROUTES];
  manifest.scope='CURRENT_DELIVERY_R03_INACTIVE_CONNECTED_AUTHORING_RECOVERY_NO_NATIVE_CREDIT';
  manifest.qualification='All 76 prior server outputs/default17 routes preserved. Two current recovery modules and one inactive aggregate add factory-only route13. Seven browser modules and disabled current-app block pinned. No SDK/native/browser/Auth/HTTP or release acceptance.';
  const browserManifest=Object.entries(browserFiles).map(([path,body])=>({path,bytes:Buffer.byteLength(body),sha256:sha(body)}));
  const hostManifest={path:HOST_PATH,bytes:Buffer.byteLength(hostBlock),sha256:sha(hostBlock),imports:hostImports,activationEnabled:false};
  if(Object.keys(files).length!==79||manifest.files.length!==79||browserManifest.length!==7)return fail();
  const builderPath='tools/package8-current-delivery-source-r03.mjs',builder=read(builderPath);
  if(!Buffer.isBuffer(builder)||builder.length>1048576||!Buffer.from(builder.toString('utf8')).equals(builder))return fail();
  inputs.set(builderPath,{path:builderPath,bytes:builder.length,sha256:sha(builder)});
  return {format:'pal-package8-current-delivery-source-r03',sourceVersion:sha(JSON.stringify({manifest,browserManifest,hostManifest})),baseSourceVersion:BASE_VERSION,
    files,manifest,browserFiles,browserManifest,hostBlock,hostManifest,
    provenance:{baseRecord:{path:BASE_PATH,sha256:BASE_SHA},preservedBaseOutputs:76,preservedDefaultRoutes:17,addedServerOutputs:3,baseInputsVerified:base.provenance.inputs.length,
      inputs:[...inputs.values()],browserImportClosure:imports,priorBrowserFilesPreserved:4,addedBrowserFiles:3,
      projects:{path:'projects.html',bytes:Buffer.byteLength(page),sha256:PROJECT_SHA,outsideBytes:Buffer.byteLength(page)-Buffer.byteLength(rawBlock),outsideSha256:OUTSIDE_SHA,embedded:false},
      oldRecordsOrBuildersRebuilt:false,historicalEvidenceReconstructed:false},
    acceptance:{sourcePrepared:true,sdkExecuted:false,nativeExecuted:false,browserExecuted:false,realAuthExecuted:false,httpExecuted:false,
      executionApproved:false,activationEnabled:false,defaultExportsChanged:false,signedOriginalsChanged:false,releaseReady:false,packageComplete:false}};
}catch{return fail();}}
