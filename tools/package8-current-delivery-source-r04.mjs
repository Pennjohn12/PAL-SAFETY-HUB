// Source-only successor: retained R03 bytes are data, never rebuilt or executed.
import {readConnectedSourceInput} from './package8-current-delivery-source-r03.mjs';
import {sha,validateCurrentSourceClosure} from './package8-current-source-r01.mjs';
export const BASE_PATH='PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R03.json';
export const FACTORY='daily-safety-delivery-completed-own-view-inactive.js';
const pinPath='tools/package8-current-delivery-source-r04-pins.json';
const pinBytes=readConnectedSourceInput(pinPath);
if(sha(pinBytes)!=='c25159f48abed6efd5670624be42dc7e547bfdd736c539589d6c551873b79278')throw Error('P8_CURRENT_DELIVERY_R04_PINS_DENIED');
const expected=JSON.parse(pinBytes);
const deny=()=>{throw Error('P8_CURRENT_DELIVERY_R04_DENIED');};
const factory=`'use strict';
const base=require('./daily-safety-delivery-authoring-recovery-inactive');
const {createDailySafetyCompletedOwnViewCallableCandidate}=require('./linked-field/daily-safety-completed-own-view-callable-candidate');
const {canUseLegacyFieldForm}=require('./linked-field/legacy-field-form-boundary');
module.exports=options=>{
 const deny=()=>{throw Error('DAILY_COMPLETED_FACTORY_UNAVAILABLE');};
 const keys=['onCall','HttpsError','db','authApi','Timestamp','FieldValue','now','readActivationMode','serviceAccount'];
 if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
 const v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return[k,d.value];}));
 return Object.freeze({...base(v),...createDailySafetyCompletedOwnViewCallableCandidate({...v,canUseLegacyFieldForm})});
};
`;
export function buildCurrentDeliverySourceR04(read=readConnectedSourceInput){try{
 const inputs=new Map();
 function pin(name,hash,bytes){const b=read(name);if(!Buffer.isBuffer(b)||b.length>1048576||sha(b)!==hash||bytes!==undefined&&bytes!==b.length||!Buffer.from(b.toString()).equals(b))return deny();inputs.set(name,{path:name,sha256:hash,bytes:b.length});return b.toString();}
 const current=Object.fromEntries(Object.entries(expected).map(([p,h])=>[p,pin(p,h)]));
 const base=JSON.parse(current[BASE_PATH]);
 if(base.sourceVersion!==sha(JSON.stringify({manifest:base.manifest,browserManifest:base.browserManifest,hostManifest:base.hostManifest}))||base.manifest.files.length!==79||Object.keys(base.files).length!==79||base.browserManifest.length!==7||base.manifest.callableNames.length!==17||base.acceptance.activationEnabled!==false)return deny();
 for(const r of base.manifest.files)if(typeof base.files[r.path]!=='string'||sha(base.files[r.path])!==r.sha256||Buffer.byteLength(base.files[r.path])!==r.bytes)return deny();
 const replaced=new Set(['assets/js/daily-safety-signoff-page.js','projects.html']);
 for(const r of base.provenance.inputs)if(!replaced.has(r.path))pin(r.path,r.sha256,r.bytes);
 // Verify exact old/new patch, not arbitrary browser source drift.
 const patch=current['tools/package8-completed-own-view-integration-r01.patch'].replace(/\r\n/g,'\n').trimEnd().split('\n');
 if(patch[0]!=='--- a/assets/js/daily-safety-signoff-page.js'||patch[1]!=='+++ b/assets/js/daily-safety-signoff-page.js'||!/^@@ -1,\d+ \+1,\d+ @@$/.test(patch[2]))return deny();
 const before=patch.slice(3).filter(l=>l[0]==='-').map(l=>l.slice(1)).join('\n')+'\n',after=patch.slice(3).filter(l=>l[0]==='+').map(l=>l.slice(1)).join('\n')+'\n';
 if(before!==base.browserFiles['assets/js/daily-safety-signoff-page.js'].replace(/\r\n/g,'\n')||after!==current['assets/js/daily-safety-signoff-page.js'].replace(/\r\n/g,'\n'))return deny();
 const host=base.hostBlock, normalized=host.replace(/\r\n/g,'\n').trimEnd(),page=current['projects.html'].replace(/\r\n/g,'\n');
 if(!host.includes('const PAL_DAILY_SIGNOFF_PROJECT_UI_ENABLED = false;')||page.split(normalized).length!==2)return deny();
 const files={...base.files},manifest=structuredClone(base.manifest);
 function add(name,body,source){if(Object.hasOwn(files,name))return deny();files[name]=body;manifest.files.push({path:name,bytes:Buffer.byteLength(body),sha256:sha(body),source,sourceSha256:expected[source]??sha(body)});}
 const rewrites=[];
 for(const p of ['functions/daily-safety-completed-own-view-service.js','functions/daily-safety-completed-own-view-callable-candidate.js']){
  let body=current[p];for(const name of p.endsWith('-service.js')?['activation-mode']:['activation-mode','callable-error']){
   const from="require('../functions-employee-link/"+name+"')",to="require('../"+name+"')";if(body.split(from).length!==2)return deny();body=body.replace(from,to);rewrites.push({source:p,from,to});
  }if(body.includes('../functions-employee-link/'))return deny();add('linked-field/'+p.slice(10),body,p);
 }
 add(FACTORY,factory,'GENERATED_FIXED_COMPLETED_OWN_FACTORY');validateCurrentSourceClosure(files);
 const browserFiles={...base.browserFiles};
 for(const r of base.browserManifest){if(sha(base.browserFiles[r.path])!==r.sha256||Buffer.byteLength(base.browserFiles[r.path])!==r.bytes)return deny();browserFiles[r.path]=replaced.has(r.path)?current[r.path]:pin(r.path,r.sha256,r.bytes);}
 browserFiles['assets/js/daily-safety-completed-own-view.js']=current['assets/js/daily-safety-completed-own-view.js'];
 const imports={...base.provenance.browserImportClosure,'daily-safety-signoff-page.js':['./daily-safety-signoff-workspace.js','./daily-safety-completed-own-view.js'],'daily-safety-completed-own-view.js':[]};
 for(const [p,body]of Object.entries(browserFiles)){
  if(/\bimport\s*\(|\brequire\s*\(/.test(body))return deny();
  const found=[...body.matchAll(/^import\s+[^;]+?from\s+'([^']+)';\r?$/gm)].map(m=>m[1]);
  if(JSON.stringify(found)!==JSON.stringify(imports[p.slice(10)]))return deny();
  for(const spec of found)if(!Object.hasOwn(browserFiles,'assets/js/'+spec.slice(2)))return deny();
 }
 if(!browserFiles['assets/js/daily-safety-signoff-page.js'].includes("PAL_DAILY_SAFETY_SIGNOFF_PAGE_MODE='disabled'"))return deny();
 manifest.files.sort((a,b)=>a.path.localeCompare(b.path));manifest.requireRewrites.push(...rewrites);manifest.canonicalFiles+=2;manifest.deliveryFactory=FACTORY;
 manifest.deliveryCallableNames=[...base.manifest.deliveryCallableNames,'getMyCompletedDailySafetyRevisionV1'];
 manifest.scope='CURRENT_DELIVERY_R04_INACTIVE_COMPLETED_OWN_VIEW_NO_NATIVE_CREDIT';
 manifest.qualification='79 server outputs and 17 configured routes preserved; exact reviewed completed-own-view patch, 8 browser modules and one new inactive route. No runtime or live acceptance.';
 const browserManifest=Object.entries(browserFiles).map(([path,body])=>({path,bytes:Buffer.byteLength(body),sha256:sha(body)})),hostManifest=structuredClone(base.hostManifest);
 pin(pinPath,sha(pinBytes),pinBytes.length);
 const self='tools/package8-current-delivery-source-r04.mjs',selfBytes=read(self);
 if(!Buffer.isBuffer(selfBytes)||selfBytes.length>1048576||!Buffer.from(selfBytes.toString()).equals(selfBytes))return deny();
 inputs.set(self,{path:self,bytes:selfBytes.length,sha256:sha(selfBytes)});
 return {format:'pal-package8-current-delivery-source-r04',sourceVersion:sha(JSON.stringify({manifest,browserManifest,hostManifest})),baseSourceVersion:base.sourceVersion,files,manifest,browserFiles,browserManifest,hostBlock:host,hostManifest,
  provenance:{baseRecord:{path:BASE_PATH,sha256:expected[BASE_PATH]},inputs:[...inputs.values()],preservedBaseOutputs:79,preservedDefaultRoutes:17,addedServerOutputs:3,priorBrowserFilesPreserved:6,changedBrowserFiles:['assets/js/daily-safety-signoff-page.js'],addedBrowserFiles:1,browserImportClosure:imports,projects:{path:'projects.html',sha256:expected['projects.html'],embedded:false,unchangedP8Block:true},oldRecordsOrBuildersRebuilt:false,historicalEvidenceReconstructed:false},
  acceptance:{sourcePrepared:true,sdkExecuted:false,nativeExecuted:false,browserExecuted:false,realAuthExecuted:false,httpExecuted:false,executionApproved:false,activationEnabled:false,defaultExportsChanged:false,signedOriginalsChanged:false,releaseReady:false,packageComplete:false}};
}catch{return deny();}}
