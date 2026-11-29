// Read the immutable R05 record as data; replace only JR's two reviewed inputs.
// No historical builder, SDK, browser or server is executed.
import {readConnectedSourceInput} from './package8-current-delivery-source-r03.mjs';
import {sha,validateCurrentSourceClosure} from './package8-current-source-r01.mjs';
export const BASE_PATH='PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R05.json';
export const BASE_SHA='e46ffe1054a880ebd885a67db7e4a7f32b77a86ae4b190cd2004a9bbd20fc5f3';
export const BASE_VERSION='490b9a97ed4176a20698e63f213b37de1a708a6fb134c1dbe030dd83dcd9fc34';
export const CHANGES=Object.freeze([
  Object.freeze({path:'assets/js/daily-safety-signoff-page.js',bytes:11728,
    before:'eb235cf5865e330e0aef09a0338b029c3d5c102de79a73abeade1d0e543bd6e3',
    after:'70990d49cc3cdc49163e86131e6580b295d4e7af1be7fdcc2ecfea7bda56e77a'}),
  Object.freeze({path:'assets/js/daily-safety-signoff-workspace.js',bytes:14783,
    before:'b06ca8c9aae729b615772d542e736dd1f60f6e6bbcd724f1af9bbc80230848b9',
    after:'7e4b0a3dc06a8878e1410f51bc63e6c08c25b5059a3da20067d1a90bb9741c55'})
]);
const SELF='tools/package8-current-delivery-source-r06.mjs';
const deny=()=>{throw Error('P8_CURRENT_DELIVERY_R06_DENIED');};
export function buildCurrentDeliverySourceR06(read=readConnectedSourceInput){try{
  const snapshots=new Map(),inputs=new Map(),changed=new Set();
  function pin(name,expected,bytes){
    const raw=read(name);
    if(!Buffer.isBuffer(raw)||raw.length>1048576||!Buffer.from(raw.toString('utf8')).equals(raw)
      ||expected&&sha(raw)!==expected||bytes!==undefined&&raw.length!==bytes)return deny();
    const previous=snapshots.get(name);if(previous&&!previous.equals(raw))return deny();
    snapshots.set(name,Buffer.from(raw));inputs.set(name,{path:name,bytes:raw.length,sha256:sha(raw)});return raw.toString('utf8');
  }
  const base=JSON.parse(pin(BASE_PATH,BASE_SHA,644091));
  if(base.sourceVersion!==BASE_VERSION||sha(JSON.stringify({manifest:base.manifest,browserManifest:base.browserManifest,hostManifest:base.hostManifest}))!==BASE_VERSION
    ||base.manifest.files.length!==82||Object.keys(base.files).length!==82||base.browserManifest.length!==8
    ||base.provenance.inputs.length!==109||base.manifest.deliveryCallableNames.length!==14||base.manifest.callableNames.length!==17
    ||base.acceptance.activationEnabled!==false)return deny();
  for(const row of base.manifest.files)if(typeof base.files[row.path]!=='string'||sha(base.files[row.path])!==row.sha256||Buffer.byteLength(base.files[row.path])!==row.bytes)return deny();
  for(const row of base.browserManifest)if(typeof base.browserFiles[row.path]!=='string'||sha(base.browserFiles[row.path])!==row.sha256||Buffer.byteLength(base.browserFiles[row.path])!==row.bytes)return deny();
  for(const row of base.provenance.inputs){
    const change=CHANGES.find(c=>c.path===row.path);
    if(change){
      if(changed.has(row.path)||row.sha256!==change.before||base.browserManifest.find(r=>r.path===row.path)?.sha256!==change.before)return deny();
      changed.add(row.path);pin(row.path,change.after,change.bytes);
    }else pin(row.path,row.sha256,row.bytes);
  }
  if(changed.size!==2)return deny();
  const browserFiles={...base.browserFiles};for(const c of CHANGES)browserFiles[c.path]=snapshots.get(c.path).toString('utf8');
  for(const [name,body]of Object.entries(browserFiles)){
    if(/\bimport\s*\(|\brequire\s*\(/.test(body))return deny();
    const imports=[...body.matchAll(/^import\s+[^;]+?from\s+'([^']+)';\r?$/gm)].map(m=>m[1]);
    if(JSON.stringify(imports)!==JSON.stringify(base.provenance.browserImportClosure[name.slice(10)]))return deny();
    for(const spec of imports)if(!Object.hasOwn(browserFiles,'assets/js/'+spec.slice(2)))return deny();
  }
  if(!browserFiles[CHANGES[0].path].includes("PAL_DAILY_SAFETY_SIGNOFF_PAGE_MODE='disabled'"))return deny();
  const browserManifest=base.browserManifest.map(row=>changed.has(row.path)?{...row,bytes:Buffer.byteLength(browserFiles[row.path]),sha256:sha(browserFiles[row.path])}:row);
  validateCurrentSourceClosure(base.files);pin(SELF);
  for(const [name,raw]of snapshots)pin(name,sha(raw),raw.length);
  return {...base,format:'pal-package8-current-delivery-source-r06',browserFiles,browserManifest,
    sourceVersion:sha(JSON.stringify({manifest:base.manifest,browserManifest,hostManifest:base.hostManifest})),baseSourceVersion:BASE_VERSION,
    provenance:{...base.provenance,baseRecord:{path:BASE_PATH,sha256:BASE_SHA},inputs:[...inputs.values()],
      preservedBaseOutputs:82,changedServerOutputs:[],addedServerOutputs:0,priorBrowserFilesPreserved:6,
      changedBrowserFiles:CHANGES.map(c=>({...c})),addedBrowserFiles:0,historicalRuntimeCreditInherited:false},
    acceptance:{...base.acceptance,sourcePrepared:true,executionApproved:false,releaseReady:false,packageComplete:false}};
}catch{return deny();}}
