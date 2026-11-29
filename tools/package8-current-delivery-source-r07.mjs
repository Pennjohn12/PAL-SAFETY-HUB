// Exact source-only successor. Immutable R06 data; no SDK/runtime invocation.
import {readConnectedSourceInput} from './package8-current-delivery-source-r03.mjs';
import {sha,validateCurrentSourceClosure} from './package8-current-source-r01.mjs';
export const BASE_PATH='PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R06.json';
export const BASE_SHA='1a6c43869be2039811d0b4f1d69d972ae7403807e77e07f67cb40eb6b9f3f3d7';
export const BASE_VERSION='b06144f2ec05181adbe3cc722d5f498199d5cb552b32eb727eed40c11d3b08c5';
export const CHANGES=Object.freeze([
  {
    "source": "functions/daily-safety-revision-service.js",
    "target": "linked-field/daily-safety-revision-service.js",
    "beforeSource": "66b71253c9915c47c83cbc364362bd6f13571cd1cf526439e8d49d1f2d673a99",
    "beforeOutput": "21372c08e2246362522e0fd02b6491a1c476477f2309e763faa889ca03db7f5f",
    "bytes": 10341,
    "afterSource": "af7f51cbf69dc3765beb5619fcb6a2caa2448c5d03ea369cb71468fb615c599f",
    "rewrites": [
      "privileged-auth-policy",
      "activation-mode"
    ],
    "oldSource": "functions/daily-safety-revision-service.js"
  },
  {
    "source": "functions/daily-safety-signoff-view-service.js",
    "target": "linked-field/daily-safety-signoff-view-service.js",
    "beforeSource": "d8adda8e5a35f776067700b161cbd5ccd3656458fd2f8ea5428a86691aeabac7",
    "beforeOutput": "1b0b042e612c73f8ed13a055b3c64c8bb9664837c2a1d18696b56f22a030404e",
    "bytes": 3809,
    "afterSource": "21d719f95fc752eaedd88d1110a067eef05d1bb71dbffe61720eb8a0f5b11251",
    "rewrites": [
      "activation-mode"
    ],
    "oldSource": "functions/daily-safety-signoff-view-service.js"
  },
  {
    "source": "functions/daily-safety-revision-assignment-service.js",
    "target": "linked-field/daily-safety-revision-assignment-service.js",
    "beforeSource": "5d7262fa6448bb0bd83cab13167844b77969d154c24efdc4cbacebc36ba99ab8",
    "beforeOutput": "09e09e63e164e0741cd73aa040ae3e2d2821a28d1f5f78d9162df254edf991ed",
    "bytes": 5931,
    "afterSource": "6410b419b5fdf6d1655f674cf8f69a9d51ae05f991fc377ace33ab3045120af2",
    "rewrites": [
      "privileged-auth-policy",
      "activation-mode"
    ],
    "oldSource": "functions/daily-safety-revision-assignment-service.js"
  },
  {
    "source": "functions/daily-safety-revision-completion-service.js",
    "target": "linked-field/daily-safety-revision-completion-service.js",
    "beforeSource": "4b59d346226f3acd262dc9ff5cc9ef7b860c13272997aff6dc76e3a89ca27fb3",
    "beforeOutput": "71689a1d8eb20b7a8d317b8e025a5b124494fb00efec89abb025b05b4c088acf",
    "bytes": 7154,
    "afterSource": "75a2dc3e2ef8f0a50bb25c03f18fef8c60b95f61651858cad8ee1a05a240b873",
    "rewrites": [
      "privileged-auth-policy",
      "activation-mode"
    ],
    "oldSource": "functions/daily-safety-revision-completion-service.js"
  },
  {
    "source": "functions/daily-safety-revision-signature-v2-service.js",
    "target": "linked-field/daily-safety-revision-signature-v2-service.js",
    "beforeSource": "ae58b3cc80da5682de6b3ff18294736b24e9de410fd98c05022878526b78dabb",
    "beforeOutput": "65a4a8e31bb93734f6cb3b39cf995bb20fb4079dbcde1ce2ebd017ebe116099b",
    "bytes": 8122,
    "afterSource": "91e348d024fab476b4dd1f6fafde3e3f0858c20d22ae35a28ffefc0d41bf5cfb",
    "rewrites": [
      "activation-mode"
    ],
    "oldSource": "GENERATED_PINNED_SIGNATURE_V2"
  }
].map(r=>Object.freeze({...r,rewrites:Object.freeze(r.rewrites)})));
const deny=()=>{throw Error('P8_CURRENT_DELIVERY_R07_DENIED');};
export function buildCurrentDeliverySourceR07(read=readConnectedSourceInput){try{
  const snapshots=new Map(),inputs=new Map(),changed=new Set();
  function pin(name,expected,bytes){
    const raw=read(name);
    if(!Buffer.isBuffer(raw)||raw.length>1048576||!Buffer.from(raw.toString('utf8')).equals(raw)||
      expected&&sha(raw)!==expected||bytes!==undefined&&raw.length!==bytes)return deny();
    const previous=snapshots.get(name);if(previous&&!previous.equals(raw))return deny();
    snapshots.set(name,Buffer.from(raw));inputs.set(name,{path:name,bytes:raw.length,sha256:sha(raw)});return raw.toString('utf8');
  }
  const base=JSON.parse(pin(BASE_PATH,BASE_SHA,645823));
  if(base.sourceVersion!==BASE_VERSION||sha(JSON.stringify({manifest:base.manifest,browserManifest:base.browserManifest,hostManifest:base.hostManifest}))!==BASE_VERSION||
    base.manifest.files.length!==82||Object.keys(base.files).length!==82||base.browserManifest.length!==8||base.provenance.inputs.length!==111||
    base.manifest.deliveryCallableNames.length!==14||base.manifest.callableNames.length!==17||base.acceptance.activationEnabled!==false)return deny();
  for(const row of base.manifest.files)if(typeof base.files[row.path]!=='string'||sha(base.files[row.path])!==row.sha256||Buffer.byteLength(base.files[row.path])!==row.bytes)return deny();
  for(const row of base.browserManifest)if(typeof base.browserFiles[row.path]!=='string'||sha(base.browserFiles[row.path])!==row.sha256||Buffer.byteLength(base.browserFiles[row.path])!==row.bytes)return deny();
  for(const row of base.provenance.inputs){
    const c=CHANGES.find(c=>c.source===row.path);
    if(c){
      const old=base.manifest.files.find(r=>r.path===c.target);
      if(changed.has(c.source)||row.sha256!==c.beforeSource||old?.sha256!==c.beforeOutput||old.source!==c.oldSource)return deny();
      changed.add(c.source);pin(c.source,c.afterSource,c.bytes);
    }else pin(row.path,row.sha256,row.bytes);
  }
  if(changed.size!==5)return deny();
  const files={...base.files},manifest=structuredClone(base.manifest);
  for(const c of CHANGES){
    let body=snapshots.get(c.source).toString('utf8');
    for(const name of c.rewrites){
      const before="require('../functions-employee-link/"+name+"')";
      if(body.split(before).length!==2)return deny();
      body=body.replace(before,"require('../"+name+"')");
    }
    files[c.target]=body;
    manifest.files=manifest.files.map(row=>row.path===c.target?{...row,bytes:Buffer.byteLength(body),sha256:sha(body),source:c.source,sourceSha256:c.afterSource}:row);
  }
  validateCurrentSourceClosure(files);
  manifest.scope='CURRENT_DELIVERY_R07_INACTIVE_SESSION_SETTLEMENT_NO_NATIVE_CREDIT';
  manifest.qualification='Five actual current service settlement checks corrected; browser/host/routes unchanged. Source and injected evidence only.';
  pin('tools/package8-current-delivery-source-r07.mjs');
  for(const [name,raw]of snapshots)pin(name,sha(raw),raw.length);
  return {...base,format:'pal-package8-current-delivery-source-r07',files,manifest,
    sourceVersion:sha(JSON.stringify({manifest,browserManifest:base.browserManifest,hostManifest:base.hostManifest})),baseSourceVersion:BASE_VERSION,
    provenance:{...base.provenance,baseRecord:{path:BASE_PATH,sha256:BASE_SHA},inputs:[...inputs.values()],preservedBaseOutputs:77,
      changedServerOutputs:CHANGES.map(c=>({path:c.target,source:c.source,before:c.beforeOutput,after:sha(files[c.target])})),
      addedServerOutputs:0,priorBrowserFilesPreserved:8,changedBrowserFiles:[],addedBrowserFiles:0,historicalRuntimeCreditInherited:false},
    acceptance:{...base.acceptance,sourcePrepared:true,executionApproved:false,releaseReady:false,packageComplete:false}};
}catch{return deny();}}
