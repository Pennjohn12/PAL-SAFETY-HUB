// Exact source-only successor for the reproduced submission settlement defect.
// R04 is retained as data. No historical builder, SDK or server is executed.
import {readConnectedSourceInput} from './package8-current-delivery-source-r03.mjs';
import {sha,validateCurrentSourceClosure} from './package8-current-source-r01.mjs';
export const BASE_PATH='PAL_CONTROL/PACKAGE_8_CURRENT_DELIVERY_SOURCE_R04.json';
export const BASE_SHA='687c0c77cc3ab92c0c00c0815ddb979673fe4a8f4363da51c20e28d082442c88';
export const BASE_VERSION='921c6a81318d30484f3f05a660ce1f7cc24a869bfd8b6c7e1bb20411c043bc42';
export const SOURCE='functions/linked-field-submission-session.js';
export const TARGET='linked-field/linked-field-submission-session.js';
export const SOURCE_SHA='3a56dd2cbe0bd6959febb5aefada6ee6d92930509fe113fd8777695bb5f28556';
const SELF='tools/package8-current-delivery-source-r05.mjs';
const deny=()=>{throw Error('P8_CURRENT_DELIVERY_R05_DENIED');};
export function buildCurrentDeliverySourceR05(read=readConnectedSourceInput){try{
  const snapshots=new Map(),inputs=new Map();
  function pin(name,expected,bytes){
    const raw=read(name);
    if(!Buffer.isBuffer(raw)||raw.length>1048576||!Buffer.from(raw.toString('utf8')).equals(raw)
      ||expected&&sha(raw)!==expected||bytes!==undefined&&raw.length!==bytes)return deny();
    const previous=snapshots.get(name);if(previous&&!previous.equals(raw))return deny();
    snapshots.set(name,Buffer.from(raw));inputs.set(name,{path:name,bytes:raw.length,sha256:sha(raw)});return raw.toString('utf8');
  }
  const base=JSON.parse(pin(BASE_PATH,BASE_SHA,642924));
  if(base.sourceVersion!==BASE_VERSION||sha(JSON.stringify({manifest:base.manifest,browserManifest:base.browserManifest,hostManifest:base.hostManifest}))!==BASE_VERSION
    ||base.manifest.files.length!==82||Object.keys(base.files).length!==82||base.browserManifest.length!==8
    ||base.manifest.deliveryCallableNames.length!==14||base.manifest.callableNames.length!==17
    ||base.acceptance.activationEnabled!==false)return deny();
  for(const row of base.manifest.files)if(typeof base.files[row.path]!=='string'||sha(base.files[row.path])!==row.sha256||Buffer.byteLength(base.files[row.path])!==row.bytes)return deny();
  const old=base.manifest.files.find(row=>row.path===TARGET);
  if(old?.sha256!=='3052436c162146e96a23a236914fae5efe172084aecf37c53827294be2802092'||old.source!==SOURCE)return deny();
  let changed=false;
  for(const row of base.provenance.inputs){
    if(row.path===SOURCE){if(changed||row.sha256!==old.sourceSha256)return deny();changed=true;pin(SOURCE,SOURCE_SHA,5184);}
    else pin(row.path,row.sha256,row.bytes);
  }
  if(!changed)return deny();
  let body=snapshots.get(SOURCE).toString('utf8');
  for(const name of ['activation-mode','callable-error']){
    const from="require('../functions-employee-link/"+name+"')",to="require('../"+name+"')";
    if(body.split(from).length!==2)return deny();body=body.replace(from,to);
  }
  const files={...base.files,[TARGET]:body},manifest=structuredClone(base.manifest);
  manifest.files=manifest.files.map(row=>row.path===TARGET?{...row,bytes:Buffer.byteLength(body),sha256:sha(body),sourceSha256:SOURCE_SHA}:row);
  validateCurrentSourceClosure(files);
  manifest.scope='CURRENT_DELIVERY_R05_INACTIVE_SUBMISSION_SETTLEMENT_NO_NATIVE_CREDIT';
  manifest.qualification='R04 browser/host and route sets preserved; one existing submission session output corrected. Source and injected evidence only.';
  pin(SELF);
  // Recheck snapshots before publication; never let a mixed read acquire a pin.
  for(const [name,raw]of snapshots)pin(name,sha(raw),raw.length);
  return {...base,format:'pal-package8-current-delivery-source-r05',files,manifest,
    sourceVersion:sha(JSON.stringify({manifest,browserManifest:base.browserManifest,hostManifest:base.hostManifest})),baseSourceVersion:BASE_VERSION,
    provenance:{...base.provenance,baseRecord:{path:BASE_PATH,sha256:BASE_SHA},inputs:[...inputs.values()],
      preservedBaseOutputs:81,changedServerOutputs:[{path:TARGET,before:old.sha256,after:sha(body),source:SOURCE}],
      addedServerOutputs:0,priorBrowserFilesPreserved:8,changedBrowserFiles:[],addedBrowserFiles:0,
      historicalRuntimeCreditInherited:false},
    acceptance:{...base.acceptance,sourcePrepared:true,executionApproved:false,releaseReady:false,packageComplete:false}};
}catch{return deny();}}
