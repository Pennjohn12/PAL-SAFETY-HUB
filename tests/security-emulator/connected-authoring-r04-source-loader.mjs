// Closed, pinned source loader only. No SDK resolution or runtime invocation.
import * as crypto from 'node:crypto';
import path from 'node:path';
export const CONNECTED_AUTHORING_SOURCE_VERSION='9ff585eba63032d89a9200120ab3a878b2695de3462bbfbf146f718d85f9f3c8';
export const CONNECTED_AUTHORING_RECORD_SHA256='f5388e028bc47c9943f55d01e98a1d4f45a4601a853f8baafaf792d2963f0662';
export const CONNECTED_AUTHORING_RECORD_BYTES=647692;
export const CONNECTED_AUTHORING_ROUTES=Object.freeze(['getDailySafetyRevisionBaseV1','createDailySafetyRevisionV1','reconcileDailySafetyRevisionV1',
  'assignDailySafetyRevisionAttendeeV1','reconcileDailySafetyRevisionAttendeeAssignmentV1','signDailySafetyRevisionV2',
  'reconcileDailySafetyRevisionSignatureV2','finalizeDailySafetyRevisionV1','reconcileDailySafetyRevisionCompletionV1','getMyDailySafetySignoffV1',
  'recoverMyDailySafetySignatureV1','recoverMyDailySafetyCompletionV1','recoverMyDailySafetyRevisionV1','getMyCompletedDailySafetyRevisionV1']);
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P8_CONNECTED_AUTHORING_SOURCE_DENIED');};
export function loadConnectedAuthoringSource(bytes){try{
  if(!Buffer.isBuffer(bytes)||bytes.length!==CONNECTED_AUTHORING_RECORD_BYTES||sha(bytes)!==CONNECTED_AUTHORING_RECORD_SHA256)return deny();
  const b=JSON.parse(bytes);
  if(b.format!=='pal-package8-current-delivery-source-r07'||b.sourceVersion!==CONNECTED_AUTHORING_SOURCE_VERSION||
    sha(JSON.stringify({manifest:b.manifest,browserManifest:b.browserManifest,hostManifest:b.hostManifest}))!==CONNECTED_AUTHORING_SOURCE_VERSION||
    b.manifest.files.length!==82||Object.keys(b.files).length!==82||b.browserManifest.length!==8||
    b.manifest.deliveryFactory!=='daily-safety-delivery-completed-own-view-inactive.js'||
    JSON.stringify(b.manifest.deliveryCallableNames)!==JSON.stringify(CONNECTED_AUTHORING_ROUTES)||b.acceptance.activationEnabled!==false)return deny();
  const names=new Set();
  for(const row of b.manifest.files){const name=row.path,body=b.files[name];
    if(typeof name!=='string'||!/^[-A-Za-z0-9_.]+(?:\/[-A-Za-z0-9_.]+)*$/.test(name)||path.posix.normalize(name)!==name||
      name.split('/').some(s=>s==='.'||s==='..')||names.has(name)||!Object.hasOwn(b.files,name)||typeof body!=='string'||
      Buffer.byteLength(body)!==row.bytes||sha(body)!==row.sha256)return deny();names.add(name);}
  const cache=new Map();
  function load(name){if(cache.has(name))return cache.get(name).exports;if(!names.has(name))return deny();
    const m={exports:{}};cache.set(name,m);
    if(name.endsWith('.json'))m.exports=JSON.parse(b.files[name]);
    else if(name.endsWith('.js'))new Function('require','module','exports',b.files[name])(spec=>{
      if(spec==='node:crypto')return crypto;
      if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target==='..'||target.startsWith('../')||target.startsWith('/'))return deny();
      if(!path.posix.extname(target))target+='.js';return load(target);
    },m,m.exports);else return deny();return m.exports;
  }
  const snapshots=load('linked-field/linked-field-snapshot-providers.js'),factory=load(b.manifest.deliveryFactory);
  const prepareBase=load('linked-field/daily-safety-revision-policy.js').prepareDailySafetyRevisionBase;
  const timestamps=load('linked-field/linked-field-submission-production-binding.js').createLinkedFieldTimestampProviders;
  if([factory,prepareBase,timestamps,snapshots.snapshotLinkedFieldAuth,snapshots.snapshotLinkedFieldEmployee].some(fn=>typeof fn!=='function'))return deny();
  return Object.freeze({factory,prepareBase,timestamps,snapshotAuth:snapshots.snapshotLinkedFieldAuth,snapshotEmployee:snapshots.snapshotLinkedFieldEmployee,
    catalog:load('linked-field/linked-field-form-catalog.json'),sourceVersion:CONNECTED_AUTHORING_SOURCE_VERSION});
}catch{return deny();}}
