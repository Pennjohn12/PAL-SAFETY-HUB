// Current-version closed source loading only. No SDK resolution or execution.
import {createHash} from 'node:crypto';
import * as crypto from 'node:crypto';
import path from 'node:path';
export const CURRENT_RECOVERY_SOURCE_VERSION='142d359d7e5f4f5df3e46c7a4d7bf9d11be8e7a36a76384367f0e603133c202c';
export const CURRENT_RECOVERY_RECORD_SHA256='c3a534872ff40461ed1434de563612967ad5b6b1ca6a716fd3587c539266be2c';
export const CURRENT_RECOVERY_RECORD_BYTES=510626;
const hash=b=>createHash('sha256').update(b).digest('hex');
const deny=()=>{throw Error('P8_CURRENT_RECOVERY_SOURCE_DENIED');};
export function loadCurrentRecoverySource(bytes){try{
  if(!Buffer.isBuffer(bytes)||bytes.length!==CURRENT_RECOVERY_RECORD_BYTES||hash(bytes)!==CURRENT_RECOVERY_RECORD_SHA256)return deny();
  const bundle=JSON.parse(bytes);
  if(bundle.format!=='pal-package8-current-source-r01'||bundle.sourceVersion!==CURRENT_RECOVERY_SOURCE_VERSION||
    hash(JSON.stringify(bundle.manifest))!==CURRENT_RECOVERY_SOURCE_VERSION||bundle.manifest.files.length!==69||Object.keys(bundle.files).length!==69)return deny();
  const names=new Set();
  for(const row of bundle.manifest.files){
    const name=row.path,body=bundle.files[name];
    if(typeof name!=='string'||!/^[-A-Za-z0-9_.]+(?:\/[-A-Za-z0-9_.]+)*$/.test(name)||path.posix.normalize(name)!==name||
      name.split('/').some(s=>s==='.'||s==='..')||names.has(name)||!Object.hasOwn(bundle.files,name)||
      typeof body!=='string'||Buffer.byteLength(body)!==row.bytes||hash(body)!==row.sha256)return deny();names.add(name);
  }
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    if(!names.has(name))return deny();const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(bundle.files[name]);
    else if(name.endsWith('.js'))new Function('require','module','exports',bundle.files[name])(spec=>{
      if(spec==='node:crypto')return crypto;
      if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target==='..'||target.startsWith('../')||target.startsWith('/'))return deny();
      if(!path.posix.extname(target))target+='.js';return load(target);
    },module,module.exports);else return deny();return module.exports;
  }
  const snapshots=load('linked-field/linked-field-snapshot-providers.js');
  const factory=load(bundle.manifest.completionFactory),prepareBase=load('linked-field/daily-safety-revision-policy.js').prepareDailySafetyRevisionBase;
  const timestamps=load('linked-field/linked-field-submission-production-binding.js').createLinkedFieldTimestampProviders;
  if([factory,prepareBase,timestamps,snapshots.snapshotLinkedFieldAuth,snapshots.snapshotLinkedFieldEmployee].some(fn=>typeof fn!=='function'))return deny();
  return Object.freeze({factory,prepareBase,timestamps,snapshotAuth:snapshots.snapshotLinkedFieldAuth,snapshotEmployee:snapshots.snapshotLinkedFieldEmployee,
    catalog:load('linked-field/linked-field-form-catalog.json'),sourceVersion:CURRENT_RECOVERY_SOURCE_VERSION});
}catch{return deny();}}
