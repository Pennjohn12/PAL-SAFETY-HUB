// Preparation only: closed source evaluation with built-ins, never SDK resolution.
import {createHash} from 'node:crypto';
import * as crypto from 'node:crypto';
import path from 'node:path';
const digest=value=>createHash('sha256').update(value).digest('hex');
const deny=()=>{throw Error('P8_DAILY_COMPLETION_RUNTIME_SOURCE_DENIED');};
export function loadDailyCompletionRuntimeSource(bundle){try{
  if(!bundle||digest(JSON.stringify(bundle.manifest))!=='5c99a0ec7670897346e1b5df59802ea5df65076e59417fb027cfa9981f15962b'
    ||bundle.manifest.files.length!==69||Object.keys(bundle.files).length!==69)return deny();
  const names=new Set();
  for(const row of bundle.manifest.files){
    const name=row.path,body=bundle.files[name];
    if(typeof name!=='string'||!/^[-A-Za-z0-9_.]+(?:\/[-A-Za-z0-9_.]+)*$/.test(name)||path.posix.normalize(name)!==name
      ||name.split('/').some(x=>x==='.'||x==='..')||names.has(name)||!Object.hasOwn(bundle.files,name)
      ||typeof body!=='string'||Buffer.byteLength(body)!==row.bytes||digest(body)!==row.sha256)return deny();
    names.add(name);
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
  const factory=load(bundle.manifest.completionFactory),snapshots=load('linked-field/linked-field-snapshot-providers.js');
  const prepareBase=load('linked-field/daily-safety-revision-policy.js').prepareDailySafetyRevisionBase;
  const timestamps=load('linked-field/linked-field-submission-production-binding.js').createLinkedFieldTimestampProviders;
  if([factory,prepareBase,timestamps,snapshots.snapshotLinkedFieldAuth,snapshots.snapshotLinkedFieldEmployee].some(v=>typeof v!=='function'))return deny();
  return Object.freeze({factory,prepareBase,timestamps,snapshotAuth:snapshots.snapshotLinkedFieldAuth,
    snapshotEmployee:snapshots.snapshotLinkedFieldEmployee,catalog:load('linked-field/linked-field-form-catalog.json')});
}catch{return deny();}}
