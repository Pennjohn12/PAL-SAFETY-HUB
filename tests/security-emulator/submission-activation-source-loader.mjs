// Closed, dependency-free runtime-fixture loader. Never resolves an SDK/package.
import {createHash} from 'node:crypto';
import * as crypto from 'node:crypto';
import path from 'node:path';
const deny=()=>{throw Error('P8_SERVER_PENDING_RUNTIME_SOURCE_DENIED');};
export function loadServerPendingRuntimeTransport(bundle,expectedManifest){
  try{
    if(!expectedManifest||createHash('sha256').update(JSON.stringify(expectedManifest)).digest('hex')!=='fb029c6c8f97586161f01d662790e2f4803f02197d413c13b8138fac41e6250c'||!bundle||JSON.stringify(bundle.manifest)!==JSON.stringify(expectedManifest)
      ||expectedManifest.files?.length!==54||Object.keys(bundle.files).length!==54)return deny();
    const names=new Set();
    for(const row of expectedManifest.files){
      const name=row.path,body=bundle.files[name];
      if(typeof name!=='string'||!/^[-A-Za-z0-9_.]+(?:\/[-A-Za-z0-9_.]+)*$/.test(name)
        ||path.posix.normalize(name)!==name||name.split('/').some(x=>x==='.'||x==='..')||names.has(name)
        ||!Object.hasOwn(bundle.files,name)||typeof body!=='string'||Buffer.byteLength(body)!==row.bytes
        ||createHash('sha256').update(body).digest('hex')!==row.sha256)return deny();
      names.add(name);
    }
    const cache=new Map();
    function load(name){
      if(cache.has(name))return cache.get(name).exports;
      if(!names.has(name))return deny();const module={exports:{}};cache.set(name,module);
      if(name.endsWith('.json'))module.exports=JSON.parse(bundle.files[name]);
      else if(name.endsWith('.js')){
        const local=spec=>{
          if(spec==='node:crypto')return crypto;
          if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
          let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
          if(target.startsWith('../')||target==='..'||target.startsWith('/'))return deny();
          if(!path.posix.extname(target))target+='.js';return load(target);
        };
        new Function('require','module','exports',bundle.files[name])(local,module,module.exports);
      }else return deny();
      return module.exports;
    }
    const submission=load('linked-field/linked-field-callable-candidate.js').createLinkedFieldSubmissionCallableCandidate;
    const reconciliation=load('linked-field/linked-field-reconciliation-callable-candidate.js').createLinkedFieldReconciliationCallableCandidate;
    const pending=load('linked-field/linked-field-pending-callable-candidate.js').createLinkedFieldPendingCallableCandidate;
    const detail=load('linked-field/linked-field-callable-candidate.js').createLinkedFieldCallableCandidate;
    const history=load('linked-field/linked-field-callable-candidate.js').createLinkedFieldHistoryCatalogCallableCandidate;
    const draft=load('linked-field/linked-field-submission-session.js').createLinkedFieldSubmissionSession;
    const timestamps=load('linked-field/linked-field-submission-production-binding.js').createLinkedFieldTimestampProviders;
    const snapshots=load('linked-field/linked-field-snapshot-providers.js');
    const catalog=load('linked-field/linked-field-form-catalog.json');
    if([submission,reconciliation,pending,detail,history,draft,timestamps,snapshots.snapshotLinkedFieldAuth,snapshots.snapshotLinkedFieldEmployee].some(v=>typeof v!=='function'))return deny();
    return Object.freeze({submission,reconciliation,pending,detail,history,draft,timestamps,snapshotAuth:snapshots.snapshotLinkedFieldAuth,
      snapshotEmployee:snapshots.snapshotLinkedFieldEmployee,catalog,loadedPaths:Object.freeze([...cache.keys()])});
  }catch{return deny();}
}
