// Closed, dependency-free runtime-fixture loader. Never resolves an SDK/package.
import {createHash} from 'node:crypto';
import * as crypto from 'node:crypto';
import path from 'node:path';
const deny=()=>{throw Error('P8_ORDINARY_RUNTIME_SOURCE_DENIED');};
export function loadOrdinaryRuntimeTransport(bundle,expectedManifest){
  try{
    if(!bundle||JSON.stringify(bundle.manifest)!==JSON.stringify(expectedManifest)
      ||expectedManifest.files?.length!==50||Object.keys(bundle.files).length!==50)return deny();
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
    const createCallable=load('linked-field/ordinary-field-history-callable-candidate.js').createOrdinaryFieldHistoryCallableCandidate;
    if(typeof createCallable!=='function')return deny();
    return Object.freeze({createCallable,loadedPaths:Object.freeze([...cache.keys()])});
  }catch{return deny();}
}
