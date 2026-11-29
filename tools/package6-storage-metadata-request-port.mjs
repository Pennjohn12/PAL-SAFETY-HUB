// INACTIVE. Injected fetch only; construction/import performs no request, SDK,
// credential lookup, timer or IO. Native transport/tool use needs approval.
import {P6_STORAGE_METADATA_SCOPE} from './package6-storage-target-metadata.mjs';
const aborted=Object.getOwnPropertyDescriptor(AbortSignal.prototype,'aborted').get;
function values(object,keys){
  if(!object||Object.getPrototypeOf(object)!==Object.prototype||Reflect.ownKeys(object).length!==keys.length)throw 0;
  return keys.map(key=>{const d=Object.getOwnPropertyDescriptor(object,key);if(!d||!Object.hasOwn(d,'value'))throw 0;return d.value;});
}
export function createP6StorageMetadataRequestPort(options){
  let fetch,signal;
  try{[fetch,signal]=values(options,['fetch','signal']);if(typeof fetch!=='function'||Object.getPrototypeOf(signal)!==AbortSignal.prototype||Object.hasOwn(signal,'aborted'))throw 0;aborted.call(signal);}catch{throw Error('P6_METADATA_TRANSPORT_INPUT');}
  let used=0,pending=false,failed=false,authorization='';
  const stop=()=>{failed=true;authorization='';throw Error('P6_METADATA_TRANSPORT_DENIED');};
  return async function request(url,options){
    let ownsInvocation=false;
    try{
      if(failed||pending||used>=2||aborted.call(signal))return stop();
      // Proxy descriptor/prototype traps can reenter while inspecting input.
      // Own the guard first; a rejected nested call must not unlock this one.
      pending=true;ownsInvocation=true;
      const [method,redirect,observedSignal,headers]=values(options,['method','redirect','signal','headers']);
      const [auth,accept]=values(headers,['Authorization','Accept']);
      if(url!==P6_STORAGE_METADATA_SCOPE.urls[used]||method!=='GET'||redirect!=='error'||observedSignal!==signal||accept!=='application/json'||
        typeof auth!=='string'||!auth.startsWith('Bearer ')||auth.length<=7||auth.length>4103||/[\r\n\0]/.test(auth))return stop();
      if(used===0)authorization=auth;else if(auth!==authorization)return stop();
      if(failed||aborted.call(signal))return stop();
      // Capture admitted scalar values before calling even an injected port;
      // no user object, accessor or extra body/header reaches future fetch.
      used++;
      const response=await fetch(url,Object.freeze({method:'GET',redirect:'error',signal,headers:Object.freeze({Authorization:auth,Accept:'application/json'})}));
      if(failed||aborted.call(signal))return stop();
      return response;
    }catch{return stop();}finally{if(ownsInvocation)pending=false;if(failed||used>=2)authorization='';}
  };
}
