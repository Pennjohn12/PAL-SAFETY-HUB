// Inert source-verification ports. No filesystem call occurs on construction.
// The future pinned Windows Node owner supplies node:fs. Every existing source
// read, stat, alias check and hash still runs; no observation is cached.
import {types} from 'node:util';

const denied=()=>Error('P6_JOURNEY_SOURCE_IO_DENIED');
const same=(a,b)=>!!a&&!!b&&Reflect.ownKeys(a).length===Reflect.ownKeys(b).length
  &&Reflect.ownKeys(a).every(key=>Object.hasOwn(b,key)&&a[key]===b[key]);
function dataFunction(owner,key){
  if(!owner||types.isProxy(owner))throw denied();
  const descriptor=Object.getOwnPropertyDescriptor(owner,key);
  if(!descriptor||!Object.hasOwn(descriptor,'value')||typeof descriptor.value!=='function'||types.isProxy(descriptor.value))throw denied();
  return descriptor;
}

export function createDocumentJourneyNativeSourceIo({nativeFs}){
  if(process.platform!=='win32'||!nativeFs||types.isProxy(nativeFs))throw denied();
  const prototype=Object.getPrototypeOf(nativeFs);
  const entries=['readFileSync','lstatSync','realpathSync'].map(key=>({owner:nativeFs,key,descriptor:dataFunction(nativeFs,key)}));
  const ordinaryRealpath=entries[2].descriptor.value;
  const nativeEntry={owner:ordinaryRealpath,key:'native',descriptor:dataFunction(ordinaryRealpath,'native')};
  const captures=[...entries,nativeEntry];
  let unsafe=false,busy=false;
  const calls={readFileSync:0,lstatSync:0,realpathSync:0};
  function state(){
    if(unsafe||Object.getPrototypeOf(nativeFs)!==prototype||captures.some(({owner,key,descriptor})=>!same(Object.getOwnPropertyDescriptor(owner,key),descriptor))){
      unsafe=true;throw denied();
    }
  }
  const io=Object.freeze(Object.fromEntries(entries.map(entry=>[entry.key,function(...args){
    state();if(busy){unsafe=true;throw denied();}busy=true;
    try{
      const selected=entry.key==='realpathSync'?nativeEntry:entry;
      calls[entry.key]++;
      const value=Reflect.apply(selected.descriptor.value,selected.owner,args);
      state();return value;
    }catch(error){unsafe=true;throw error;}finally{busy=false;}
  }])));
  return Object.freeze({io,diagnostic:()=>Object.freeze({unsafe,busy,calls:Object.freeze({...calls}),
    pathResolver:'PINNED_NODE_WINDOWS_REALPATH_NATIVE',cachedObservations:0,
    nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false})});
}
