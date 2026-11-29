// Storage Upload-specific specialization of reviewed Firestore loader 6904902c.
// It keeps the SAME covered-load and pre-evaluation allocation safeguards.
// It does NOT observe ESM node-fetch, authenticate clients, or attest Response.
// INACTIVE source composition. No require, cache patch, SDK load or IO on import.
// The future approved host creates the EXISTING reviewed covered-load guard,
// passes it here, then explicitly installs this observer as its one _load entry
// plus the two original extension callbacks. Those callbacks are the required
// pre-evaluation allocation observation missing from the old guard interface.
// This observer delegates every permitted load to that guard, never substitutes
// exports and never bypasses it with another loader. Injected ports are trusted
// host/test ports, NOT native provenance or permission to execute the SDK.
import path from 'node:path';
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';
import {DOCUMENT_STORAGE_UPLOAD_HOST_SOURCE_PINS,prepareDocumentFlowStorageUploadHost} from './package6-document-flow-runtime-storage-upload-host-source.mjs';

const ROOT='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules';
const PACKAGE='.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/';
export const DOCUMENT_STORAGE_UPLOAD_LOADER_GUARD_SHA256='c8345c44a8618b41c5ee9709f19c4eedd0a4f3a69bb9fb3560b34a1692dea19b';
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
const denied=()=>Error('P6_DOCUMENT_STORAGE_UPLOAD_LOADER_DENIED');
const canonical=value=>typeof value==='string'?path.win32.resolve(value).toLowerCase():null;
const hash=value=>createHash('sha256').update(value).digest('hex');
function object(value){if(!value||!['object','function'].includes(typeof value)||types.isProxy(value))throw denied();return value;}
function own(target,key){object(target);const d=Object.getOwnPropertyDescriptor(target,key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
const same=(a,b)=>!!a&&!!b&&['value','get','set','writable','enumerable','configurable'].every(k=>a[k]===b[k]&&Object.hasOwn(a,k)===Object.hasOwn(b,k));
function snapshot(target){object(target);return {prototype:Object.getPrototypeOf(target),entries:Reflect.ownKeys(target).map(k=>[k,Object.getOwnPropertyDescriptor(target,k)])};}
function matches(target,saved){const keys=Reflect.ownKeys(target);return Object.getPrototypeOf(target)===saved.prototype&&keys.length===saved.entries.length
  &&saved.entries.every(([k,d],i)=>keys[i]===k&&same(Object.getOwnPropertyDescriptor(target,k),d));}
function callable(value){if(typeof value!=='function'||types.isProxy(value))throw denied();return value;}
export function reviewDocumentStorageUploadLoaderGuardSource(bytes){
  if(!Buffer.isBuffer(bytes)||hash(bytes)!==DOCUMENT_STORAGE_UPLOAD_LOADER_GUARD_SHA256)throw denied();
  return Object.freeze({...flags,reviewedGuardSource:true});
}

// io is used only for exact path/alias observations. The EXISTING source guard
// alone verifies file contents and its complete retained alias set. No second
// source guard, alternate hash map, cache fabrication, deletion or restoration.
export function createDocumentStorageUploadLoader({moduleApi,sourceGuard,retained,io,isBuiltin}){
  object(moduleApi);object(sourceGuard);object(io);callable(isBuiltin);
  verifyRetainedSourceIdentity(retained);
  if(canonical(own(retained,'root'))!==canonical(ROOT))throw denied();
  const cache=object(own(moduleApi,'_cache')),resolver=callable(own(moduleApi,'_resolveFilename'));
  const originalLoader=callable(own(moduleApi,'_load')),modulePrototype=object(own(moduleApi,'prototype'));
  const extensionTable=object(own(moduleApi,'_extensions'));
  const originalExtensions=Object.fromEntries(['.js','.json'].map(key=>[key,callable(own(extensionTable,key))]));
  const slots=[{owner:moduleApi,key:'_load',name:'LOAD'},{owner:moduleApi,key:'_resolveFilename',name:'RESOLVER'},
    ...['.js','.json'].map(key=>({owner:extensionTable,key,name:key==='.js'?'JS':'JSON'}))]
    .map(slot=>{const original=Object.getOwnPropertyDescriptor(slot.owner,slot.key);
      if(!original||!Object.hasOwn(original,'value')||original.configurable!==true)throw denied();return {...slot,original,installed:null,restored:false};});
  const guardLoad=callable(own(sourceGuard,'load')),postflight=callable(own(sourceGuard,'postflight'));
  const denials=callable(own(sourceGuard,'denied')),absences=callable(own(sourceGuard,'approvedAbsences'));
  const realpath=callable(own(io,'realpathSync'));
  if(originalLoader===guardLoad)throw denied(); // Must compose BEFORE installation/SDK loading.
  const guardState=snapshot(sourceGuard),ioState=snapshot(io),manifestHash=hash(JSON.stringify(retained));
  const baseline=new Map(),observed=new Map(),allocations=new Map(),active=new Map(),exportsState=new Map();
  const required=Object.entries(DOCUMENT_STORAGE_UPLOAD_HOST_SOURCE_PINS).map(([name,pin])=>{
    const relative=PACKAGE+name,row=retained.files.find(item=>item.path===relative);
    if(!row||row.sha256!==pin||!Number.isSafeInteger(row.bytes)||row.bytes<1)throw denied();
    return {name,absolute:path.win32.join(ROOT,relative),canonical:canonical(path.win32.join(ROOT,relative))};
  });
  const inside=key=>typeof key==='string'&&(canonical(key)===canonical(ROOT)||canonical(key)?.startsWith(canonical(ROOT)+'\\'));
  for(const key of Reflect.ownKeys(cache)){
    if(typeof key!=='string'||inside(key))throw denied();
    baseline.set(key,Object.getOwnPropertyDescriptor(cache,key));
  }
  let phase='PREPARED',unsafe=false,depth=0,primary=null,closure=[],modules,host,collecting=false,checking=false;
  let loadCount=0,permittedAbsences=0,installedLoad,installedResolver,installedExtensions;
  function poison(code){unsafe=true;primary??=code;}
  function fail(code){poison(code);throw denied();}
  function state(){
    if(unsafe||phase==='CLOSED')fail('TERMINAL');
    if(!matches(sourceGuard,guardState)||!matches(io,ioState)||hash(JSON.stringify(retained))!==manifestHash)fail('PORT_OR_MANIFEST_DRIFT');
    if(own(moduleApi,'_cache')!==cache||own(moduleApi,'_extensions')!==extensionTable
      ||Object.getPrototypeOf(moduleApi)!==moduleApiPrototype||own(moduleApi,'prototype')!==modulePrototype)fail('CACHE_OR_MODULE_DRIFT');
    if(phase!=='PREPARED'&&(!same(Object.getOwnPropertyDescriptor(moduleApi,'_load'),installedLoad)
      ||!same(Object.getOwnPropertyDescriptor(moduleApi,'_resolveFilename'),installedResolver)))fail('LOADER_DRIFT');
    if(phase!=='PREPARED')for(const [key,d]of installedExtensions)if(!same(Object.getOwnPropertyDescriptor(extensionTable,key),d))fail('EXTENSION_OBSERVER_DRIFT');
    if(Reflect.apply(denials,sourceGuard,[])!==0)fail('SOURCE_GUARD_DENIED');
    for(const [value,saved]of exportsState)if(!matches(value,saved))fail('EXPORT_DRIFT');
  }
  const moduleApiPrototype=Object.getPrototypeOf(moduleApi);
  function recordAt(filename){
    const d=Object.getOwnPropertyDescriptor(cache,filename);if(!d||!Object.hasOwn(d,'value'))fail('CACHE_RECORD');
    const record=object(d.value);
    if(Object.getPrototypeOf(record)!==modulePrototype||own(record,'filename')!==filename||canonical(own(record,'id'))!==canonical(filename))fail('CACHE_RECORD_IDENTITY');
    return {record,descriptor:d};
  }
  function verifyCache(settled){
    for(const [key,d]of baseline)if(!same(Object.getOwnPropertyDescriptor(cache,key),d))fail('PREEXISTING_CACHE_DRIFT');
    for(const key of Reflect.ownKeys(cache)){
      if(baseline.has(key))continue;
      if(typeof key!=='string')fail('UNKNOWN_CACHE_ENTRY');
      const name=canonical(key),saved=observed.get(name);
      if(!saved){if(!settled&&active.has(name))continue;fail('UNOBSERVED_CACHE_ENTRY');}
      if(key!==saved.filename)fail('CACHE_ALIAS');
      const current=recordAt(key);
      if(current.record!==saved.record||!same(current.descriptor,saved.descriptor))fail('REPLACED_CACHE_RECORD');
      if(settled||!active.has(name)){
        if(own(current.record,'loaded')!==true||own(current.record,'exports')!==saved.exports)fail('CACHE_EXPORT_DRIFT');
      }
    }
    for(const saved of observed.values()){
      if(!Object.hasOwn(cache,saved.filename))fail('MISSING_CACHE_RECORD');
    }
  }
  function checked(){
    if(checking)fail('CHECK_REENTRY');checking=true;
    try{state();verifyCache(depth===0);Reflect.apply(postflight,sourceGuard,[]);state();verifyCache(depth===0);}
    finally{checking=false;}
  }
  function observeReturn(filename,value){
    const name=canonical(filename),current=recordAt(filename),previous=observed.get(name);
    const allocation=allocations.get(name);
    if(!allocation||allocation.record!==current.record||!same(allocation.descriptor,current.descriptor))fail('UNOBSERVED_OR_REPLACED_ALLOCATION');
    if(previous&&(previous.record!==current.record||!same(previous.descriptor,current.descriptor)))fail('REPLACED_CACHE_RECORD');
    if(own(current.record,'exports')!==value)fail('LOAD_RETURN_NOT_CACHE_EXPORT');
    const loaded=own(current.record,'loaded');if(loaded!==true&&loaded!==false)fail('CACHE_LOADED_STATE');
    if(loaded===false&&(active.get(name)||0)<2)fail('INCOMPLETE_NONCIRCULAR_LOAD');
    if(loaded===true&&!allocation.completed)fail('UNFINISHED_ALLOCATION');
    observed.set(name,{filename,record:current.record,descriptor:current.descriptor,exports:value});
  }
  // The unmodified native loader supplies its freshly cached Module here before
  // invoking provider code. Recording only _load's final return is insufficient:
  // evaluated code could replace its own cache entry before that return.
  const extensionObservers=Object.freeze(Object.fromEntries(Object.entries(originalExtensions).map(([key,original])=>[key,function(record,filename){
    state();const name=canonical(filename);
    if(this!==extensionTable||!active.has(name)||allocations.has(name)||observed.has(name))fail('ALLOCATION_ORDER');
    const current=recordAt(filename);
    if(current.record!==record||own(record,'loaded')!==false)fail('ALLOCATION_IDENTITY');
    const allocation={...current,completed:false};allocations.set(name,allocation);
    try{
      const result=Reflect.apply(original,this,[record,filename]);
      state();const after=recordAt(filename);
      if(after.record!==record||!same(after.descriptor,current.descriptor)||own(record,'loaded')!==false)fail('ALLOCATION_REPLACED_DURING_EVALUATION');
      allocation.completed=true;return result;
    }catch(error){poison('EVALUATION_FAILED');throw error;}
  }])));
  function load(spec,parent,isMain){
    state();if(phase==='PREPARED'||this!==moduleApi)fail('LOAD_ORDER');
    if(depth>=64||loadCount>=32768)fail('LOAD_BOUND');
    // Root loads use null. A filename supplied on an arbitrary parent object
    // cannot impersonate the reviewed optional-dependency caller or graph.
    if(parent!==null&&parent!==undefined){
      object(parent);const filename=own(parent,'filename'),allocation=allocations.get(canonical(filename));
      if(Object.getPrototypeOf(parent)!==modulePrototype||!allocation||allocation.record!==parent
        ||recordAt(filename).record!==parent)fail('UNOBSERVED_PARENT');
    }
    const builtin=Reflect.apply(isBuiltin,undefined,[spec]);if(typeof builtin!=='boolean')fail('BUILTIN_CLASSIFICATION');
    let filename=null,name=null,resolutionFailure=false;
    if(!builtin){
      try{filename=Reflect.apply(resolver,moduleApi,[spec,parent,isMain]);}
      catch{resolutionFailure=true;} // Guard must decide and preserve approved native negatives.
      if(!resolutionFailure){
        if(typeof filename!=='string'||!inside(filename))fail('FOREIGN_RESOLUTION');
        const real=Reflect.apply(realpath,io,[filename]);if(canonical(real)!==canonical(filename))fail('NONCANONICAL_RESOLUTION');
        name=canonical(filename);
        if(Object.hasOwn(cache,filename)&&!observed.has(name)&&!active.has(name))fail('PREEXISTING_UNOBSERVED_EXPORT');
      }
    }
    const beforeAbsences=Reflect.apply(absences,sourceGuard,[]);let threw=false;depth++;if(name)active.set(name,(active.get(name)||0)+1);
    try{
      // Exactly one delegation. A failing resolver is delegated too, preserving
      // the original guard's narrowly approved negative lookup behavior.
      const value=Reflect.apply(guardLoad,this,[spec,parent,isMain]);loadCount++;
      state();if(resolutionFailure)fail('RESOLUTION_CHANGED');
      if(filename)observeReturn(filename,value);
      return value;
    }catch(error){
      threw=true;
      const afterAbsences=Reflect.apply(absences,sourceGuard,[]);
      if(!unsafe&&resolutionFailure&&afterAbsences===beforeAbsences+1&&Reflect.apply(denials,sourceGuard,[])===0)permittedAbsences++;
      else poison('LOAD_FAILED');
      throw error;
    }finally{
      depth--;if(name){const n=active.get(name)-1;if(n)active.set(name,n);else active.delete(name);}
      // Do not replace original provider errors with a cleanup exception.
      if(depth===0&&!unsafe)try{checked();}catch(error){
        if(!threw)throw error;closure.push('POSTFLIGHT_AFTER_PRIMARY');poison('CLOSURE');
      }
    }
  }
  function restore(){
    for(const slot of [...slots].reverse()){
      if(!slot.installed||slot.restored)continue;
      if(!same(Object.getOwnPropertyDescriptor(slot.owner,slot.key),slot.installed)){
        closure.push('RESTORE_CONFLICT_'+slot.name);poison('RESTORE');continue;
      }
      try{Object.defineProperty(slot.owner,slot.key,slot.original);slot.restored=true;}
      catch{closure.push('RESTORE_FAILED_'+slot.name);poison('RESTORE');}
    }
  }
  return Object.freeze({load,extensionObservers,
    // Future approved host only. Tests call this against an isolated memory
    // Module model, never Node's actual Module or global cache.
    install(){
      state();if(phase!=='PREPARED')fail('INSTALLATION_ORDER');
      try{
        for(const slot of slots)if(!same(Object.getOwnPropertyDescriptor(slot.owner,slot.key),slot.original))fail('PREINSTALL_DESCRIPTOR_DRIFT');
        for(const slot of slots){
          const value=slot.key==='_load'?load:slot.key==='_resolveFilename'?resolver:extensionObservers[slot.key];
          slot.installed={...slot.original,value,writable:false};Object.defineProperty(slot.owner,slot.key,slot.installed);
        }
        installedLoad=slots[0].installed;installedResolver=slots[1].installed;
        installedExtensions=slots.slice(2).map(slot=>[slot.key,slot.installed]);
        phase='ACTIVE';checked();
      }catch(error){poison('INSTALLATION');restore();phase='CLOSED';throw error;}
    },
    collect(){
      checked();if(phase!=='ACTIVE'||collecting||depth)fail('COLLECTION_ORDER');collecting=true;
      try{
        const result={};
        for(const item of required){
          const resolved=Reflect.apply(resolver,moduleApi,[item.absolute,null,false]);
          if(canonical(resolved)!==item.canonical||canonical(Reflect.apply(realpath,io,[item.absolute]))!==item.canonical)fail('REQUIRED_PATH_DRIFT');
          const value=Reflect.apply(load,moduleApi,[item.absolute,null,false]),saved=observed.get(item.canonical);
          if(!saved||saved.exports!==value||own(saved.record,'loaded')!==true)fail('MISSING_OBSERVED_EXPORT');
          object(value);result[item.name]=value;exportsState.set(value,snapshot(value));
          // Bind class/method identities at collection, BEFORE handing exports
          // to a caller. Capturing them only during later host preparation would
          // accept a class changed between those phases. No getters are called.
          const ctor=callable(own(value,'Upload')),proto=object(own(ctor,'prototype'));
          for(let target of [ctor,proto])for(let n=0;target&&target!==Object.prototype&&target!==Function.prototype;n++){
            if(n>=8)fail('EXPORT_PROTOTYPE_DEPTH');object(target);exportsState.set(target,snapshot(target));target=Object.getPrototypeOf(target);
          }
        }
        modules=Object.freeze(result);checked();phase='COLLECTED';return modules;
      }catch(error){poison('COLLECTION');throw error;}finally{collecting=false;}
    },
    prepareHost(options){
      checked();if(phase!=='COLLECTED'||host||collecting||depth)fail('HOST_ORDER');
      try{host=prepareDocumentFlowStorageUploadHost({...options,modules});checked();return host;}
      catch(error){poison('HOST_PREPARATION');throw error;}
    },
    // The future host must call this before and after each host phase as well
    // as before closing; source composition does not make cache state immutable.
    assertCurrent(){checked();return true;},
    close(){
      if(phase==='CLOSED')return;
      if(depth||collecting)fail('CLOSE_PENDING');
      if(host&&!host.diagnostic().closed)fail('HOST_NOT_CLOSED');
      try{checked();}catch{closure.push('LOADER_POSTFLIGHT');poison('CLOSURE');}
      // The owner must close the SAME host before sealing its loader. Never
      // pretend cache eviction or restoring these hooks is client shutdown.
      restore();phase='CLOSED';if(unsafe)throw denied();
    },
    diagnostic:()=>Object.freeze({...flags,phase,unsafe,pending:depth,observedModules:observed.size,observedAllocations:allocations.size,loads:loadCount,permittedAbsences,
      requiredExports:modules?Object.keys(modules).length:0,hostPrepared:!!host,primary,closure:Object.freeze([...closure]),
      cacheModified:false,ownedHookCount:slots.filter(s=>s.installed).length,restoredHookCount:slots.filter(s=>s.restored).length,
      prerequisites:Object.freeze(['APPROVED_FRESH_EXCLUSIVE_PROCESS_AND_SAME_REVIEWED_SOURCE_GUARD','ORIGINAL_EXTENSION_ALLOCATION_AND_CACHE_OBSERVATION_QUALIFICATION',
        'NATIVE_CLIENT_TRANSPORT_DURABILITY_AND_PROCESS_SHUTDOWN','COMPATIBLE_ISOLATED_BACKEND_AND_EXACT_EXECUTION_APPROVAL'])})
  });
}

