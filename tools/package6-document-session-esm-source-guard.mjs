// INACTIVE synchronous module.registerHooks callbacks for the retained Gaxios
// lazy import('node-fetch'). No registration/evaluation/IO on module import or
// prepare(). collectExports() is an EXPLICIT future native-host operation; its
// offline tests link synthetic namespaces and fake registration/HTTP ports.
// Future host: install AFTER the existing CJS loader has observed Gaxios, BEFORE
// its first request/import, and keep that SAME loader's assertCurrent callback.
// These callbacks verify loader-returned bytes, NOT actual export/allocation
// provenance. Fresh process/cache ownership and real hook qualification remain.
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {Blob} from 'node:buffer';
import {types} from 'node:util';
import {createHash} from 'node:crypto';
import Module from 'node:module';
import https from 'node:https';
import {ClientRequest,IncomingMessage} from 'node:http';
import {verifyRetainedSourceIdentity} from './package6-retained-source-identity.mjs';
import {createDocumentSessionTransportAssociation} from './package6-document-session-transport-association-source.mjs';

export const DOCUMENT_SESSION_ESM_NODE_SOURCE=Object.freeze({
  nodeSha256:'0d0f5e39f9f3d9587bc19f73eab3c2c9c4903fd02d6dbf9c853dd81b3d95fad4',
  customizationHooks:'f486a96d61d0265c968611b731c927d636164e554139db05ec58fcb4d063e25c',
  cjsLoader:'9e83ea3d2aff92910dd22f1902bead94189a40bb67b003a4a4e6b817528a8615',
  esmLoader:'d81c1a2aebbd2024a64f6d3886f6d03f303d7d1f8565189abe4e1a7d85e7200a',
  esmTranslators:'fafef452a9e90a18636ddbe211a529e4e3da3079e8400cc95d72f580746c65c5'
});
const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules';
const folder='.pnpm/node-fetch@3.3.2/node_modules/node-fetch/src/';
const entry=pathToFileURL(path.win32.join(root,folder+'index.js')).href;
const parent=pathToFileURL(path.win32.join(root,'.pnpm/gaxios@7.3.1/node_modules/gaxios/build/cjs/src/gaxios.js')).href;
const required=Object.freeze({
  'index.js':'e0a76062a308610126191bb288925470a2fb84fbbe5c913b444165d64fd9c4b5',
  'response.js':'c80a8b52cf1cd498382b28eff8033910bd941a3ec90fb64eaa80359e366bc475',
  'body.js':'d020a3939fb74cc090b9f1bbbc9c911ca08bb63ea4ddf7f7e51fd7a9c727809d'
});
const supportedFiles=[...Object.keys(required),'request.js','headers.js','errors/abort-error.js','errors/base.js','errors/fetch-error.js',
  'utils/get-search.js','utils/is-redirect.js','utils/is.js','utils/referrer.js'].map(name=>folder+name).concat([
  '.pnpm/data-uri-to-buffer@4.0.1/node_modules/data-uri-to-buffer/dist/index.js',
  '.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/index.js',
  '.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/file.js',
  '.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/from.js',
  '.pnpm/fetch-blob@3.2.0/node_modules/fetch-blob/streams.cjs',
  '.pnpm/formdata-polyfill@4.0.10/node_modules/formdata-polyfill/esm.min.js',
  '.pnpm/node-domexception@1.0.0/node_modules/node-domexception/index.js'
]);
const builtins=new Set(['node:http','node:https','node:zlib','node:stream','node:buffer','node:util','node:url','node:net','node:fs','node:path']);
// Do NOT admit worker_threads or stream polyfill fallback. Their retained
// conditional branches require native-global preflight, not invented globals.
const flags=Object.freeze({nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false});
const cjsPaths=[supportedFiles.find(x=>x.endsWith('/streams.cjs')),supportedFiles.find(x=>x.endsWith('node-domexception/index.js'))];
const packages=Object.freeze({
  'data-uri-to-buffer':supportedFiles.find(x=>x.endsWith('data-uri-to-buffer/dist/index.js')),
  'fetch-blob':supportedFiles.find(x=>x.endsWith('fetch-blob/index.js')),
  'fetch-blob/file.js':supportedFiles.find(x=>x.endsWith('fetch-blob/file.js')),
  'fetch-blob/from.js':supportedFiles.find(x=>x.endsWith('fetch-blob/from.js')),
  'formdata-polyfill/esm.min.js':supportedFiles.find(x=>x.endsWith('formdata-polyfill/esm.min.js')),
  'node-domexception':supportedFiles.find(x=>x.endsWith('node-domexception/index.js'))
});
const denied=()=>Error('P6_DOCUMENT_SESSION_ESM_SOURCE_DENIED');
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const registration=Object.getOwnPropertyDescriptor(Module,'registerHooks');
const collectorParent=import.meta.url;
function snapshot(value){object(value);return {prototype:Object.getPrototypeOf(value),descriptors:Reflect.ownKeys(value).map(key=>[key,Object.getOwnPropertyDescriptor(value,key)])};}
function matches(value,saved){
  object(value);const keys=Reflect.ownKeys(value);
  return Object.getPrototypeOf(value)===saved.prototype&&keys.length===saved.descriptors.length&&saved.descriptors.every(([key,d],i)=>{
    const now=Object.getOwnPropertyDescriptor(value,key);return keys[i]===key&&now&&['value','get','set','writable','enumerable','configurable'].every(k=>now[k]===d[k]&&Object.hasOwn(now,k)===Object.hasOwn(d,k));
  });
}
function registrationCurrent(){
  const d=Object.getOwnPropertyDescriptor(Module,'registerHooks');
  return registration&&Object.hasOwn(registration,'value')&&typeof registration.value==='function'&&d
    &&['value','get','set','writable','enumerable','configurable'].every(k=>d[k]===registration[k]);
}
function object(value){if(!value||!['object','function'].includes(typeof value)||types.isProxy(value))throw denied();return value;}
function own(value,key){object(value);const d=Object.getOwnPropertyDescriptor(value,key);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function fields(value,allowed){object(value);for(const key of Reflect.ownKeys(value))if(typeof key!=='string'||!allowed.includes(key))throw denied();else own(value,key);return value;}
function attributes(value){if(value===undefined)return;fields(value,[]);}
function callable(value){if(typeof value!=='function'||types.isProxy(value))throw denied();return value;}
function contextState(value,kind){
  fields(value,[kind==='resolve'?'parentURL':'format','conditions','importAttributes']);attributes(own(value,'importAttributes'));
  const conditions=own(value,'conditions');object(conditions);
  if(!Array.isArray(conditions)||Object.getPrototypeOf(conditions)!==Array.prototype||conditions.length>32
    ||Reflect.ownKeys(conditions).length!==conditions.length+1)throw denied();
  const items=Array.from({length:conditions.length},(_,i)=>{const item=own(conditions,String(i));if(typeof item!=='string'||item.length>128)throw denied();return item;});
  return JSON.stringify({kind,value:own(value,kind==='resolve'?'parentURL':'format'),conditions:items});
}

export function prepareDocumentSessionEsmSourceGuard(input){
  fields(input,['retained','loader','moduleApi']);if(Reflect.ownKeys(input).length!==3)throw denied();
  const {retained,loader,moduleApi}=Object.fromEntries(['retained','loader','moduleApi'].map(k=>[k,own(input,k)]));
  verifyRetainedSourceIdentity(retained);object(loader);object(moduleApi);
  const loadCjs=callable(own(loader,'load')),assertCjsCurrent=callable(own(loader,'assertCurrent'));
  const cache=object(own(moduleApi,'_cache')),modulePrototype=object(own(moduleApi,'prototype'));
  const globals=[[globalThis,'ReadableStream'],[globalThis,'DOMException'],[Blob.prototype,'stream']].map(([owner,key])=>({owner,key,value:callable(own(owner,key))}));
  if(path.win32.resolve(retained.root).toLowerCase()!==path.win32.resolve(root).toLowerCase())throw denied();
  const files=new Map(supportedFiles.map(name=>{
    const row=retained.files.find(row=>row.path===name);if(!row)throw denied();
    return [pathToFileURL(path.win32.join(root,name)).href,Object.freeze({...row})];
  }));
  for(const [name,pin] of Object.entries(required))if(files.get(pathToFileURL(path.win32.join(root,folder+name)).href)?.sha256!==pin)throw denied();
  const admitted=new Map(),loaded=new Map(),preloaded=new Map();let unsafe=false,closed=false,busy=false,primed=false,started=false,primary=null,resolves=0,loads=0,totalBytes=0;
  let collecting=false,collected=false,collectorPending=false,hook=null,hookState=null,deregister=null,hookClosed=false,hookCloseAttempted=false,transport=null,attachmentAttempted=false,exportStates=null;
  const collectorClosure=[];
  function poison(code){unsafe=true;primary??=code;}
  function fail(code){poison(code);throw denied();}
  function health(){
    if(unsafe||closed)fail('TERMINAL');
    if(own(loader,'load')!==loadCjs||own(loader,'assertCurrent')!==assertCjsCurrent
      ||own(moduleApi,'_cache')!==cache||own(moduleApi,'prototype')!==modulePrototype)fail('CJS_PORT_DRIFT');
    for(const g of globals)if(own(g.owner,g.key)!==g.value)fail('NATIVE_GLOBAL_DRIFT');
    for(const [url,saved] of preloaded){
      const record=own(cache,fileURLToPath(url));
      if(record!==saved.record||Object.getPrototypeOf(record)!==modulePrototype||own(record,'loaded')!==true||own(record,'exports')!==saved.exports)fail('PRELOADED_CJS_DRIFT');
    }
  }
  function cjsBoundary(){health();if(Reflect.apply(assertCjsCurrent,loader,[])!==true)fail('CJS_GUARD');health();}
  function file(url){if(typeof url!=='string'||!files.has(url)||/[?#]/.test(url))fail('UNPINNED_URL');return files.get(url);}
  function operation(action){
    if(busy)fail('HOOK_REENTRY');busy=true;
    try{health();const result=action();health();return result;}
    catch(error){poison('HOOK_FAILED');throw error;}
    finally{busy=false;}
  }
  const hooks=Object.freeze({
    resolve(specifier,context,nextResolve){return operation(()=>{
      if(!primed||++resolves>512||typeof specifier!=='string'||specifier.length>8192)fail('RESOLVE_LIMIT');
      const before=contextState(context,'resolve');
      const from=own(context,'parentURL');
      // The explicit collector owns its one literal import. In that mode Gaxios
      // must use the collected wrapper as fetchImplementation, never lazy-import
      // a second copy. The legacy source-callback mode remains unchanged.
      const isRoot=collecting?from===collectorParent&&specifier===entry:from===parent&&specifier==='node-fetch';
      if(isRoot){if(started)fail('SECOND_ROOT_IMPORT');cjsBoundary();}
      else if(!started||typeof from!=='string'||!loaded.has(from))fail('UNOBSERVED_PARENT');
      callable(nextResolve);const result=Reflect.apply(nextResolve,undefined,[specifier,context]);
      if(contextState(context,'resolve')!==before)fail('RESOLVE_CONTEXT_DRIFT');
      fields(result,['url','format','importAttributes','shortCircuit']);
      if(Object.hasOwn(result,'importAttributes'))attributes(own(result,'importAttributes'));
      if(Object.hasOwn(result,'shortCircuit')&&own(result,'shortCircuit')!==undefined)fail('SHORT_CIRCUIT');
      const url=own(result,'url'),format=Object.hasOwn(result,'format')?own(result,'format'):undefined;
      if(isRoot&&url!==entry)fail('ROOT_TARGET');
      if(builtins.has(url)){
        if(isRoot||(specifier!==url&&'node:'+specifier!==url)||format!==undefined&&format!=='builtin')fail('BUILTIN_FORMAT');
      }else{
        if(!isRoot){
          const expected=specifier.startsWith('./')||specifier.startsWith('../')?new URL(specifier,from).href
            :Object.hasOwn(packages,specifier)?pathToFileURL(path.win32.join(root,packages[specifier])).href:null;
          if(url!==expected)fail('IMPORT_EDGE');
        }
        file(url);if(format!==undefined&&!['module','commonjs','json'].includes(format))fail('MODULE_FORMAT');
        if(admitted.has(url)&&admitted.get(url)!==format)fail('RESOLUTION_DRIFT');
        admitted.set(url,format);if(admitted.size>64)fail('MODULE_LIMIT');
      }
      if(isRoot)started=true;
      return result; // SAME native nextResolve record, never substitute source/URL.
    });},
    load(url,context,nextLoad){return operation(()=>{
      if(++loads>128||!started)fail('LOAD_LIMIT_OR_ORDER');
      const before=contextState(context,'load');callable(nextLoad);
      const builtin=builtins.has(url);
      if(!builtin&&(!admitted.has(url)||loaded.has(url)))fail('UNRESOLVED_OR_RELOADED_SOURCE');
      const row=builtin?null:file(url);
      const result=Reflect.apply(nextLoad,undefined,[url,context]);
      if(contextState(context,'load')!==before)fail('LOAD_CONTEXT_DRIFT');
      fields(result,['format','source','shortCircuit','responseURL']);
      if(Object.hasOwn(result,'shortCircuit')&&own(result,'shortCircuit')!==undefined)fail('SHORT_CIRCUIT');
      if(Object.hasOwn(result,'responseURL')&&own(result,'responseURL')!==url)fail('SOURCE_URL_CHANGED');
      const format=own(result,'format'),source=own(result,'source');
      if(builtin){if(format!=='builtin'||source!==null)fail('BUILTIN_SUBSTITUTION');return result;}
      if(!['module','commonjs'].includes(format)||(admitted.get(url)!==undefined&&format!==admitted.get(url)))fail('SOURCE_FORMAT');
      if(format==='commonjs'){
        if(!preloaded.has(url))fail('CJS_ALLOCATION_UNOBSERVED');cjsBoundary();
        // Native ESM translators reuse the already-loaded SAME CJS record and
        // skip loadCJS(). Null source therefore does not authorize new evaluation.
        // Its bytes/allocation were checked by the unchanged original CJS guard.
        if(source===null){loaded.set(url,format);return result;}
      }else if(preloaded.has(url))fail('CJS_REINTERPRETATION');
      if(typeof source!=='string'&&(!Buffer.isBuffer(source)||types.isProxy(source)||Object.getPrototypeOf(source)!==Buffer.prototype))fail('SOURCE_SHAPE');
      const size=typeof source==='string'?Buffer.byteLength(source):source.length;
      if(size!==row.bytes||size>1048576||totalBytes+size>4194304||hash(source)!==row.sha256)fail('SOURCE_BYTES');
      totalBytes+=size;loaded.set(url,format);
      return result; // SAME unmodified bytes; no transpilation or eval here.
    });}
  });
  function assertSourceBoundary(){
    cjsBoundary();if(busy||!started)fail('SOURCE_INCOMPLETE');
    // A resolved import with no observed load may have hit a preexisting ESM
    // cache entry. Never inherit byte/export credit from that invisible entry.
    for(const url of admitted.keys())if(!loaded.has(url))fail('UNOBSERVED_ESM_CACHE_ENTRY');
    for(const name of Object.keys(required))if(loaded.get(pathToFileURL(path.win32.join(root,folder+name)).href)!=='module')fail('REQUIRED_SOURCE_UNOBSERVED');
    return true;
  }
  function closeOwnedHook(){
    if(!hook||hookClosed)return;
    if(hookCloseAttempted)throw denied();
    if(!matches(hook,hookState)||Object.getOwnPropertyDescriptor(Object.getPrototypeOf(hook),'deregister')?.value!==deregister){collectorClosure.push('HOOK_HANDLE_DRIFT');poison('HOOK_CLOSURE');throw denied();}
    hookCloseAttempted=true;
    try{Reflect.apply(deregister,hook,[]);hookClosed=true;}
    catch{collectorClosure.push('HOOK_DEREGISTER_FAILED');poison('HOOK_CLOSURE');throw denied();}
  }
  function assertCollected(){
    assertSourceBoundary();
    if(!collected||collectorPending||!hook||hookClosed||!registrationCurrent()||!matches(hook,hookState)
      ||Object.getOwnPropertyDescriptor(Object.getPrototypeOf(hook),'deregister')?.value!==deregister)fail('COLLECTOR_NOT_CURRENT');
    for(const [value,saved] of exportStates)if(!matches(value,saved))fail('COLLECTED_EXPORT_DRIFT');
    return true;
  }
  return Object.freeze({hooks,assertSourceBoundary,
    // Explicit call in a future approved native host only. Offline tests inject
    // a fake version of the EXISTING loader; never prefill or swap Module cache.
    preloadCjs(){return operation(()=>{
      if(primed||started||preloaded.size)fail('SECOND_PRELOAD');cjsBoundary();
      for(const relative of cjsPaths){
        const filename=path.win32.join(root,relative),url=pathToFileURL(filename).href;
        const exports=Reflect.apply(loadCjs,moduleApi,[filename,null,false]);cjsBoundary();
        const record=own(cache,filename);
        if(Object.getPrototypeOf(record)!==modulePrototype||own(record,'filename')!==filename||own(record,'loaded')!==true||own(record,'exports')!==exports)fail('CJS_RETURN_IDENTITY');
        preloaded.set(url,{record,exports});
      }
      cjsBoundary();primed=true;return true;
    });},
    // NOT called by ordinary import/preparation. A future separately approved
    // fresh native host must invoke this exact owned import after preloadCjs().
    // No caller-supplied namespace/import function can manufacture collection.
    async collectExports(){
      if(collecting||collected||collectorPending||started||!primed||busy)fail('COLLECTOR_ORDER');
      cjsBoundary();if(moduleApi!==Module||!registrationCurrent())fail('COLLECTOR_MODULE_PORT');
      collecting=true;collectorPending=true;
      try{
        hook=Reflect.apply(registration.value,Module,[hooks]);object(hook);
        if(own(hook,'resolve')!==hooks.resolve||own(hook,'load')!==hooks.load||!Object.isFrozen(hook))fail('OWNED_HOOK_IDENTITY');
        deregister=callable(own(Object.getPrototypeOf(hook),'deregister'));hookState=snapshot(hook);
        const namespace=await import(entry);
        assertSourceBoundary();
        if(!types.isModuleNamespaceObject(namespace)||types.isProxy(namespace))fail('EXPORT_NAMESPACE');
        // A complete actual entry import must expose the complete static graph,
        // not merely the three required modules in the callback unit tests.
        for(const url of files.keys())if(!loaded.has(url))fail('COLLECTOR_GRAPH_INCOMPLETE');
        const fetch=callable(own(namespace,'default')),Response=callable(own(namespace,'Response'));
        const responsePrototype=object(own(Response,'prototype')),Body=callable(Object.getPrototypeOf(Response));
        const bodyPrototype=object(own(Body,'prototype'));
        if(Object.getPrototypeOf(responsePrototype)!==bodyPrototype||own(responsePrototype,'constructor')!==Response||own(bodyPrototype,'constructor')!==Body)fail('EXPORT_INHERITANCE');
        for(const [proto,names] of [[responsePrototype,['status','url','headers','redirected']],[bodyPrototype,['body','bodyUsed']]])for(const name of names){
          const d=Object.getOwnPropertyDescriptor(proto,name);if(!d||d.set||typeof d.get!=='function'||types.isProxy(d.get))fail('EXPORT_GETTER');
        }
        exportStates=new Map([namespace,fetch,Response,responsePrototype,Body,bodyPrototype].map(value=>[value,snapshot(value)]));
        collectorPending=false;collected=true;assertCollected();
        return Object.freeze({
          assertCurrent:assertCollected,
          // Direct attachment to the EXISTING transport guard. The real captured
          // fetch/Response/Body are never replaced by supplied lookalikes. Host
          // owns the already-admitted URL/body and monotonic timer ports.
          attachTransport(options){
            assertCollected();if(attachmentAttempted)fail('SECOND_TRANSPORT');attachmentAttempted=true;
            try{fields(options,['url','body','lifecycle']);
            if(Reflect.ownKeys(options).length!==3)fail('TRANSPORT_OPTIONS');
            const lifecycle=own(options,'lifecycle');fields(lifecycle,['now','schedule','cancel','deadlineMs','maxBodyBytes']);
            if(Reflect.ownKeys(lifecycle).length!==5)fail('TRANSPORT_LIFECYCLE');
            const clock=Object.fromEntries(['now','schedule','cancel','deadlineMs','maxBodyBytes'].map(key=>[key,own(lifecycle,key)]));
            transport=createDocumentSessionTransportAssociation({transport:https,fetch,url:own(options,'url'),body:own(options,'body'),
              requestPrototype:ClientRequest.prototype,incomingPrototype:IncomingMessage.prototype,responsePrototype,
              lifecycle:{...clock,bodyPrototype}});
            return transport;
            }catch{poison('TRANSPORT_ATTACH_FAILED');throw denied();}
          },
          close(){
            if(closed)return;if(collectorPending||busy||transport&&!transport.diagnostic().closed)fail('COLLECTOR_CLOSE_PENDING');
            if(transport&&(transport.diagnostic().unsafe||!transport.diagnostic().modelAssociationMatched))poison('TRANSPORT_FAILED');
            let failure=null;try{assertCollected();}catch{failure=denied();}
            try{closeOwnedHook();}catch{failure??=denied();}
            if(hookClosed)closed=true;if(failure)throw failure;
          }
        });
      }catch(error){
        collectorPending=false;poison('COLLECTOR_FAILED');
        // Only the owned registration may be removed. Preserve import and
        // deregistration failures separately; never claim a failed close passed.
        if(hook&&hookState)try{closeOwnedHook();}catch{}
        throw denied();
      }finally{collecting=false;}
    },
    close(){if(closed)return;if(busy||collectorPending||collecting||hook&&!hookClosed)fail('CLOSE_PENDING');try{assertSourceBoundary();}finally{closed=true;}},
    diagnostic:()=>Object.freeze({...flags,unsafe,closed,primed,preloadedCjs:preloaded.size,started,busy,primary,resolves,loads,loadedFiles:loaded.size,totalBytes,
      exportProvenance:false,allocationProvenance:false,hookInstalled:!!hook&&!hookClosed,
      collected,collectorPending,hookClosed,attachmentAttempted,transportAttached:!!transport,collectorClosure:Object.freeze([...collectorClosure]),
      missing:Object.freeze(['FRESH_PROCESS_AND_ESM_CACHE_OWNERSHIP','ACTUAL_REGISTER_HOOKS_AND_CJS_LOADER_COMPOSITION',
        'NATIVE_COLLECTION_AND_INSTANCE_ALLOCATION_QUALIFICATION','NATIVE_TRANSPORT_CURRENT_ASSEMBLY_QUALIFICATION'])})});
}
