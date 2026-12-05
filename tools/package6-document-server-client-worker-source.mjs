// Inert worker preparation: imports only local source. No native SDK or IPC runs
// until separately approved execution supplies owned imports/hooks/channel.
import {types} from 'node:util';
import {assertDocumentClientDefaultsAbsent} from './package6-document-server-client-native-source.mjs';
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';
import {runDocumentServerClientCallableClient} from './package6-document-server-client-callable-client.mjs';
const COMPONENTS=['platform-logger','heartbeat','fire-core-version','fire-core-esm2017-version','fire-js-version','fire-js-all-app-version','functions','fire-fn-version','fire-fn-esm2017-version'].sort();
const OPTIONAL=['auth-internal','messaging-internal','app-check-internal'];
const APP='p6-document-server-client-r01',PROJECT='pal-safety-hub-staging';
const mapEntries=Map.prototype.entries,mapGet=Map.prototype.get;
const denied=()=>Error('P6_DOCUMENT_CLIENT_WORKER_DENIED');
const fail=()=>{throw denied();};
function own(object,key){if(!object||types.isProxy(object))fail();const d=Object.getOwnPropertyDescriptor(object,key);if(!d||!Object.hasOwn(d,'value'))fail();return d.value;}
const keys=object=>{if(!object||types.isProxy(object))fail();return Object.keys(object).sort();};
const equalKeys=(actual,expected)=>{if(JSON.stringify(actual)!==JSON.stringify([...expected].sort()))fail();};
function entries(map){if(types.isProxy(map)||Object.getPrototypeOf(map)!==Map.prototype)fail();return [...Reflect.apply(mapEntries,map,[])];}
function capture(object){if(types.isProxy(object))fail();return Reflect.ownKeys(object).map(key=>[key,Object.getOwnPropertyDescriptor(object,key)]);}
function unchanged(object,snapshot){if(Reflect.ownKeys(object).length!==snapshot.length)fail();for(const [key,d]of snapshot){const a=Object.getOwnPropertyDescriptor(object,key);if(!a||Reflect.ownKeys(d).some(k=>a[k]!==d[k]))fail();}}
function bounded(promise,ms){let timer;return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(denied()),ms);})]).finally(()=>clearTimeout(timer));}

export async function runDocumentServerClientWorker({source,importModule,registerHooks,ipc,nonce,startedAtMs,global,env,assertNetworkGuard,now=Date.now}){
  if(!/^[a-f0-9]{32}$/.test(nonce)||![importModule,registerHooks,assertNetworkGuard,now].every(fn=>typeof fn==='function')||
    typeof ipc?.request!=='function'||typeof ipc?.close!=='function'||typeof source?.admitClient!=='function'||typeof source?.clientPostflight!=='function')fail();
  const rows=source.manifest?.clientClosure;
  if(!Array.isArray(rows)||rows.length!==10||new Set(rows.map(row=>row.url)).size!==10)fail();
  equalKeys(rows.map(row=>row.role).sort(),['app','functions','app-core','functions-core','component','logger','util','inert-defaults','idb','idb-wrap']);
  const byRole=new Map(rows.map(row=>[row.role,row.url])),urls=new Set(rows.map(row=>row.url));
  let hooks,primary,report,seq=0,ownedApp,ownedFunctions,functionsSnapshot,contextSnapshot,appPrototype,functionsPrototype;
  const failures=[];
  const defaults=()=>{
    assertDocumentClientDefaultsAbsent({global,env});
    // util.getGlobal prefers self to global; no browser-global alias is admitted.
    for(let p=global,depth=0;p!==null;p=Object.getPrototypeOf(p)){
      if(types.isProxy(p)||++depth>8)fail();const d=Object.getOwnPropertyDescriptor(p,'self');
      if(d&&(!Object.hasOwn(d,'value')||d.value!==undefined))fail();
    }
    if(own(global,'global')!==global||assertNetworkGuard()!==true)fail();
  };
  const admit=url=>{if(!urls.has(url))fail();source.admitClient(url);};
  try{
    const currentTime=now();
    if(!Number.isSafeInteger(startedAtMs)||startedAtMs<0||startedAtMs>8640000000000000-600000||
      !Number.isSafeInteger(currentTime)||currentTime<startedAtMs||currentTime>startedAtMs+240000)fail();
    defaults();
    hooks=registerHooks({resolve(spec,context,next){const result=next(spec,context);admit(result.url);return result;},
      load(url,context,next){admit(url);return next(url,context);}});
    if(typeof hooks?.deregister!=='function')fail();
    const modules={};for(const role of ['app','functions','app-core','functions-core','component']){const url=byRole.get(role);admit(url);modules[role]=await importModule(url);}
    const app=modules.app,core=modules['app-core'],fn=modules.functions,fnCore=modules['functions-core'],component=modules.component;
    equalKeys(keys(app),keys(core));for(const key of keys(app))if(own(app,key)!==own(core,key))fail();
    equalKeys(keys(fn),keys(fnCore));for(const key of keys(fn))if(own(fn,key)!==own(fnCore,key))fail();
    const apps=own(core,'_apps'),serverApps=own(core,'_serverApps'),components=own(core,'_components');
    if(entries(apps).length||entries(serverApps).length)fail();
    const componentRows=entries(components);equalKeys(componentRows.map(([key])=>key).sort(),COMPONENTS);
    const Component=own(component,'Component'),Container=own(component,'ComponentContainer'),Provider=own(component,'Provider');
    const componentSnapshots=componentRows.map(([key,value])=>{
      if(Object.getPrototypeOf(value)!==Component.prototype||own(value,'name')!==key||typeof own(value,'instanceFactory')!=='function'||
        own(value,'type')!==(key==='functions'?'PUBLIC':['platform-logger','heartbeat'].includes(key)?'PRIVATE':'VERSION')||
        own(value,'multipleInstances')!==(key==='functions')||own(value,'instantiationMode')!=='LAZY')fail();
      return [key,value,capture(value)];
    });
    const namespaces=[...Object.values(modules),Component.prototype,Container.prototype,Provider.prototype].map(value=>[value,capture(value)]);
    function assertScope({app:current,functions:service}){
      defaults();for(const [value,snapshot]of namespaces)unchanged(value,snapshot);
      equalKeys(entries(components).map(([key])=>key).sort(),COMPONENTS);
      for(const [key,value,snapshot]of componentSnapshots){if(Reflect.apply(mapGet,components,[key])!==value)fail();unchanged(value,snapshot);}
      if(entries(serverApps).length)fail();
      if(!current){if(entries(apps).length)fail();return true;}
      if(ownedApp&&ownedApp!==current)fail();ownedApp=current;
      if(entries(apps).length!==1||Reflect.apply(mapGet,apps,[APP])!==current||own(current,'_name')!==APP||own(current,'_isDeleted')!==false)fail();
      const options=own(current,'_options');equalKeys(keys(options),['projectId','apiKey']);
      if(own(options,'projectId')!==PROJECT||own(options,'apiKey')!=='synthetic-no-auth-key')fail();
      appPrototype??=Object.getPrototypeOf(current);if(Object.getPrototypeOf(current)!==appPrototype)fail();
      const container=own(current,'_container');if(Object.getPrototypeOf(container)!==Container.prototype||own(container,'name')!==APP)fail();
      const providers=entries(own(container,'providers'));equalKeys(providers.map(([key])=>key).sort(),[...COMPONENTS,'app',...OPTIONAL]);
      for(const [name,provider]of providers){
        if(Object.getPrototypeOf(provider)!==Provider.prototype||own(provider,'name')!==name||own(provider,'container')!==container)fail();
        const instances=entries(own(provider,'instances'));
        if(OPTIONAL.includes(name)){if(own(provider,'component')!==null||instances.length)fail();continue;}
        if(name!=='app'&&own(provider,'component')!==Reflect.apply(mapGet,components,[name]))fail();
        if(name==='functions'&&(instances.length!==1||instances[0][0]!=='us-central1'||instances[0][1]!==service))fail();
        if(name==='app'&&(instances.length!==1||instances[0][0]!=='[DEFAULT]'||instances[0][1]!==current))fail();
        if(!['functions','app'].includes(name)&&(instances.length>1||instances.some(([id])=>id!=='[DEFAULT]')))fail();
      }
      if(!service||ownedFunctions&&ownedFunctions!==service)fail();ownedFunctions=service;
      if(own(service,'app')!==current||own(service,'region')!=='us-central1'||own(service,'customDomain')!==null||own(service,'emulatorOrigin')!=='http://127.0.0.1:8099')fail();
      const context=own(service,'contextProvider');if(own(context,'app')!==current)fail();
      for(const name of ['auth','messaging','appCheck','serverAppAppCheckToken'])if(own(context,name)!==null)fail();
      functionsPrototype??=Object.getPrototypeOf(service);if(Object.getPrototypeOf(service)!==functionsPrototype)fail();
      functionsSnapshot??=capture(service);contextSnapshot??=capture(context);unchanged(service,functionsSnapshot);unchanged(context,contextSnapshot);
      return true;
    }
    const contract=createDocumentServerClientIntakeFixture({startedAtMs});
    const sdk=Object.fromEntries(['getApps','initializeApp','deleteApp'].map(key=>[key,own(app,key)]));
    Object.assign(sdk,Object.fromEntries(['getFunctions','connectFunctionsEmulator','httpsCallable'].map(key=>[key,own(fn,key)])));
    report=await runDocumentServerClientCallableClient({sdk,contract,assertScope,now,takeServerReceipt:async caseId=>{
      const request={version:1,type:'TAKE_SERVER_RECEIPT',nonce,sequence:++seq,caseId};
      const encoded=JSON.stringify(request);if(Buffer.byteLength(encoded)>512)fail();
      const reply=await bounded(Promise.resolve().then(()=>ipc.request(encoded)),15000);
      if(typeof reply!=='string'||Buffer.byteLength(reply)>2048)fail();
      let response;try{response=JSON.parse(reply);}catch{fail();}
      equalKeys(keys(response),['version','type','nonce','sequence','caseId','receipt']);
      if(response.version!==1||response.type!=='SERVER_RECEIPT'||response.nonce!==nonce||response.sequence!==seq||response.caseId!==caseId)fail();
      equalKeys(keys(response.receipt),['caseId','route','responseBytes','statusCode','nativeQualified']);
      if(response.receipt.caseId!==caseId||response.receipt.nativeQualified!==false)fail();return response.receipt;
    }});
    if(entries(apps).length||entries(serverApps).length||!ownedApp||own(ownedApp,'_isDeleted')!==true||seq!==8)fail();
  }catch(error){primary=error;}
  finally{
    try{source.clientPostflight();}catch(error){failures.push(error);}
    if(hooks)try{hooks.deregister();}catch(error){failures.push(error);}
    try{await bounded(Promise.resolve().then(()=>ipc.close()),15000);}catch(error){failures.push(error);}
  }
  if(primary||failures.length){if(primary&&!failures.length)throw primary;throw new AggregateError([...(primary?[primary]:[]),...failures],'P6_DOCUMENT_CLIENT_WORKER_CLOSURE_FAILED',{cause:primary??failures[0]});}
  return Object.freeze({driver:report,pairedReceipts:seq,nativeQualified:false,executionReady:false,transportShutdownProven:false});
}
