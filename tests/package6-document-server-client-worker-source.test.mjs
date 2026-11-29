// Injected namespace/registry/channel fixtures only. No native imports/hooks,
// SDK calls, subprocesses, network, listeners or emulator execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {runDocumentServerClientWorker as run} from '../tools/package6-document-server-client-worker-source.mjs';
import {createDocumentServerClientIntakeFixture} from '../tools/package6-document-server-client-intake-fixture.mjs';
const componentNames=['platform-logger','heartbeat','fire-core-version','fire-core-esm2017-version','fire-js-version','fire-js-all-app-version','functions','fire-fn-version','fire-fn-esm2017-version'];
function fixture({badNonce=false,badSequence=false,badReply,extraComponent=false,aliasMismatch=false,defaults=false,closeFailure=false,contextAuth=false,failImport=false}={}){
  const startedAtMs=Date.now(),contract=createDocumentServerClientIntakeFixture({startedAtMs});
  const roles=['app','functions','app-core','functions-core','component','logger','util','inert-defaults','idb','idb-wrap'];
  const clientClosure=roles.map(role=>({role,url:'file:///injected/'+role+'.mjs'}));
  const calls=[],apps=new Map(),serverApps=new Map(),components=new Map();let last,hook,appObject,service;
  class Component{constructor(name){Object.assign(this,{name,instanceFactory:()=>{},type:name==='functions'?'PUBLIC':['platform-logger','heartbeat'].includes(name)?'PRIVATE':'VERSION',multipleInstances:name==='functions',instantiationMode:'LAZY'});}}
  class ComponentContainer{constructor(name){this.name=name;this.providers=new Map();}}
  class Provider{constructor(name,container,component){Object.assign(this,{name,container,component,instances:new Map()});}}
  for(const name of componentNames)components.set(name,new Component(name));if(extraComponent)components.set('auth',new Component('auth'));
  class Timestamp{constructor(ms){this.ms=ms;}static fromMillis(ms){return new Timestamp(ms);}toMillis(){return this.ms;}}
  const records=new Map(contract.seedEntries(Timestamp).map(row=>[row.path,row.data]));
  const publicView=(id,row)=>Object.fromEntries(['id','name','phone','email','trade','emergencyContactName','emergencyContactPhone','employeeNotes','status','payrollIdUploadCount','w4Completed'].map(key=>[key,key==='id'?id:row[key]]));
  const appCore={_apps:apps,_serverApps:serverApps,_components:components,
    getApps:()=>[...apps.values()],initializeApp(options,name){
      calls.push('initialize');const container=new ComponentContainer(name);
      appObject={_name:name,_isDeleted:false,_options:options,_container:container,name,options};apps.set(name,appObject);
      for(const [key,value]of components)container.providers.set(key,new Provider(key,container,value));
      const p=new Provider('app',container,new Component('app'));p.instances.set('[DEFAULT]',appObject);container.providers.set('app',p);return appObject;
    },async deleteApp(app){calls.push('delete');apps.delete(app.name);app._isDeleted=true;}};
  const functionsCore={getFunctions(app,region){
    const container=app._container;for(const key of ['auth-internal','messaging-internal','app-check-internal'])container.providers.set(key,new Provider(key,container,null));
    service={app,region,customDomain:null,emulatorOrigin:null,contextProvider:{app,auth:contextAuth?{}:null,messaging:null,appCheck:null,serverAppAppCheckToken:null},fetchImpl:()=>{},cancelAllRequests:Promise.resolve(),deleteService:()=>{}};
    container.providers.get('functions').instances.set(region,service);return service;
  },connectFunctionsEmulator(f,host,port){f.emulatorOrigin=`http://${host}:${port}`;},httpsCallable(f,route){return async data=>{
    calls.push('call');const item=contract.cases[calls.filter(value=>value==='call').length-1];assert.equal(item.route,route);assert.deepEqual(item.data,data);
    const row=records.get('newHireIntakes/'+data.intakeId);let code,message;
    if(data.token.includes('wrong')){code='permission-denied';message='This PAL link is invalid.';}
    else if(row.packetSubmitted){code='permission-denied';message='This PAL packet is complete or closed.';}
    else if(row.publicAccess.expiresAt.toMillis()<startedAtMs){code='deadline-exceeded';message='This PAL link expired. Ask PAL Office for a new link.';}
    last={caseId:item.id,route,statusCode:code?(code==='deadline-exceeded'?504:403):200,responseBytes:120,nativeQualified:false};
    if(code)throw Object.assign(Error(message),{code:'functions/'+code});
    if(route==='updatePublicIntakeV2')Object.assign(row,data.payload);
    return {data:{intake:publicView(data.intakeId,row),...(route==='getPublicIntakeV2'?{expiresAt:new Date(row.publicAccess.expiresAt.toMillis()).toISOString()}:{})}};
  };}};
  const modules={app:aliasMismatch?{...appCore,initializeApp:()=>{}}:appCore,'app-core':appCore,functions:functionsCore,'functions-core':functionsCore,component:{Component,ComponentContainer,Provider}};
  const global={};global.global=global;if(defaults)global.self={__FIREBASE_DEFAULTS__:{}};
  const input={source:{manifest:{clientClosure},admitClient(url){assert.ok(clientClosure.some(row=>row.url===url));calls.push('admit');},clientPostflight(){calls.push('postflight');}},
    async importModule(url){calls.push('import');if(failImport)throw Error('import-primary');return modules[clientClosure.find(row=>row.url===url).role];},
    registerHooks(value){hook=value;calls.push('hooks');return {deregister(){calls.push('deregister');}};},
    ipc:{async request(encoded){calls.push('ipc');if(badReply)return badReply==='missing'?undefined:badReply;const req=JSON.parse(encoded);return JSON.stringify({...req,type:'SERVER_RECEIPT',nonce:badNonce?'0'.repeat(32):req.nonce,sequence:badSequence?req.sequence-1:req.sequence,receipt:last});},
      async close(){calls.push('close');if(closeFailure)throw Error('close-secondary');}},
    nonce:'a'.repeat(32),startedAtMs,global,env:{},assertNetworkGuard:()=>true,now:()=>startedAtMs+1};
  return {input,calls,apps,components,get hook(){return hook;}};
}
test('exact injected closure, registries and eight paired receipts complete without native credit',async()=>{
  const x=fixture(),result=await run(x.input);assert.equal(result.pairedReceipts,8);assert.equal(result.nativeQualified,false);
  assert.equal(result.driver.appDisposed,true);assert.equal(x.apps.size,0);assert.equal(x.calls.filter(v=>v==='call').length,8);
  assert.deepEqual(x.calls.slice(-3),['postflight','deregister','close']);
  assert.throws(()=>x.hook.resolve('other',{},()=>({url:'file:///unapproved.mjs'})));
});
test('stale nonce and sequence cannot advance receipt acceptance or retry',async()=>{
  for(const option of ['badNonce','badSequence']){const x=fixture({[option]:true});await assert.rejects(run(x.input));
    assert.equal(x.calls.filter(v=>v==='call').length,1);assert.equal(x.calls.filter(v=>v==='ipc').length,1);assert.equal(x.apps.size,0);}
});
test('extra components, export alias mismatch and auth instance fail closed',async()=>{
  for(const option of ['extraComponent','aliasMismatch','contextAuth']){const x=fixture({[option]:true});await assert.rejects(run(x.input));
    assert.equal(x.calls.filter(v=>v==='call').length,0);assert.equal(x.apps.size,0);}
});
test('missing, malformed and oversized channel replies fail rather than fabricate receipts',async()=>{
  for(const badReply of ['missing','not-json','{}','x'.repeat(2049)]){const x=fixture({badReply});await assert.rejects(run(x.input));
    assert.equal(x.calls.filter(v=>v==='ipc').length,1);assert.equal(x.calls.filter(v=>v==='call').length,1);assert.equal(x.apps.size,0);}
});
test('defaults reject before native imports and primary/closure errors stay associated',async()=>{
  const x=fixture({defaults:true});await assert.rejects(run(x.input));assert.equal(x.calls.includes('import'),false);
  const y=fixture({failImport:true,closeFailure:true});await assert.rejects(run(y.input),error=>error instanceof AggregateError&&error.cause.message==='import-primary'&&error.errors.some(e=>e.message==='close-secondary'));
});
test('stale malformed and future start scopes reject before hooks or imports',async()=>{
  for(const change of [x=>x.input.startedAtMs=NaN,x=>x.input.startedAtMs=-1,x=>x.input.startedAtMs='123',
    x=>x.input.now=()=>x.input.startedAtMs+240001,x=>x.input.now=()=>x.input.startedAtMs-1,
    x=>x.input.now=()=>NaN]){
    const x=fixture();change(x);await assert.rejects(run(x.input));
    assert.equal(x.calls.includes('hooks'),false);assert.equal(x.calls.includes('import'),false);
  }
});
