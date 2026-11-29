// Source preparation only. Generated installer requires explicit qualified ports.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {createDocumentServerClientIntakeFixture} from './package6-document-server-client-intake-fixture.mjs';
const ORIGINAL_SHA='e351a58f659dd3192146a2f2b661224a3c2947f642e7e5659bfd9b0f465bf3e1';
const hash=value=>createHash('sha256').update(value).digest('hex');
// Serialized into source, not called against native ports by this module.
function installGuard(ports,expected,isProxy){
  const patches=[],anchors=[];let blocked=0,next=0,active=false,closed=false,restored=false,restorationAttempted=false;
  const error=()=>Error('P6_DOCUMENT_CLIENT_NETWORK_DENIED');
  const deny=()=>{blocked++;throw error();};
  function own(object,key){if(!object||isProxy(object))return deny();const d=Object.getOwnPropertyDescriptor(object,key);if(!d||!Object.hasOwn(d,'value'))return deny();return d.value;}
  function plain(object,keys){
    if(!object||typeof object!=='object'||isProxy(object)||![Object.prototype,null].includes(Object.getPrototypeOf(object)))return deny();
    const actual=Reflect.ownKeys(object);if(actual.some(k=>typeof k!=='string')||actual.length!==keys.length||keys.some(k=>!actual.includes(k)))return deny();
    for(const key of actual)own(object,key);return object;
  }
  const p=plain(ports,['net','tls','dns','dnsPromises','dgram','child','workers','global','sync']);
  for(const key of Reflect.ownKeys(p))own(p,key);
  const sync=own(p,'sync');if(typeof sync!=='function')return deny();
  function same(a,b){return !!a&&Reflect.ownKeys(a).length===Reflect.ownKeys(b).length&&Reflect.ownKeys(b).every(k=>a[k]===b[k]);}
  for(const name of Reflect.ownKeys(p))anchors.push({object:p,name,installed:Object.getOwnPropertyDescriptor(p,name)});
  function intact(){for(const row of [...anchors,...patches])if(!same(Object.getOwnPropertyDescriptor(row.object,row.name),row.installed))return deny();}
  function assertCurrent(){if(closed||blocked)return deny();intact();return true;}
  function replace(object,name,make){
    if(!object||isProxy(object))return deny();
    const descriptor=Object.getOwnPropertyDescriptor(object,name);
    if(!descriptor||!Object.hasOwn(descriptor,'value')||typeof descriptor.value!=='function')return deny();
    const wrapper=make(descriptor.value),installed={...descriptor,value:wrapper};
    Object.defineProperty(object,name,installed);patches.push({object,name,descriptor,installed});
  }
  function close(){
    closed=true;
    // Restoring native methods while a request is pending would remove containment.
    if(active)return deny();
    if(restorationAttempted){if(blocked)throw error();return;}
    let failed=anchors.some(row=>!same(Object.getOwnPropertyDescriptor(row.object,row.name),row.installed));
    for(const row of [...patches].reverse()){
      try{if(!same(Object.getOwnPropertyDescriptor(row.object,row.name),row.installed)){failed=true;continue;}
        Object.defineProperty(row.object,row.name,row.descriptor);
      }catch{failed=true;}
    }
    restorationAttempted=true;try{sync();}catch{failed=true;}restored=!failed;
    if(failed)blocked++;if(blocked)throw error();
  }
  function socket(args){
    if(!active)return deny();let a=args;
    if(isProxy(a[0]))return deny();if(Array.isArray(a[0])){a=a[0];for(const key of Reflect.ownKeys(a))own(a,key);}
    if(isProxy(a))return deny();const first=a[0];let host,port;
    if(first&&typeof first==='object'){
      if(isProxy(first)||![null,Object.prototype].includes(Object.getPrototypeOf(first)))return deny();
      for(const k of Reflect.ownKeys(first))own(first,k);
      for(const k of ['path','fd','lookup']){
        const d=Object.getOwnPropertyDescriptor(first,k);
        if(d?d.value!==undefined:k in first)return deny();
      }
      host=own(first,'host');port=own(first,'port');
    }else{port=first;host=a[1];}
    if(host!=='127.0.0.1'||!(port===8099||port==='8099'))return deny();
  }
  const forbidden=()=>function(){assertCurrent();return deny();};
  function lookupOptions(options){
    if(options===undefined||typeof options==='number')return false;
    if(!options||isProxy(options)||![null,Object.prototype].includes(Object.getPrototypeOf(options)))return deny();
    for(const key of Reflect.ownKeys(options))own(options,key);
    const all=Object.getOwnPropertyDescriptor(options,'all');return all?all.value===true:false;
  }
  try{
    const net=own(p,'net'),dns=own(p,'dns'),promises=own(p,'dnsPromises');
    for(const name of ['Socket','Server']){
      const constructor=own(net,name);anchors.push({object:net,name,installed:Object.getOwnPropertyDescriptor(net,name)});
      anchors.push({object:constructor,name:'prototype',installed:Object.getOwnPropertyDescriptor(constructor,'prototype')});
    }
    replace(own(own(net,'Socket'),'prototype'),'connect',original=>function(...args){assertCurrent();socket(args);return Reflect.apply(original,this,args);});
    replace(own(own(net,'Server'),'prototype'),'listen',forbidden);
    for(const name of ['connect','createSecureContext'])replace(own(p,'tls'),name,forbidden);
    replace(own(p,'dgram'),'createSocket',forbidden);
    for(const name of ['spawn','spawnSync','exec','execSync','execFile','execFileSync','fork'])replace(own(p,'child'),name,forbidden);
    replace(own(p,'workers'),'Worker',forbidden);
    // Unlike grpc-js, Functions does not need even an inert Resolver constructor.
    for(const object of [dns,promises]){
      replace(object,'Resolver',forbidden);
      for(const name of Reflect.ownKeys(object)){
        if(typeof name==='string'&&/^(resolve|reverse$|lookupService$|setServers$)/.test(name))replace(object,name,forbidden);
      }
    }
    replace(dns,'lookup',()=>function(host,options,callback){
      assertCurrent();if(!active||host!=='127.0.0.1')return deny();
      if(typeof options==='function'){callback=options;options=undefined;}
      if(typeof callback!=='function')return deny();const all=lookupOptions(options);
      queueMicrotask(()=>{if(closed||blocked)return callback(error());if(all)callback(null,[{address:host,family:4}]);else callback(null,host,4);});
    });
    replace(promises,'lookup',()=>async function(host,options){assertCurrent();if(!active||host!=='127.0.0.1')return deny();return lookupOptions(options)?[{address:host,family:4}]:{address:host,family:4};});
    replace(own(p,'global'),'fetch',original=>async function(input,options){
      assertCurrent();if(active||next>=expected.length||typeof input!=='string')return deny();
      const row=expected[next];if(input!==row.url)return deny();
      plain(options,['method','body','headers']);const headers=plain(own(options,'headers'),['Content-Type']);
      if(own(options,'method')!=='POST'||own(options,'body')!==row.body||own(headers,'Content-Type')!=='application/json')return deny();
      active=true;
      try{
        const response=await Reflect.apply(original,this,[input,{method:'POST',body:row.body,headers:{'Content-Type':'application/json'},redirect:'error'}]);
        assertCurrent();next++;return response;
      }catch(cause){blocked++;throw error();}finally{active=false;}
    });
    sync();assertCurrent();
    return Object.freeze({assertCurrent,assertComplete(){assertCurrent();if(active||next!==expected.length)return deny();return true;},close,
      diagnostic:()=>Object.freeze({sent:next,active,blocked,closed,restored,restorationAttempted,unsafe:blocked>0,total:expected.length,nativeQualified:false,executionReady:false,cleanupReady:false,transportShutdownProven:false})});
  }catch(primary){try{close();}catch(closure){throw new AggregateError([primary,closure],'P6_DOCUMENT_CLIENT_NETWORK_INSTALL_FAILED');}throw primary;}
}
export function prepareDocumentServerClientNetworkSource({startedAtMs}){
  const original=fs.readFileSync(new URL('./package6-client-server-rules-network-r07.mjs',import.meta.url));
  if(hash(original)!==ORIGINAL_SHA)throw Error('P6_DOCUMENT_CLIENT_NETWORK_SOURCE_DRIFT');
  const {cases}=createDocumentServerClientIntakeFixture({startedAtMs});
  const expected=cases.map(row=>({caseId:row.id,url:'http://127.0.0.1:8099/pal-safety-hub-staging/us-central1/'+row.route,body:JSON.stringify({data:row.data})}));
  const source=`// Inert generated source: explicit ports required; no native execution on import.\nimport {types} from 'node:util';\nconst expected=${JSON.stringify(expected)};\nconst install=${installGuard.toString()};\nexport function installDocumentServerClientNetworkGuard({ports}){return install(ports,expected,types.isProxy);}\n`;
  return Object.freeze({source,manifest:Object.freeze({schemaVersion:1,sourceHash:hash(source),parentGuardSha256:ORIGINAL_SHA,sourceSha256:hash(source),sourceBytes:Buffer.byteLength(source),derivedFromSha256:ORIGINAL_SHA,
    caseCount:8,host:'127.0.0.1',port:8099,methods:Object.freeze(['POST']),routes:Object.freeze(['getPublicIntakeV2','updatePublicIntakeV2']),
    nativeQualified:false,executionReady:false,cleanupReady:false,transportShutdownProven:false})});
}
