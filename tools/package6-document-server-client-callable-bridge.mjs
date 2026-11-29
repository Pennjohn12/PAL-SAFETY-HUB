// Preparation only. No SDK import, listener, request, database or file mutation.
// Native callable protocol remains in supplied firebase-functions onCall.
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import path from 'node:path';
import vm from 'node:vm';
export const DOCUMENT_CALLABLE_BRIDGE_SCOPE=Object.freeze({
  bundleSha256:'0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7',
  project:'pal-safety-hub-staging',host:'127.0.0.1',port:8099,
  routes:Object.freeze(['getPublicIntakeV2','updatePublicIntakeV2']),
  maxCases:8,requestBytes:16384,responseBytes:65536,requestMs:30000,
  nativeQualified:false,executionReady:false,cleanupReady:false
});
const C=DOCUMENT_CALLABLE_BRIDGE_SCOPE;
const denied=()=>Error('P6_DOCUMENT_CALLABLE_BRIDGE_DENIED');
// Capture descriptor-only JSON; never call input getters, toJSON or proxies.
function json(value,depth=0){
  if(depth>12||util.types.isProxy(value))throw denied();
  if(value===null||typeof value==='boolean'||typeof value==='string')return value;
  if(typeof value==='number'&&Number.isFinite(value))return value;
  if(!value||typeof value!=='object'||![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw denied();
  const output=Object.create(null);
  for(const key of Reflect.ownKeys(value).sort()){
    const d=Object.getOwnPropertyDescriptor(value,key);
    if(typeof key!=='string'||!d?.enumerable||!Object.hasOwn(d,'value')||['__proto__','constructor','prototype'].includes(key))throw denied();
    output[key]=json(d.value,depth+1);
  }
  return output;
}
const encode=value=>JSON.stringify(json(value));
function loadFactory(bundle){
  // Exact same generated host, not a reimplementation of its route logic.
  if(crypto.createHash('sha256').update(JSON.stringify(bundle)).digest('hex')!==C.bundleSha256||Object.keys(bundle.files).length!==44)throw denied();
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    if(!Object.hasOwn(bundle.files,name))throw denied();
    const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(bundle.files[name]);
    else new vm.Script('(function(require,module,exports){'+bundle.files[name]+'\n})',{filename:name}).runInThisContext()(spec=>{
      if(['crypto','node:crypto'].includes(spec))return crypto;
      if(spec==='node:util')return util;
      if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\'))throw denied();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(!path.posix.extname(target))target+='.js';return load(target);
    },module,module.exports);
    return module.exports;
  }
  return load(bundle.manifest.entry)[bundle.manifest.factory];
}
export function createDocumentServerClientCallableBridge({bundle,hostPorts,cases,port=C.port,startupOnly=false}){
  if(typeof startupOnly!=='boolean')throw denied();
  if(port!==C.port||!Array.isArray(cases)||cases.length<1||cases.length>C.maxCases)throw denied();
  const sequence=cases.map(row=>{
    const copy=json(row);
    if(Object.keys(copy).join(',')!=='data,id,route'||typeof copy.id!=='string'||!/^[A-Za-z0-9_-]{1,80}$/.test(copy.id)||!C.routes.includes(copy.route))throw denied();
    const body=encode({data:copy.data});if(Buffer.byteLength(body)>C.requestBytes)throw denied();
    if(copy.route==='updatePublicIntakeV2'&&copy.data.action!=='basic')throw denied();
    return Object.freeze({id:copy.id,route:copy.route,body,data:encode(copy.data)});
  });
  if(new Set(sequence.map(row=>row.id)).size!==sequence.length)throw denied();
  let unsafe=false,closed=false,active=null,next=0,completed=0,providerAttempts=0;
  const fail=()=>{unsafe=true;throw denied();};
  const providerTrap=function(){providerAttempts++;return fail();};
  const declarations=new Map(),nativeOnCall=hostPorts.onCall;
  if(typeof nativeOnCall!=='function')throw denied();
  const ports={...hostPorts,getAuth:providerTrap,getStorage:providerTrap,OAuth2Client:providerTrap,
    httpsRequest:providerTrap,setTimer:providerTrap,clearTimer:providerTrap,
    readAudience:providerTrap,readScannerPrincipal:providerTrap,
    onCall(config,handler){const placeholder=()=>fail();declarations.set(placeholder,{config,handler});return placeholder;},
    onRequest(){return providerTrap;}};
  const registered=loadFactory(bundle)(ports),wrappers=new Map();
  for(const route of C.routes){
    const declaration=declarations.get(registered[route]);if(!declaration)fail();
    const wrapper=nativeOnCall(declaration.config,async request=>{
      if(unsafe||closed||!active||active.route!==route||active.entered||request.auth||request.app||encode(request.data)!==active.data)fail();
      active.entered=true;return declaration.handler(request);
    });
    if(typeof wrapper!=='function')fail();wrappers.set(route,wrapper);
  }
  const paths=Object.freeze(Object.fromEntries(C.routes.map(route=>[route,'/'+C.project+'/us-central1/'+route])));
  async function dispatch(req,res){
    // Startup qualification may load the real wrappers, but never enters an
    // application handler or admits even a correctly shaped local request.
    if(startupOnly)fail();
    if(unsafe||closed||active||next>=sequence.length)fail();
    const item=sequence[next];
    if(req.method!=='POST'||req.url!==paths[item.route]||req.socket?.remoteAddress!==C.host||req.socket?.localAddress!==C.host||req.socket?.localPort!==port)fail();
    if(!Buffer.isBuffer(req.rawBody)||req.rawBody.length>C.requestBytes)fail();
    const headers=req.headers;
    if(headers?.host!==C.host+':'+port||!/^application\/json(?:;\s*charset=utf-8)?$/i.test(headers['content-type']??''))fail();
    for(const key of Object.keys(headers))if(!['host','content-type','content-length','connection','accept','accept-encoding','accept-language','user-agent','sec-fetch-mode'].includes(key))fail();
    try{if(String(req.rawBody.length)!==headers['content-length']||encode(JSON.parse(req.rawBody.toString('utf8')))!==item.body||encode(req.body)!==item.body)fail();}
    catch{fail();}
    // This is an Express-compatible response supplied by the future owned HTTP
    // host. No JSON envelope/error conversion is implemented here.
    const write=res.write,end=res.end;
    if(typeof write!=='function'||typeof end!=='function'||typeof res.once!=='function'||typeof res.destroy!=='function')fail();
    const writeDescriptor=Object.getOwnPropertyDescriptor(res,'write'),endDescriptor=Object.getOwnPropertyDescriptor(res,'end');
    let bytes=0,finished=false,timer,handlerSettled=false,dispatchSettled=false,restored=false;
    const token={...item,entered:false};active=token;next++;
    function count(chunk,encoding){
      if(chunk===undefined||chunk===null)return;
      if(typeof chunk!=='string'&&!Buffer.isBuffer(chunk)&&!ArrayBuffer.isView(chunk))fail();
      bytes+=typeof chunk==='string'?Buffer.byteLength(chunk,typeof encoding==='string'?encoding:undefined):chunk.byteLength;
      if(bytes>C.responseBytes){unsafe=true;res.destroy();throw denied();}
    }
    const wrappedWrite=function(chunk,encoding,...rest){if(unsafe)fail();count(chunk,encoding);return Reflect.apply(write,this,[chunk,encoding,...rest]);};
    const wrappedEnd=function(chunk,encoding,...rest){if(unsafe)fail();count(chunk,encoding);return Reflect.apply(end,this,[chunk,encoding,...rest]);};
    let onFinish,onClose;
    function restore(){
      if(restored||!handlerSettled||!dispatchSettled)return;restored=true;
      if(writeDescriptor)Object.defineProperty(res,'write',writeDescriptor);else delete res.write;
      if(endDescriptor)Object.defineProperty(res,'end',endDescriptor);else delete res.end;
      active=null;
    }
    try{
      Object.defineProperty(res,'write',{value:wrappedWrite,configurable:true});Object.defineProperty(res,'end',{value:wrappedEnd,configurable:true});
      const terminal=new Promise((resolve,reject)=>{
        onFinish=()=>{finished=true;resolve();};onClose=()=>{if(!finished)reject(denied());};
        res.once('finish',onFinish);res.once('close',onClose);
        timer=setTimeout(()=>{unsafe=true;res.destroy();reject(denied());},C.requestMs);
      });
      const work=Promise.resolve().then(()=>wrappers.get(item.route)(req,res)).finally(()=>{handlerSettled=true;restore();});
      await Promise.all([terminal,work]);
      if(unsafe||!token.entered||!finished||res.write!==wrappedWrite||res.end!==wrappedEnd)fail();
      completed++;return Object.freeze({caseId:item.id,route:item.route,responseBytes:bytes,statusCode:res.statusCode,nativeQualified:false});
    }catch(error){unsafe=true;res.destroy();throw error;}
    finally{
      clearTimeout(timer);if(onFinish)res.removeListener('finish',onFinish);if(onClose)res.removeListener('close',onClose);
      dispatchSettled=true;restore(); // A pending native wrapper is NOT closure.
    }
  }
  return Object.freeze({paths,dispatch,
    close(){if(active)fail();closed=true;if(unsafe||providerAttempts||(startupOnly?(next!==0||completed!==0):completed!==sequence.length))throw denied();},
    diagnostic:()=>Object.freeze({nativeQualified:false,executionReady:false,cleanupReady:false,unsafe,closed,
      requestsConsumed:next,completed,active:active!==null,providerAttempts,startupOnly,
      missing:Object.freeze(['EXACT_NATIVE_ONCALL_AND_CLIENT_SDK_PROVENANCE','OWNED_BOUNDED_EXPRESS_HTTP_TRANSPORT',
        'ISOLATED_NATIVE_FIRESTORE_AND_WITNESSED_FINITE_FIXTURE','FRESH_EXACT_EXECUTION_APPROVAL'])})});
}
