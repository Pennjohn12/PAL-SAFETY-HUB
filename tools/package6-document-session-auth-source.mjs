// INACTIVE: explicit future constructor attachment, exercised only with model
// classes until native execution is separately approved. No SDK import here.
// The combined loader supplies its privately observed classes and scope check.
// Clock/process/native instance qualification remains the enclosing host's job.
import {AsyncLocalStorage} from 'node:async_hooks';
import {types} from 'node:util';
import {requireDocumentSessionTransportAssociation} from './package6-document-session-transport-association-source.mjs';
import {requireDocumentFlowJourneyPlan,documentFlowGrantPaths} from './package6-document-flow-runtime-plan.mjs';
const then=Promise.prototype.then,headerGet=Headers.prototype.get,setValues=Set.prototype.values;
const setSize=Object.getOwnPropertyDescriptor(Set.prototype,'size').get,mapSize=Object.getOwnPropertyDescriptor(Map.prototype,'size').get;
const bindings=new WeakSet(),flags=Object.freeze({executionReady:false,nativeQualified:false,ownershipCredit:false,cleanupReady:false});
const denied=()=>Error('P6_DOCUMENT_SESSION_AUTH_DENIED');
function object(v){if(!v||!['object','function'].includes(typeof v)||types.isProxy(v))throw denied();return v;}
function own(v,k){object(v);const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function exact(v,keys){object(v);if(![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)throw denied();return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
function method(v,k){for(let p=object(v),i=0;p&&i<10;p=Object.getPrototypeOf(p),i++){object(p);const d=Object.getOwnPropertyDescriptor(p,k);if(d){if(!Object.hasOwn(d,'value')||typeof d.value!=='function'||types.isProxy(d.value))throw denied();return d.value;}}throw denied();}
function lock(v,k,value,writable=false){const d=Object.getOwnPropertyDescriptor(v,k);if(d&&!d.configurable)throw denied();Object.defineProperty(v,k,{value,writable,configurable:false,enumerable:d?.enumerable??true});}
export function requireDocumentSessionAuthBinding(value){if(!bindings.has(value)||types.isProxy(value))throw denied();return value;}

export function createDocumentSessionAuthBinding(input){
 const {classes,transport,assertScope,now,plan,authorizationId,maxBodyBytes}=exact(input,['classes','transport','assertScope','now','plan','authorizationId','maxBodyBytes']);
 requireDocumentFlowJourneyPlan(plan);
 const {project,sourceBucket:bucket}=plan,name=documentFlowGrantPaths(plan,authorizationId).sourcePath;
 requireDocumentSessionTransportAssociation(transport);
 for(const fn of [assertScope,now])if(typeof fn!=='function'||types.isProxy(fn))throw denied();
 if(!Number.isSafeInteger(maxBodyBytes)||maxBodyBytes<1||maxBodyBytes>65536)throw denied();
 const C=Object.fromEntries(['GoogleAuth','OAuth2Client','Gaxios','Storage','File'].map(k=>{const c=own(classes,k);if(typeof c!=='function'||types.isProxy(c))throw denied();return [k,c];}));
 const context=new AsyncLocalStorage(),invocation=Object.freeze({}),counts={},locked=[],closureFailures=[];
 let unsafe=false,closed=false,attempted=false,pending=false,complete=false,primary=null;
 let google,oauth,gaxios,storage,file,response,started,lastNow,credentials,defaults,retry,googleRequest;
 const synthetic='synthetic-p6-session-only'; // fixed fake credential, never supplied by a caller
 function fail(code){unsafe=true;primary??=code;throw denied();}
 function current(active=false){
  if(unsafe||closed)fail('TERMINAL');if(Reflect.apply(assertScope,undefined,[])!==true)fail('SCOPE');
  const t=Reflect.apply(now,undefined,[]);if(!Number.isSafeInteger(t)||t<0||(lastNow!==undefined&&t<lastNow))fail('CLOCK');lastNow=t;
  if(started!==undefined&&t-started>30000)fail('EXPIRY');
  if(active&&(!pending||context.getStore()!==invocation))fail('FOREIGN_OR_CLOSED_CALL');
  if(process.env.STORAGE_EMULATOR_HOST!==undefined||process.env.FUNCTION_NAME!==undefined)fail('ENDPOINT_ENVIRONMENT');
  const d=transport.diagnostic();if(d.unsafe)fail('TRANSPORT');
  for(const [v,k,value,writable]of locked){const desc=Object.getOwnPropertyDescriptor(v,k);if(!desc||!Object.hasOwn(desc,'value')||desc.value!==value||desc.configurable||desc.writable!==writable)fail('BOUND_FIELD_DRIFT');}
  if(credentials&&(own(credentials,'token_type')!=='Bearer'||Reflect.ownKeys(credentials).length!==3))fail('CREDENTIAL_DRIFT');
  if(retry&&(own(retry,'autoRetry')!==false||own(retry,'maxRetries')!==0))fail('RETRY_DRIFT');
  if(gaxios){
   if(Reflect.apply(mapSize,own(gaxios,'agentCache'),[])!==0)fail('AGENT_CACHE');
   const managers=own(gaxios,'interceptors');for(const k of ['request','response'])if(Reflect.apply(setSize,own(managers,k),[])!==0)fail('INTERCEPTOR');
  }
  return t;
 }
 function bind(v,k,value,writable=false){lock(v,k,value,writable);locked.push([v,k,value,writable]);}
 function containStorageInterceptors(v,keys){
  for(const k of keys){const a=own(v,k);if(!Array.isArray(a)||Object.getPrototypeOf(a)!==Array.prototype||Reflect.ownKeys(a).length!==1||a.length!==0)fail('STORAGE_INTERCEPTOR');
   Object.freeze(a);bind(v,k,a);}
  const original=method(v,'getRequestInterceptors');
  bind(v,'getRequestInterceptors',function(){current(true);if(this!==v)fail('STORAGE_INTERCEPTOR_RECEIVER');
   const a=Reflect.apply(original,v,[]);current(true);
   if(!Array.isArray(a)||Object.getPrototypeOf(a)!==Array.prototype||Reflect.ownKeys(a).length!==1||a.length!==0)fail('STORAGE_INTERCEPTOR_RESULT');return a;});
 }
 function onceCall(key){if((counts[key]=(counts[key]??0)+1)!==1)fail('DUPLICATE_OR_RETRY');}
 function fields(v,allowed){object(v);if(![Object.prototype,null].includes(Object.getPrototypeOf(v)))fail('OPTIONS_SHAPE');for(const k of Reflect.ownKeys(v))if(typeof k!=='string'||!allowed.includes(k)){fail('ALTERNATE_OPTION');}else own(v,k);}
 function prepared(v){
  fields(v,['method','url','params','data','headers','validateStatus','fetchImplementation','signal','redirect','compress','size','responseType','retry','noProxy','body','errorRedactor','duplex']);
  if(own(v,'fetchImplementation')!==sessionFetch||own(v,'signal')!==transport.signal||own(v,'retry')!==false||own(v,'redirect')!=='error'
    ||own(v,'compress')!==false||own(v,'size')!==maxBodyBytes||own(v,'responseType')!=='unknown')fail('PREPARED_TRANSPORT');
  const h=own(v,'headers');if(Object.getPrototypeOf(object(h))!==Headers.prototype||Reflect.apply(headerGet,h,['authorization'])!=='Bearer '+synthetic
    ||Reflect.apply(headerGet,h,['x-goog-user-project'])!==null)fail('AUTH_HEADER');
  const noProxy=own(v,'noProxy');if(!Array.isArray(noProxy)||noProxy.length!==1||own(noProxy,'0')!=='storage.googleapis.com')fail('PROXY');
 }
 async function sessionFetch(target,options){
  try{current(true);onceCall('auth.fetch');prepared(options);const value=await transport.fetch(target,options);current(true);return value;}
  catch{fail('FETCH');}
 }
 function instrument(target,label,allowed,synchronous=[]){
  const names=new Set();for(let p=Object.getPrototypeOf(target),n=0;p&&p!==Object.prototype&&n<10;p=Object.getPrototypeOf(p),n++)for(const k of Reflect.ownKeys(p)){
   const d=Object.getOwnPropertyDescriptor(p,k);if(k!=='constructor'&&Object.hasOwn(d,'value')&&typeof d.value==='function')names.add(k);
  }
  for(const key of allowed)if(!names.has(key)||Object.hasOwn(target,key))fail('METHOD_PROVENANCE');
  for(const key of names){
   const original=method(target,key);
   const before=(receiver,args)=>{
    current(true);if(receiver!==target||!allowed.includes(key))fail('UNAPPROVED_METHOD');onceCall(label+'.'+String(key));
    if(key==='request'||key==='requestAsync'){
     if(args.length!==1)fail('REQUEST_ARGUMENTS');fields(args[0],['method','url','params','data','headers','validateStatus']);
     if(own(args[0],'method')!=='POST')fail('REQUEST_METHOD');
    }
    if(label==='gaxios'&&(key==='_request'||key==='_defaultAdapter'))prepared(args[0]);
    if(label==='google'&&key==='getClient'&&args.length!==0)fail('CLIENT_ARGUMENTS');
   };
   const after=value=>{
    current(true);
    if(label==='google'&&key==='getClient'&&value!==oauth)fail('CACHED_CLIENT');
    if(label==='oauth'&&key==='isTokenExpiring'&&value!==false)fail('EXPIRING_TOKEN');
    if(label==='gaxios'&&key==='_defaultAdapter')response=value;
    if(['request','requestAsync','_request'].includes(key)&&value!==response)fail('RESPONSE_ASSOCIATION');
    return value;
   };
   const observe=async function(...args){try{before(this,args);const p=Reflect.apply(original,this,args);if(!types.isPromise(p)||Object.getPrototypeOf(p)!==Promise.prototype||Object.hasOwn(p,'constructor'))fail('PROMISE');return after(await Reflect.apply(then,p,[v=>v]));}catch{fail('METHOD');}};
   const wrapper=synchronous.includes(key)?function(...args){try{before(this,args);return after(Reflect.apply(original,this,args));}catch{fail('METHOD');}}:
    function(...args){const p=Reflect.apply(observe,this,args);
     // Gaxios builds the response-interceptor chain after starting _request.
     // A later synchronous admission failure must not orphan our rejection.
     Reflect.apply(then,p,[undefined,()=>{}]);return p;};
   // The existing journal observer temporarily owns GoogleAuth.request only.
   if(label==='google'&&key==='request'){Object.defineProperty(target,key,{value:wrapper,writable:false,configurable:true});googleRequest=wrapper;}
   else bind(target,key,wrapper);
  }
 }
 try{
  started=current();credentials={access_token:synthetic,token_type:'Bearer',expiry_date:started+60000};
  lock(credentials,'access_token',synthetic);lock(credentials,'expiry_date',started+60000);Object.seal(credentials);
  defaults=Object.freeze({fetchImplementation:sessionFetch,signal:transport.signal,redirect:'error',compress:false,size:maxBodyBytes,responseType:'unknown',retry:false,noProxy:Object.freeze(['storage.googleapis.com'])});
  gaxios=Reflect.construct(C.Gaxios,[defaults]);if(Object.getPrototypeOf(object(gaxios))!==own(C.Gaxios,'prototype')||own(gaxios,'defaults')!==defaults)fail('GAXIOS_INSTANCE');
  bind(gaxios,'defaults',defaults);const interceptors=own(gaxios,'interceptors');
  for(const k of ['request','response']){
   const manager=own(interceptors,k);if(Reflect.apply(setSize,manager,[])!==0)fail('INITIAL_INTERCEPTOR');
   bind(interceptors,k,manager);
   bind(manager,'values',function(){current(true);if(this!==manager||Reflect.apply(setSize,manager,[])!==0)fail('INTERCEPTOR');return Reflect.apply(setValues,manager,[]);});
   for(const mutation of ['add','delete','clear'])bind(manager,mutation,function(){fail('INTERCEPTOR_MUTATION');});
  }
  Object.freeze(interceptors);bind(gaxios,'interceptors',interceptors);bind(gaxios,'agentCache',own(gaxios,'agentCache'));
  oauth=Reflect.construct(C.OAuth2Client,[{credentials,transporter:gaxios,eagerRefreshThresholdMillis:1,forceRefreshOnFailure:false,useAuthRequestParameters:false}]);
  if(Object.getPrototypeOf(object(oauth))!==own(C.OAuth2Client,'prototype')||own(oauth,'credentials')!==credentials||own(oauth,'transporter')!==gaxios)fail('OAUTH_INSTANCE');
  for(const [k,v]of Object.entries({credentials,transporter:gaxios,eagerRefreshThresholdMillis:1,forceRefreshOnFailure:false,refreshHandler:undefined,apiKey:undefined,quotaProjectId:undefined}))bind(oauth,k,v);
  google=Reflect.construct(C.GoogleAuth,[{authClient:oauth,projectId:project}]);
  if(Object.getPrototypeOf(object(google))!==own(C.GoogleAuth,'prototype')||own(google,'cachedCredential')!==oauth)fail('GOOGLE_INSTANCE');
  for(const [k,v]of Object.entries({cachedCredential:oauth,keyFilename:undefined,jsonContent:null,apiKey:null,clientOptions:Object.freeze({}),_cachedProjectId:project}))bind(google,k,v);
  instrument(gaxios,'gaxios',['request','_request','_defaultAdapter','getResponseData','getResponseDataFromContentType']);
  instrument(oauth,'oauth',['request','requestAsync','getRequestMetadataAsync','isTokenExpiring','addSharedMetadataHeaders','addUserProjectAndAuthHeaders'],['isTokenExpiring','addSharedMetadataHeaders','addUserProjectAndAuthHeaders']);
  instrument(google,'google',['request','getClient']);
  storage=Reflect.construct(C.Storage,[{projectId:project,authClient:google,apiEndpoint:'https://storage.googleapis.com',retryOptions:{autoRetry:false,maxRetries:0,idempotencyStrategy:2,retryableErrorFn:()=>false}}]);
  if(Object.getPrototypeOf(object(storage))!==own(C.Storage,'prototype')||own(storage,'authClient')!==google||own(storage,'apiEndpoint')!=='https://storage.googleapis.com')fail('STORAGE_INSTANCE');
  retry=own(storage,'retryOptions');if(own(retry,'autoRetry')!==false||own(retry,'maxRetries')!==3||own(retry,'idempotencyStrategy')!==2)fail('CONSTRUCTOR_RETRY');
  // Retained Storage's truthy fallback gives3; Upload later writes0 and File
  // writes false again. Keep these two data fields writable, validate each
  // boundary, and independently deny every second Auth/Gaxios dispatch.
  lock(retry,'maxRetries',0,true);lock(retry,'autoRetry',false,true);bind(retry,'idempotencyStrategy',2);bind(retry,'retryableErrorFn',()=>false);Object.preventExtensions(retry);
  bind(storage,'retryOptions',retry);bind(storage,'authClient',google);bind(storage,'apiEndpoint','https://storage.googleapis.com');
  const b=Reflect.apply(method(storage,'bucket'),storage,[bucket]);file=Reflect.apply(method(b,'file'),b,[name]);
  if(Object.getPrototypeOf(object(file))!==own(C.File,'prototype')||own(file,'storage')!==storage||own(file,'bucket')!==b||own(file,'name')!==name||own(b,'parent')!==storage||own(b,'name')!==bucket||own(file,'instanceRetryValue')!==false)fail('FILE_INSTANCE');
  if(own(file,'parent')!==b||own(b,'storage')!==storage)fail('FILE_PARENT');
  for(const [v,k,val]of [[file,'storage',storage],[file,'bucket',b],[file,'parent',b],[file,'name',name],[file,'instanceRetryValue',false],[b,'parent',storage],[b,'storage',storage],[b,'name',bucket]])bind(v,k,val);
  // File resolves customRequestOptions through all three ancestor lists BEFORE
  // GoogleAuth.request. Contain those source-supported lists at construction.
  containStorageInterceptors(storage,['globalInterceptors','interceptors']);
  containStorageInterceptors(b,['interceptors']);containStorageInterceptors(file,['interceptors']);
  current();
 }catch{fail('CONSTRUCTION');}
 const binding=Object.freeze({storage,file,authClient:google,transport,
  async run(operation){
   try{
    current();if(attempted||pending||typeof operation!=='function'||types.isProxy(operation)||own(google,'request')!==googleRequest)fail('RUN_ORDER');attempted=true;pending=true;
    const result=await context.run(invocation,async()=>{const p=operation();if(!types.isPromise(p)||Object.getPrototypeOf(p)!==Promise.prototype||Object.hasOwn(p,'constructor'))fail('OPERATION_PROMISE');return Reflect.apply(then,p,[v=>v]);});
    current();if(own(google,'request')!==googleRequest)fail('REQUEST_NOT_RESTORED');
    for(const key of ['google.request','google.getClient','oauth.request','oauth.requestAsync','oauth.getRequestMetadataAsync','oauth.isTokenExpiring','gaxios.request','gaxios._request','gaxios._defaultAdapter','auth.fetch'])if(counts[key]!==1)fail('INCOMPLETE_CHAIN');
    complete=true;return result;
   }catch{fail('RUN');}finally{pending=false;}
  },
  close(){if(closed)return;if(pending){if(!closureFailures.includes('CLOSE_PENDING'))closureFailures.push('CLOSE_PENDING');fail('CLOSE_PENDING');}
   closed=true;if(!complete||unsafe){closureFailures.push('INCOMPLETE_OR_UNSAFE');throw denied();}},
  diagnostic:()=>Object.freeze({...flags,closed,unsafe,primary,pending,complete:complete&&!unsafe,counts:Object.freeze({...counts}),
   closureFailures:Object.freeze([...closureFailures]),realCredentialUsed:false,nativeInstanceProvenance:false,processClosureProven:false})});
 bindings.add(binding);return binding;
}
