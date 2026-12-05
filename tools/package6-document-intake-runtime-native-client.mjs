// Inert native-client lifecycle source. No SDK is imported here. A future
// separately approved fresh owner must supply the existing strict loader and
// isolated backend. Injected tests do not establish that ownership.
import {types} from 'node:util';
import {createDocumentIntakeOwnedRuntime} from './package6-document-intake-runtime-owned.mjs';
const EXPECTED=Object.freeze({GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',
  FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_UPLOAD_FLOW:'CONTROL_ROOM_ONE_RUN'});
const ABSENT=['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN',
  'FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS',
  'NODE_TLS_REJECT_UNAUTHORIZED','NODE_USE_ENV_PROXY','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'];
const denied=()=>Error('P6_INTAKE_NATIVE_CLIENT_DENIED');
function own(v,k){if(!v||types.isProxy(v))throw denied();const d=Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))throw denied();return d.value;}
function absent(v,k){if(!v||types.isProxy(v))throw denied();for(let p=v,n=0;p!==null;p=Object.getPrototypeOf(p)){
  if(types.isProxy(p)||++n>8)throw denied();const d=Object.getOwnPropertyDescriptor(p,k);if(d&&(!Object.hasOwn(d,'value')||d.value!==undefined&&d.value!==''))throw denied();
}}
export function createDocumentIntakeNativeRuntime({loader,providers,credential,startedAtMs,env,io,factories,assertScope,now,report=()=>{},startupOnly=false}){
  if(typeof startupOnly!=='boolean')throw denied();
  if(typeof assertScope!=='function'||typeof now!=='function'||!Number.isSafeInteger(startedAtMs)||startedAtMs<0||startedAtMs>8640000000000000-600000)throw denied();
  if(!credential||types.isProxy(credential)||Object.getPrototypeOf(credential)!==Object.prototype||!Object.isFrozen(credential)
    ||Reflect.ownKeys(credential).sort().join('|')!=='client_email|private_key'
    ||own(credential,'client_email')!=='synthetic-firestore-host@example.invalid')throw denied();
  const key=own(credential,'private_key');
  if(typeof key!=='string'||!key.startsWith('-----BEGIN PRIVATE KEY-----\n')||!key.endsWith('-----END PRIVATE KEY-----\n')||key.length>8192)throw denied();
  const methods=Object.fromEntries(['install','collect','assertCurrent','diagnostic','close'].map(name=>{
    const fn=own(loader,name);if(typeof fn!=='function'||types.isProxy(fn))throw denied();return[name,fn];
  }));
  const call=(name,...args)=>Reflect.apply(methods[name],loader,args);
  const prepareProviders=own(providers,'prepare'),assertProviders=own(providers,'assertCurrent'),readProviders=own(providers,'ports');
  if([prepareProviders,assertProviders,readProviders].some(fn=>typeof fn!=='function'||types.isProxy(fn)))throw denied();
  const grpcOptions=Object.freeze({'grpc.enable_retries':0});
  let used=false,unsafe=false,preparing=false,closed=false,closing,installed=false,providersReady=false,terminated=false,db,runtime,prototype,terminate,settings,httpPorts,applicationPorts,primary=null;
  const closure=[];
  const fail=phase=>{unsafe=true;primary??=phase;throw denied();};
  function scope(){
    try{
    const stamp=now();if(unsafe||closed||!Number.isSafeInteger(stamp)||stamp<startedAtMs||stamp>=startedAtMs+240000||assertScope()!==true)fail('SCOPE');
    for(const [name,value]of Object.entries(EXPECTED))if(own(env,name)!==value)fail('ENVIRONMENT');
    for(const name of ABSENT)absent(env,name);
    for(const [name,fn]of Object.entries(methods))if(own(loader,name)!==fn)fail('LOADER_METHOD');
    // ports() performs the SAME provider state check, including one loader
    // postflight. Do not repeat it through assertCurrent() or the direct loader
    // in this synchronous scope. Nothing is cached across an await.
    if(installed&&!providersReady&&call('assertCurrent')!==true)fail('LOADER');
    if(own(providers,'prepare')!==prepareProviders||own(providers,'assertCurrent')!==assertProviders||own(providers,'ports')!==readProviders
      ||providersReady&&Reflect.apply(readProviders,providers,[])!==httpPorts)fail('PROVIDERS');
    if(db){
      if(Object.getPrototypeOf(db)!==prototype||Object.hasOwn(db,'terminate')||own(prototype,'terminate')!==terminate
        ||own(db,'_projectId')!==EXPECTED.GCLOUD_PROJECT||own(db,'_databaseId')!=='(default)'||own(db,'_settings')!==settings)fail('CLIENT_IDENTITY');
      for(const [name,value]of Object.entries({credentials:credential,servicePath:'127.0.0.1',port:8095,ssl:false,preferRest:false,maxIdleChannels:0,grpcOptions}))
        if(own(settings,name)!==value)fail('CLIENT_SETTINGS');
      for(const name of ['host','apiEndpoint','keyFilename','authClient'])absent(settings,name);
      const header=Object.getOwnPropertyDescriptor(settings,'customHeaders');
      if(header){if(!Object.hasOwn(header,'value')||!header.value||types.isProxy(header.value)
        ||Object.getPrototypeOf(header.value)!==Object.prototype||Reflect.ownKeys(header.value).join('|')!=='Authorization'
        ||own(header.value,'Authorization')!=='Bearer owner')fail('LOCAL_AUTH_HEADER');}
    }
    return true;
    }catch(error){unsafe=true;primary??='SCOPE';throw error;}
  }
  async function prepare(){
    let owns=false;
    try{
      scope();if(used||preparing)fail('PREPARE_ORDER');used=true;preparing=true;owns=true;
      report('LOADER_INSTALL');call('install');installed=true;scope();report('LOADER_COLLECT');const modules=call('collect');scope();
      const state=call('diagnostic');if(state.phase!=='COLLECTED'||state.unsafe||state.pending||state.requiredExports!==15||state.ownedHookCount!==4||state.restoredHookCount)fail('EXPORTS');
      report('PROVIDERS_PREPARE');httpPorts=Reflect.apply(prepareProviders,providers,[]);const HttpsError=own(httpPorts,'HttpsError');providersReady=true;scope();
      if(typeof HttpsError!=='function'||types.isProxy(HttpsError))fail('ERROR_EXPORT');
      const root=own(modules,'index.js'),Firestore=own(root,'Firestore');
      if(root!==Firestore||typeof Firestore!=='function'||types.isProxy(Firestore))fail('CONSTRUCTOR');
      prototype=own(Firestore,'prototype');terminate=own(prototype,'terminate');if(typeof terminate!=='function'||types.isProxy(terminate))fail('TERMINATE_METHOD');
      report('CLIENT_CONSTRUCT');db=new Firestore({projectId:EXPECTED.GCLOUD_PROJECT,databaseId:'(default)',credentials:credential,
        host:EXPECTED.FIRESTORE_EMULATOR_HOST,ssl:false,preferRest:false,maxIdleChannels:0,grpcOptions});
      settings=own(db,'_settings');scope();
      runtime=createDocumentIntakeOwnedRuntime({startedAtMs,db,modules,HttpsError,env,io,factories,assertScope:scope,now,report,startupOnly});
      applicationPorts=Object.freeze({HttpsError,FieldValue:own(own(modules,'field-value.js'),'FieldValue'),Timestamp:own(own(modules,'timestamp.js'),'Timestamp')});
      report('RUNTIME_PREPARE');await runtime.prepare();scope();return Object.freeze({seeded:3,nativeQualified:false,executionReady:false});
    }catch(error){unsafe=true;primary??='PREPARE';throw error;}finally{if(owns)preparing=false;}
  }
  function close(){
    if(closing)return closing;
    if(preparing||runtime?.diagnostic().busy||runtime?.diagnostic().transport.pending||runtime?.diagnostic().transport.openStreams)fail('CLOSE_PENDING');
    closing=(async()=>{
      if(runtime)try{runtime.close();}catch{unsafe=true;closure.push('RUNTIME');}
      if(db)try{
        if(Object.getPrototypeOf(db)!==prototype||Object.hasOwn(db,'terminate')||own(prototype,'terminate')!==terminate)throw denied();
        await Reflect.apply(terminate,db,[]);terminated=true;
      }catch{unsafe=true;closure.push('CLIENT_TERMINATE');}
      if(installed)try{call('assertCurrent');}catch{unsafe=true;closure.push('LOADER_POSTFLIGHT');}
      if(providersReady)try{if(Reflect.apply(assertProviders,providers,[])!==true)throw denied();}catch{unsafe=true;closure.push('PROVIDER_POSTFLIGHT');}
      try{call('close');const d=call('diagnostic');if(d.unsafe||d.phase!=='CLOSED'||d.pending||d.ownedHookCount!==d.restoredHookCount)throw denied();}
      catch{unsafe=true;closure.push('LOADER_CLOSE');}
      closed=true;if(unsafe)throw Object.assign(denied(),{primary,closure:Object.freeze([...closure])});
    })();return closing;
  }
  return Object.freeze({prepare,close,
    // Owned runtime synchronously reaches this same scope through controller/transport.
    // Keep one current validation per call; nothing is cached across an await.
    applicationPorts(){if(!runtime||runtime.assertReady()!==true)fail('NOT_PREPARED');return Object.freeze({...applicationPorts,
      onCall:own(httpPorts,'onCall'),express:own(httpPorts,'express')});},
    database(){if(!runtime)fail('NOT_PREPARED');return runtime.database();},
    assertReady(){if(!runtime)fail('NOT_PREPARED');return runtime.assertReady();},
    async validate(){try{if(!runtime)fail('NOT_PREPARED');const result=await runtime.validate();scope();return result;}catch(error){unsafe=true;primary??='VALIDATION';throw error;}},
    diagnostic:()=>Object.freeze({used,unsafe,preparing,closed,primary,terminated,closure:Object.freeze([...closure]),runtime:runtime?.diagnostic()??null,
      nativeQualified:false,executionReady:false,ownershipCredit:false,cleanupReady:false,processShutdownProven:false})});
}
