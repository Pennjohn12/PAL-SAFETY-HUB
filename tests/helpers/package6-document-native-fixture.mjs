import assert from 'node:assert/strict';
export function documentNativeFixture(bundle){
  let app,terminated=0,deleted=0,registrations=0,tamper=false,terminateFails=false,authMismatch=false;
  const credential=Object.freeze({synthetic:true});
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  class Timestamp{static fromDate(){throw Error('NO_DATA');}static fromMillis(){throw Error('NO_DATA');}}
  const db={projectId:'pal-safety-hub-staging',terminate:async()=>{terminated++;if(terminateFails)throw Error('PRIVATE_CLOSURE');}};
  const endpoint=options=>({platform:'gcfv2',region:[options.region],timeoutSeconds:options.timeoutSeconds,availableMemoryMb:options.memory==='512MiB'?512:256,maxInstances:options.maxInstances,serviceAccountEmail:options.serviceAccount});
  const options={bundle,syntheticCredential:credential,OAuth2Client:class{constructor(){throw Error('NO_NATIVE_CLIENT_CONSTRUCTION');}},
    apps:{getApps:()=>app?[app]:[],initializeApp:(settings,name)=>{assert.equal(name,'pal-p6-document-provider-qualification');assert.equal(settings.credential,credential);app={options:settings};return app;},deleteApp:async value=>{assert.equal(value,app);deleted++;app=undefined;}},
    firestore:{getFirestore:value=>{assert.equal(value,app);return db;},FieldValue:{serverTimestamp:()=>{throw Error('NO_DATA');},delete:()=>{throw Error('NO_DATA');}},Timestamp},
    auth:{getAuth:value=>({app:authMismatch?{}:value})},storage:{getStorage:value=>({app:value,bucket:name=>({name,file:()=>({createResumableUpload(){throw Error('NO_UPLOAD');}})})})},
    https:{HttpsError,onCall:(settings,fn)=>{registrations++;const callable=()=>{throw Error('NO_HTTP_TRANSPORT');};callable.run=fn;callable.__endpoint={...endpoint(settings),callableTrigger:{}};return callable;},
      onRequest:(settings,fn)=>{registrations++;fn.__endpoint={...endpoint(settings),httpsTrigger:{invoker:[tamper?'public':settings.invoker]}};return fn;}}
  };
  return {options,counts:()=>({terminated,deleted,registrations,apps:app?1:0}),tamper:()=>tamper=true,failTerminate:()=>terminateFails=true,mismatch:()=>authMismatch=true};
}
