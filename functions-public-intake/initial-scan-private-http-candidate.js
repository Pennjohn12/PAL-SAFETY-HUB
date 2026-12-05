'use strict';
// INACTIVE registration factory. Calling this requires separately approved SDK
// binding; importing it does not register, initialize or grant anything.
const {createInitialScanHttpRuntimeCandidate}=require('./initial-scan-http-runtime-candidate');
function createInitialScanPrivateHttpCandidate(options){
  const deny=()=>{throw Error('P6_SCAN_HTTP_REGISTRATION_DENIED');};
  const keys=['onRequest','serviceAccount','runtimeOptions'],p={};
  if(!options||Object.getPrototypeOf(options)!==Object.prototype||Reflect.ownKeys(options).length!==keys.length)return deny();
  for(const key of keys){const d=Object.getOwnPropertyDescriptor(options,key);if(!d||!Object.hasOwn(d,'value'))return deny();p[key]=d.value;}
  if(typeof p.onRequest!=='function'||typeof p.serviceAccount!=='string'||
    !/^[a-z][a-z0-9-]{4,28}[a-z0-9]@pal-safety-hub-staging\.iam\.gserviceaccount\.com$/.test(p.serviceAccount))return deny();
  // Mandatory trusted cryptographic verifier stays inside runtimeOptions.
  // No body/header-derived fallback, client construction or guessed identity.
  const runtime=createInitialScanHttpRuntimeCandidate(p.runtimeOptions);
  const route=p.onRequest(Object.freeze({region:'us-central1',timeoutSeconds:30,memory:'256MiB',maxInstances:5,
    serviceAccount:p.serviceAccount,invoker:'private'}),async(request,response)=>{
    try{
      const result=await runtime.handle(request);
      return response.status(result.statusCode).json(result.body);
    }catch{throw Error('P6_SCAN_HTTP_RESPONSE_UNAVAILABLE');}
  });
  if(typeof route!=='function')return deny();
  return Object.freeze({recordInitialScanResultV1:route});
}
module.exports={createInitialScanPrivateHttpCandidate};
// Private invoker in source is NOT effective deployed IAM. Real SDK binding,
// scanner principal/audience, cryptographic provider and HTTP/header behavior
// require separate source/runtime qualification and deployment authorization.
