// Inactive qualification SOURCE. SDK must be injected by a separately approved
// capped/network-denied runner. This file imports built-ins/local source only.
import path from 'node:path';
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import {buildPayrollReviewCallableSource} from './package6-payroll-review-callable-source.mjs';
const ACCOUNT='pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com';
const deny=()=>{throw Error('P6_REVIEW_SDK_QUALIFICATION_DENIED');};
export async function qualifyPayrollReviewCallable({bundle,https}){
  // Never evaluate a merely self-consistent untrusted manifest/source bundle.
  if(!util.isDeepStrictEqual(bundle,buildPayrollReviewCallableSource())||typeof https?.onCall!=='function'||typeof https.HttpsError!=='function')return deny();
  const cache=new Map(),files=bundle.files;
  function load(name){
    if(cache.has(name))return cache.get(name).exports;if(!Object.hasOwn(files,name))return deny();
    const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(files[name]);
    else{
      const local=spec=>{
        if(['crypto','node:crypto'].includes(spec))return crypto;if(spec==='node:util')return util;
        if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
        let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));if(target.startsWith('../')||target.startsWith('/'))return deny();
        if(!path.posix.extname(target))target+='.js';return load(target);
      };
      new Function('require','module','exports',files[name])(local,module,module.exports);
    }return module.exports;
  }
  const factory=load(bundle.manifest.entry);if(Object.keys(factory).join('|')!=='createSensitivePayrollReviewCallableCandidate')return deny();
  let touched=0;const trap=()=>{touched++;return deny();};
  const routes=factory.createSensitivePayrollReviewCallableCandidate({onCall:https.onCall,HttpsError:https.HttpsError,db:{doc:trap,runTransaction:trap},authApi:{getUser:trap},now:trap,serverTimestamp:trap,readActivationMode:()=> 'disabled',readProjectId:()=> 'pal-safety-hub-staging',serviceAccount:ACCOUNT});
  if(Object.keys(routes).join('|')!=='getSensitivePayrollReviewV1')return deny();const fn=routes.getSensitivePayrollReviewV1,e=fn?.__endpoint;
  if(typeof fn!=='function'||typeof fn.run!=='function'||e?.platform!=='gcfv2'||JSON.stringify(e.region)!=='["us-central1"]'||e.timeoutSeconds!==30||e.availableMemoryMb!==256||e.minInstances!==0||e.maxInstances!==1||e.concurrency!==1||e.cpu!==1||e.serviceAccountEmail!==ACCOUNT||!e.callableTrigger||Reflect.ownKeys(e.callableTrigger).length!==0||e.secretEnvironmentVariables!==undefined)return deny();
  const request={auth:{uid:'synthetic-disabled-reviewer'}};Object.defineProperty(request,'data',{enumerable:true,get:trap});
  for(const input of [{},request]){
    let rejected=false;try{await fn.run(input);}catch(error){rejected=error instanceof https.HttpsError&&error.code==='failed-precondition'&&error.message==='Protected payroll is unavailable.';}
    if(!rejected)return deny();
  }
  if(touched!==0)return deny();return Object.freeze({routes:1,bodyOrBackendTouches:0});
}
