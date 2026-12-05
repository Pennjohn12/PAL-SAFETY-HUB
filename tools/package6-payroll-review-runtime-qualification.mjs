// SOURCE PREPARATION ONLY. No SDK import/init, credential generation, socket,
// process, file write, cleanup or execution authorization is provided here.
import path from 'node:path';
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import {buildPayrollReviewRuntimeSource} from './package6-payroll-review-runtime-source.mjs';
import {payrollReviewFixture} from '../tests/helpers/sensitive-payroll-review-fixture.mjs';
const PROJECT='pal-safety-hub-staging';
const deny=()=>{throw Error('P6_REVIEW_RUNTIME_QUALIFICATION_DENIED');};
const own=(v,k)=>{const d=v&&Object.getOwnPropertyDescriptor(v,k);if(!d||!Object.hasOwn(d,'value'))return deny();return d.value;};
export function payrollReviewRuntimeQualificationFixture(owner){
  if(typeof owner!=='string'||/[\r\n]/.test(owner)||!/^p6review-[a-f0-9]{32}$/.test(owner))return deny();
  const f=payrollReviewFixture();
  const seeds=new Map([...f.docs].map(([name,row])=>[name,{...structuredClone(row),fixtureOwner:owner}]));
  // Exact existing private payroll schema; no new ordinary record or Storage
  // class. Future ledger must witness BOTH dynamic audit events and head writes.
  // Planning/journaling never constitutes ownership, receipt or cleanup proof.
  return Object.freeze({owner,project:PROJECT,seeds,users:new Map([[f.uid,structuredClone(f.user)]]),request:f.request(),
    fixedPaths:Object.freeze([...seeds.keys(),'sensitiveVaultAuditState/head']),maxAuditPaths:2,maxPaths:5,nowSeconds:1000,
    ownershipQualificationReady:false,cleanupReady:false});
}
export function requirePayrollReviewRuntimeQualificationScope(env){
  for(const [key,value]of Object.entries({GCLOUD_PROJECT:PROJECT,GOOGLE_CLOUD_PROJECT:PROJECT,
    FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',METADATA_SERVER_DETECTION:'none',
    PAL_APPROVED_P6_REVIEW_RUNTIME:'CONTROL_ROOM_ONE_RUN',PAL_P6_REVIEW_CREDENTIAL_MODE:'MEMORY_ONLY_SYNTHETIC'}))if(own(env,key)!==value)return deny();
  for(const key of ['GOOGLE_APPLICATION_CREDENTIALS','GOOGLE_OAUTH_ACCESS_TOKEN','CLOUDSDK_AUTH_ACCESS_TOKEN','FIREBASE_AUTH_EMULATOR_HOST','STORAGE_EMULATOR_HOST',
    'NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NODE_USE_ENV_PROXY','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy']){
    const d=Object.getOwnPropertyDescriptor(env,key);if(d&&(!Object.hasOwn(d,'value')||d.value))return deny();
  }
  // The mode declaration is NOT proof of credential provenance. A future pinned
  // host must generate/verify a synthetic in-memory certificate, install network
  // guards BEFORE loading SDKs and supervise the entire lifecycle.
  return Object.freeze({project:PROJECT,host:'127.0.0.1:8095',executionReady:false,credentialProvenanceVerified:false});
}
export function loadPayrollReviewRuntimeQualificationSource(bundle){
  if(!util.isDeepStrictEqual(bundle,buildPayrollReviewRuntimeSource()))return deny();
  const cache=new Map();
  function load(name){
    if(cache.has(name))return cache.get(name).exports;
    if(!Object.hasOwn(bundle.files,name))return deny();
    const module={exports:{}};cache.set(name,module);
    if(name.endsWith('.json'))module.exports=JSON.parse(bundle.files[name]);
    else new Function('require','module','exports',bundle.files[name])(spec=>{
      if(['crypto','node:crypto'].includes(spec))return crypto;if(spec==='node:util')return util;
      if(typeof spec!=='string'||!spec.startsWith('.')||spec.includes('\\')||spec.includes(':'))return deny();
      let target=path.posix.normalize(path.posix.join(path.posix.dirname(name),spec));
      if(target.startsWith('../')||target.startsWith('/'))return deny();if(!path.posix.extname(target))target+='.js';return load(target);
    },module,module.exports);
    return module.exports;
  }
  return load(bundle.manifest.entry).createSensitivePayrollReviewRuntimeCandidate;
}
export function preparePayrollReviewRuntimeQualification({env,bundle,app,getFirestore,onCall,HttpsError,serverTimestamp,users,now,readActivationMode,wrapStore}){
  const scope=requirePayrollReviewRuntimeQualificationScope(env); // BEFORE provider callbacks or local bundle evaluation.
  if(app?.options?.projectId!==PROJECT||!(users instanceof Map)||!users.size||users.size>8||
    [getFirestore,onCall,HttpsError,serverTimestamp,now,readActivationMode,wrapStore].some(v=>typeof v!=='function'))return deny();
  const savedUsers=new Map();
  for(const [uid,row]of users){
    if(typeof uid!=='string'||/[\r\n]/.test(uid)||!/^[A-Za-z0-9_:-]{1,128}$/.test(uid)||row?.uid!==uid||typeof row.email!=='string'||!row.email.endsWith('@example.invalid'))return deny();
    savedUsers.set(uid,structuredClone(row));
  }
  // Explicit synthetic Auth, NOT real getAuth/provider/token qualification.
  const auth=Object.freeze({app,async getUser(uid){if(!savedUsers.has(uid))return deny();return structuredClone(savedUsers.get(uid));}});
  const factory=loadPayrollReviewRuntimeQualificationSource(bundle);
  const routes=factory({app,getFirestore:supplied=>{
    if(supplied!==app)return deny();const native=getFirestore(app);
    if(native?.projectId!==PROJECT)return deny();const capture=wrapStore(native);
    if(typeof capture?.doc!=='function'||typeof capture.runTransaction!=='function')return deny();
    // Preserve observed native project identity. Never label a demo store as
    // Staging to evade the production candidate's exact project guard.
    return Object.freeze({projectId:native.projectId,doc:capture.doc.bind(capture),runTransaction:capture.runTransaction.bind(capture)});
  },getAuth:supplied=>{if(supplied!==app)return deny();return auth;},onCall,HttpsError,now,readActivationMode,serverTimestamp,
    serviceAccount:'pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com'});
  return Object.freeze({scope,routes,replaceSyntheticUser(uid,row){
    if(!savedUsers.has(uid)||row?.uid!==uid||row.email!==savedUsers.get(uid).email)return deny();savedUsers.set(uid,structuredClone(row));
  }});
}
