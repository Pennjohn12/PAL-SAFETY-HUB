'use strict';
const {createSensitivePayrollReviewCallableCandidate}=require('./sensitive-payroll-review-callable-candidate');
const PROJECT='pal-safety-hub-staging';
const deny=()=>{throw Object.assign(Error('Protected payroll is unavailable.'),{code:'permission-denied'});};
// INACTIVE composition ONLY. A future approved entry supplies its existing
// Admin app and real SDK functions. No import/init/default app/credential/env
// discovery, export registration in an active entry, or permission changes.
function createSensitivePayrollReviewRuntimeCandidate(options){
  const keys=['app','getFirestore','getAuth','onCall','HttpsError','now','readActivationMode','serverTimestamp','serviceAccount'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return deny();
  const v=Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(options,key);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return[key,d.value];}));
  if(!v.app||['getFirestore','getAuth','onCall','HttpsError','now','readActivationMode','serverTimestamp'].some(k=>typeof v[k]!=='function'))return deny();
  const project=()=>{if(v.app.options?.projectId!==PROJECT)return deny();return PROJECT;};
  const gate=()=>{project();if(v.readActivationMode()!=='enabled')return deny();project();};
  project();
  // Resolve only after the callable's enabled/auth envelope gates. Recheck
  // provider identity and project on every operation, not just construction.
  function store(){
    gate();const db=v.getFirestore(v.app);gate();
    if(!db||db.projectId!==PROJECT||typeof db.doc!=='function'||typeof db.runTransaction!=='function')return deny();
    gate();return db;
  }
  function users(){
    gate();const auth=v.getAuth(v.app);gate();
    if(!auth||auth.app!==v.app||typeof auth.getUser!=='function')return deny();
    gate();return auth;
  }
  const db=Object.freeze({doc(path){const result=store().doc(path);gate();return result;},async runTransaction(callback,limits){
    const result=await store().runTransaction(callback,limits);gate();return result;
  }});
  const authApi=Object.freeze({async getUser(uid){const result=await users().getUser(uid);gate();return result;}});
  return createSensitivePayrollReviewCallableCandidate({onCall:v.onCall,HttpsError:v.HttpsError,db,authApi,now:v.now,
    readActivationMode:v.readActivationMode,readProjectId:project,serviceAccount:v.serviceAccount,
    serverTimestamp:()=>{gate();return v.serverTimestamp();}});
}
module.exports={createSensitivePayrollReviewRuntimeCandidate};
