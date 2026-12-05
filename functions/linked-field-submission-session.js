'use strict';
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {createLinkedFieldSubmissionProductionBinding}=require('./linked-field-submission-production-binding');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const denied=()=>{throw Error('LINKED_FIELD_SUBMISSION_SESSION_CONFIGURATION_DENIED');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return denied();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return denied();return [key,d.value];}));
}
function mapped(error){
  let code;
  try{const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
    if(d&&Object.hasOwn(d,'value')&&['unauthenticated','failed-precondition'].includes(d.value))code=d.value;
  }catch{}
  const safe=safeCallableError({code:code??'permission-denied'});
  return Object.assign(Error(safe.message),{code:safe.code});
}
// UNWIRED server-only submission boundary. Reuses the actual transaction and
// session projection; it does not copy transition/completion/receipt logic.
// Only a future cryptographically verified transport may supply request.auth.
// Intent is selected by trusted server configuration, NEVER request.data;
// no new intent field, public route, ordinary-user MFA gate or activation.
function createLinkedFieldSubmissionSession(options){
  let v;
  try{
    v=Object.freeze(exact(options,['db','authApi','Timestamp','FieldValue','now','readActivationMode','intent']));
    if(!v.db||typeof v.db!=='object'||typeof v.authApi?.getUser!=='function'||
      ['Timestamp','FieldValue','now','readActivationMode'].some(k=>typeof v[k]!=='function')||
      !['draft','final','incident-report','submitted-form'].includes(v.intent))return denied();
  }catch{return denied();}
  async function execute(request,readOnly) {
    try{
      const a=request&&typeof request==='object'?Object.getOwnPropertyDescriptor(request,'auth'):null;
      if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value)throw Object.assign(Error(),{code:'unauthenticated'});
      requireEmployeeLinkActivation(v.readActivationMode()); // Before body or backend construction.
      const {auth,authApi}=bindLinkedFieldSessionAuth(a.value,v.authApi,v.now);
      const current=async()=>{
        requireEmployeeLinkActivation(v.readActivationMode());
        await authApi.getUser(auth.uid);
        requireEmployeeLinkActivation(v.readActivationMode());
      };
      const data=Object.getOwnPropertyDescriptor(request,'data');
      if(!data?.enumerable||!Object.hasOwn(data,'value'))throw Error();
      // The existing submit route means FINAL submission, never draft save.
      // Only the server chooses the existing incident-vs-inspection policy;
      // no browser intent/complete/reviewer field becomes authority.
      let intent=v.intent;
      if(intent==='submitted-form'){
        const type=data.value&&typeof data.value==='object'?Object.getOwnPropertyDescriptor(data.value,'formType'):null;
        if(!type?.enumerable||!Object.hasOwn(type,'value'))throw Error();
        intent=type.value==='incident-report'?'incident-report':'final';
      }
      // Same transaction admission boundary as pending recovery. Activation
      // must survive EVERY retry and the callback's asynchronous work before
      // staged creates can commit, including read-only/replay responses.
      // This is a trusted local mode read, not an atomic distributed kill switch.
      const db={doc:p=>v.db.doc(p),collection:n=>v.db.collection(n),
        runTransaction:(callback,settings)=>v.db.runTransaction(async tx=>{
          requireEmployeeLinkActivation(v.readActivationMode());
          const result=await callback(tx);await current();return result;
        },settings)};
      const writer=createLinkedFieldSubmissionProductionBinding({db,authApi,Timestamp:v.Timestamp,FieldValue:v.FieldValue});
      // The bound live Auth port is read inside EVERY actual transaction retry
      // and completed replay. No preliminary allow/capability is cached here.
      const result=await (readOnly ? writer.reconcile(data.value,auth.uid,intent) : writer.submit(data.value,auth.uid,intent));
      // Settlement can outlive the previously checked session or activation.
      // A commit may already exist: keep its receipts for explicit reconciliation,
      // deny the stale response, and never resend or claim the write was undone.
      await current();return result;
    }catch(error){throw mapped(error);}
  }
  // Inactive internal service only: no callable/export/browser activation.
  // Retain trusted intent, live session checks and fixed error mapping. A client
  // receipt/claimed success cannot supply a shortcut or select write mode.
  return Object.freeze({submit:request=>execute(request,false),reconcile:request=>execute(request,true)});
}
module.exports={createLinkedFieldSubmissionSession};
