'use strict';
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {createLinkedFieldTimestampProviders}=require('./linked-field-submission-production-binding');
const {createLinkedFieldPendingTransaction}=require('./linked-field-pending-transaction');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const {safeCallableError}=require('../functions-employee-link/callable-error');
const fail=()=>{throw Error('LINKED_FIELD_PENDING_CONFIGURATION_DENIED');};
function createLinkedFieldPendingSession(options){
  const keys=['db','authApi','Timestamp','FieldValue','now','readActivationMode'];
  if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
  const v=Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];})));
  if(typeof v.authApi?.getUser!=='function'||typeof v.now!=='function'||typeof v.readActivationMode!=='function')return fail();
  async function execute(method,request){
    try{
      const a=Object.getOwnPropertyDescriptor(request??{},'auth');
      if(!a?.enumerable||!Object.hasOwn(a,'value')||!a.value)throw Object.assign(Error(),{code:'unauthenticated'});
      requireEmployeeLinkActivation(v.readActivationMode());
      const {auth,authApi}=bindLinkedFieldSessionAuth(a.value,v.authApi,v.now);
      const d=Object.getOwnPropertyDescriptor(request,'data');if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error();
      const provider=createLinkedFieldTimestampProviders({Timestamp:v.Timestamp,FieldValue:v.FieldValue});
      // Recheck activation inside EVERY transaction attempt and after its
      // asynchronous work, before allowing a staged pending pair to commit.
      const db={doc:p=>v.db.doc(p),collection:n=>v.db.collection(n),
        runTransaction:(callback,settings)=>v.db.runTransaction(async tx=>{
          requireEmployeeLinkActivation(v.readActivationMode());
          const result=await callback(tx);requireEmployeeLinkActivation(v.readActivationMode());return result;
        },settings)};
      const service=createLinkedFieldPendingTransaction({db,authApi,...provider});
      return await service[method](d.value,auth.uid);
    }catch(error){
      let code='permission-denied';
      try{const d=error&&typeof error==='object'?Object.getOwnPropertyDescriptor(error,'code'):null;
        if(d&&Object.hasOwn(d,'value')&&['unauthenticated','failed-precondition'].includes(d.value))code=d.value;}catch{}
      const safe=safeCallableError({code});throw Object.assign(Error(safe.message),{code:safe.code});
    }
  }
  return Object.freeze({prepare:r=>execute('prepare',r),get:r=>execute('get',r),list:r=>execute('list',r)});
}
module.exports={createLinkedFieldPendingSession};
