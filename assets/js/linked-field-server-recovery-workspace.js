import {createLinkedFieldServerPendingStorage} from './linked-field-server-pending-storage.js';
import {createLinkedFieldSubmissionAuthBoundary} from './linked-field-submission-auth-boundary.js';
// INACTIVE composition using existing Auth and submission controls. Explicit
// selection/list/open/begin/confirm ONLY; no local private payload persistence,
// automatic resend/history, legacy queue adoption, page hook or activation.
export function createLinkedFieldServerRecoveryWorkspace(options){
  const fail=()=>{throw Error('FIELD_SERVER_RECOVERY_UNAVAILABLE');};
  let v;
  try{
    const keys=['auth','onAuthStateChanged','pendingCallables','submissionCallables','readActivationMode'];
    if(!options||![Object.prototype,null].includes(Object.getPrototypeOf(options))||Reflect.ownKeys(options).length!==keys.length)return fail();
    v=Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(options,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
  }catch{return fail();}
  const {auth,onAuthStateChanged,pendingCallables,submissionCallables,readActivationMode}=v;
  const store=createLinkedFieldServerPendingStorage({auth,onAuthStateChanged,callables:pendingCallables,readActivationMode});
  let recovery;
  try{recovery=createLinkedFieldSubmissionAuthBoundary({auth,onAuthStateChanged,callables:submissionCallables,
    readActivationMode,readPending:store.readPending,createPending:store.createPending});}catch{store.close();throw Error('FIELD_SERVER_RECOVERY_UNAVAILABLE');}
  let closed=false,closeResult=true;
  function close(){if(closed)return closeResult;closed=true;const a=recovery.close(),b=store.close();closeResult=a&&b;return closeResult;}
  return Object.freeze({
    selectInspection(value){
      if(closed)return false;recovery.selectProject(null);store.selectInspection(null);
      if(value===null)return true;
      try{
        if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==2)throw Error();
        const selected=Object.freeze(Object.fromEntries(['projectId','formType'].map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))throw Error();return [k,d.value];})));
        if(!store.selectInspection(selected)||!recovery.selectProject(selected.projectId)){store.selectInspection(null);recovery.selectProject(null);return false;}return true;
      }
      catch{store.selectInspection(null);recovery.selectProject(null);return false;}
    },
    begin:body=>recovery.begin(body),confirm:body=>recovery.confirm(body),
    list:after=>store.list(after),open:id=>store.open(id),
    activationChanged:close,close
  });
}
