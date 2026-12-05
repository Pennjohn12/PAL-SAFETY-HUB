import {createLinkedFieldSubmissionRecovery} from './linked-field-submission-recovery.js';

// INACTIVE observed-Auth/exact-project composition; no SDK import, page hooks,
// storage choice, authority fallback or automatic submit/confirmation/refresh.
// Future selection hooks MUST selectProject before changing project. EVERY
// activation transition MUST close this instance (activationChanged) and use a
// fresh explicitly constructed instance; no silent re-enable of pending work.
// Durable/atomic persistence and real Auth/HTTP/browser acceptance remain open.
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const fail=()=>{throw Error('FIELD_SUBMISSION_AUTH_BOUNDARY_UNAVAILABLE');};
const denied=()=>Promise.resolve(Object.freeze({status:'denied'}));
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.freeze(Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];})));
}
function uid(user){
  if(user===null)return null;const value=user?.uid;
  if(typeof value!=='string'||!UID.test(value))return fail();return value;
}
export function createLinkedFieldSubmissionAuthBoundary(options){
  let v,ports;
  try{
    v=exact(options,['auth','onAuthStateChanged','callables','readPending','createPending','readActivationMode']);
    ports=exact(v.callables,['submitLinkedEmployeeFieldFormV2','reconcileLinkedEmployeeFieldSubmissionV1']);
    if(!v.auth||typeof v.auth!=='object'||[v.onAuthStateChanged,v.readPending,v.createPending,v.readActivationMode,...Object.values(ports)].some(fn=>typeof fn!=='function'))return fail();
    if(v.readActivationMode()!=='enabled')return fail();
  }catch{return fail();}
  let actorUid=null,projectId=null,epoch=0,closed=false,unsubscribe=null,closedResult=true;
  const recovery=createLinkedFieldSubmissionRecovery({getContext:context,readPending:v.readPending,createPending:v.createPending,
    submit:body=>invoke('submitLinkedEmployeeFieldFormV2',body),reconcile:body=>invoke('reconcileLinkedEmployeeFieldSubmissionV1',body)});
  function invalidate(clearActor=true){
    epoch++;projectId=null;if(clearActor)actorUid=null;recovery.reset();return epoch;
  }
  function session(){
    if(closed||actorUid===null)return fail();const token=epoch,expected=actorUid;
    try{
      if(v.readActivationMode()!=='enabled')return fail();
      const current=uid(v.auth.currentUser);
      if(v.readActivationMode()!=='enabled')return fail();
      // The activation reader may synchronously change live Auth without an
      // observer callback. Re-read AFTER that callback, before dispatch/storage.
      const live=uid(v.auth.currentUser);
      if(token!==epoch||closed||current!==expected||live!==expected)return fail();
      return current;
    }catch{if(token===epoch&&!closed)invalidate();return fail();}
  }
  function context(){
    const token=epoch,current=session();
    if(projectId===null||token!==epoch||closed)return fail();
    return Object.freeze({actorUid:current,projectId});
  }
  async function invoke(name,body){
    try{
      const token=epoch,start=context();if(body.projectId!==start.projectId||token!==epoch)return fail();
      const result=await ports[name](body);const now=context();
      if(token!==epoch||now.actorUid!==start.actorUid||now.projectId!==start.projectId)return fail();
      return result;
    }catch{return fail();}
  }
  function changed(user){
    if(closed)return;const token=invalidate();
    try{
      if(v.readActivationMode()!=='enabled')return;
      const next=uid(user),live=uid(v.auth.currentUser);
      if(v.readActivationMode()==='enabled'&&!closed&&token===epoch&&next!==null&&next===live)actorUid=next;
    }catch{} // No private Auth/provider errors escape or restore a selection.
  }
  try{
    unsubscribe=v.onAuthStateChanged(v.auth,changed,()=>{if(!closed)invalidate();});
    if(typeof unsubscribe!=='function')return fail();
  }catch{closed=true;invalidate();return fail();}
  function close(){
    if(closed)return closedResult;closed=true;invalidate();
    const stop=unsubscribe;unsubscribe=null;
    try{stop();}catch{closedResult=false;}return closedResult;
  }
  return Object.freeze({
    selectProject(value){
      if(closed)return false;const token=invalidate(false);
      if(value===null)return true;
      try{session();if(typeof value!=='string'||!ID.test(value)||token!==epoch)return false;projectId=value;return true;}
      catch{return false;}
    },
    begin:body=>closed?denied():recovery.begin(body),
    confirm:body=>closed?denied():recovery.confirm(body),
    activationChanged:close,
    close
  });
}
