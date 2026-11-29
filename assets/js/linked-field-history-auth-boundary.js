import {createLinkedFieldHistoryWorkspace} from './linked-field-history-workspace.js';

// UNWIRED Firebase Auth observer boundary over the existing history workspace.
// The future page supplies its existing Auth instance/onAuthStateChanged port;
// no SDK import/init, token/email/role authority, route activation or fallback.
// openProject/closeProject MUST call selectProject before changing the page;
// activation removal MUST close this boundary. No page hooks installed here.
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const PROJECT=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const fail=()=>{throw Error('FIELD_HISTORY_AUTH_BOUNDARY_UNAVAILABLE');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(key=>{const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [key,d.value];}));
}
function uid(user){
  if(user===null)return null;
  const value=user?.uid;if(typeof value!=='string'||!UID.test(value))return fail();return value;
}
export function createLinkedFieldHistoryAuthBoundary(options){
  const v=Object.freeze(exact(options,['auth','onAuthStateChanged','callables','catalogView','recordView','readActivationMode']));
  if(!v.auth||typeof v.auth!=='object'||typeof v.onAuthStateChanged!=='function'||typeof v.readActivationMode!=='function')return fail();
  let actorUid=null,projectId=null,epoch=0,closed=false,unsubscribe=null,closedResult=true;
  const workspace=createLinkedFieldHistoryWorkspace({callables:v.callables,catalogView:v.catalogView,recordView:v.recordView,
    readActivationMode:v.readActivationMode,getContext(){
      const token=epoch,current=session();
      if(projectId===null||token!==epoch)return fail();
      return Object.freeze({actorUid:current,projectId});
    }});
  function invalidate(){
    const token=++epoch;actorUid=null;projectId=null;
    return {token,cleared:workspace.reset()};
  }
  function session(){
    if(closed||actorUid===null)return fail();const token=epoch,expected=actorUid;
    try{
      const current=uid(v.auth.currentUser);
      if(token!==epoch||closed||current!==expected)return fail();return current;
    }catch{if(token===epoch&&!closed)invalidate();return fail();}
  }
  function changed(user){
    if(closed)return;
    const state=invalidate();
    try{
      const next=uid(user),live=uid(v.auth.currentUser);
      if(state.cleared&&!closed&&state.token===epoch&&next!==null&&next===live)actorUid=next;
    }catch{} // Remain unavailable; never expose raw Auth/DOM errors.
  }
  try{
    // This is the real Firebase observer signature, exercised with local ports
    // only until the separate future browser/SDK/page acceptance gate.
    unsubscribe=v.onAuthStateChanged(v.auth,changed,()=>{if(!closed)invalidate();});
    if(typeof unsubscribe!=='function')return fail();
  }catch{closed=true;invalidate();return fail();}
  return Object.freeze({
    selectProject(value){
      if(closed)return false;
      const token=++epoch;projectId=null;
      if(!workspace.reset()||token!==epoch)return false;
      if(value===null)return true;
      try{
        session();
        if(typeof value!=='string'||!PROJECT.test(value)||token!==epoch)return false;
        projectId=value;return true;
      }catch{return false;}
    },
    list:(scope,after=null)=>closed?Promise.resolve(Object.freeze({status:'denied'})):workspace.list(scope,after),
    open:submissionId=>closed?Promise.resolve(Object.freeze({status:'denied'})):workspace.open(submissionId),
    changeReviewer:request=>closed?Promise.resolve(Object.freeze({status:'denied'})):workspace.changeReviewer(request),
    close(){
      if(closed)return closedResult;
      closed=true;const state=invalidate();closedResult=state.cleared;
      const stop=unsubscribe;unsubscribe=null;
      try{stop();}catch{closedResult=false;}
      return closedResult;
    }
  });
}
