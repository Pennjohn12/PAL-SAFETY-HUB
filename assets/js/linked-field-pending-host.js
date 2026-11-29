import {createLinkedFieldPendingController} from './linked-field-pending-controller.js';
import {createLinkedFieldPendingDomView} from './linked-field-pending-dom-view.js';
// INACTIVE lifecycle adapter, NOT activation or page wiring. Supply an EXISTING
// Auth and a DEDICATED server-recovery workspace constructed with reviewed
// Staging SDK ports. No SDK import/init, automatic RPC, private durable storage,
// role/email authority, submission/resend, retention or legacy conversion.
// The future host MUST call activationChanged on EVERY activation transition.
const owners=new WeakMap(),UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const fail=()=>{throw Error('FIELD_PENDING_HOST_UNAVAILABLE');};
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];})));
}
function userId(user){if(user===null)return null;const id=user?.uid;if(typeof id!=='string'||!UID.test(id))return fail();return id;}
export function createLinkedFieldPendingHost(options){
  let v;
  try{
    v=exact(options,['root','auth','onAuthStateChanged','workspace','readActivationMode']);
    if(!v.auth||typeof v.auth!=='object'||!v.workspace||typeof v.workspace!=='object'||
      typeof v.onAuthStateChanged!=='function'||typeof v.readActivationMode!=='function'||
      v.root?.nodeType!==1||owners.has(v.root)||v.readActivationMode()!=='enabled')return fail();
  }catch{return fail();}
  const owner={};owners.set(v.root,owner);
  let controller=null,unsubscribe=null,closed=false,blocked=false,revision=0,actor=null,selection=null,closeResult=false;
  const owned=()=>owners.get(v.root)===owner;
  function context(){
    const token=revision,s=selection,a=actor;
    if(closed||blocked||!owned()||a===null||s===null)return fail();
    if(v.readActivationMode()!=='enabled'||userId(v.auth.currentUser)!==a||v.readActivationMode()!=='enabled'||
      userId(v.auth.currentUser)!==a||closed||blocked||!owned()||token!==revision||s!==selection||a!==actor)return fail();
    return Object.freeze({actorUid:a,projectId:s.projectId,formType:s.formType,activation:'enabled',revision:token});
  }
  function close(){
    if(closed)return closeResult;
    closed=true;revision++;actor=null;selection=null;let cleared=false,unsubscribed=true;
    try{cleared=controller?.close()===true;}catch{}
    if(unsubscribe){const fn=unsubscribe;unsubscribe=null;try{fn();}catch{unsubscribed=false;}}
    closeResult=cleared&&unsubscribed&&owned();
    if(closeResult)owners.delete(v.root);return closeResult;
  }
  function changed(user){
    if(closed||!owned())return;
    const token=++revision;actor=null;selection=null;
    let observed=null;
    try{observed=userId(user);}catch{}
    if(token!==revision||closed)return;
    // Always retire displayed state BEFORE forwarding a new explicit selection.
    // Keep only the observed UID when clearing fails; blocked still prevents all
    // RPC until an explicit successful reset, which does not need a new Auth event.
    if(!controller.reset()&&token===revision)blocked=true;
    try{if(observed!==null&&v.readActivationMode()==='enabled'&&observed===userId(v.auth.currentUser)&&token===revision&&!closed)actor=observed;}catch{}
  }
  try{
    const view=createLinkedFieldPendingDomView(v.root);
    const wrap=method=>(display,guard,commit,failure)=>{
      const token=revision;
      const denied=()=>{if(token===revision&&owned())blocked=true;failure();};
      return view[method](display,()=>owned()&&guard(),commit,denied);
    };
    const render=wrap('render');
    controller=createLinkedFieldPendingController({workspace:v.workspace,getContext:context,render,
      clear:(guard,commit,failure)=>{
        const token=revision;return view.clear(()=>owned()&&guard(),commit,()=>{if(token===revision&&owned())blocked=true;failure();});
      }});
    if(!controller.reset())blocked=true;
    const stop=v.onAuthStateChanged(v.auth,changed,()=>changed(null));
    if(typeof stop!=='function')return fail();
    if(closed){stop();return fail();}unsubscribe=stop;
  }catch{
    if(controller)close();else if(owned())owners.delete(v.root);
    return fail();
  }
  function reset(){
    if(closed||!owned())return false;
    const token=++revision;selection=null;
    const ok=controller.reset();if(token!==revision||closed)return false;
    blocked=!ok;return ok;
  }
  function selectInspection(value){
    if(closed||blocked||!owned())return false;
    const token=++revision;selection=null;
    if(value===null)return controller.reset();
    try{
      const s=exact(value,['projectId','formType']);if(token!==revision||closed)return false;
      if(actor===null){controller.reset();return false;}
      selection=s;const ok=controller.selectInspection();
      if(token!==revision||closed)return false;
      if(!ok)selection=null;return ok;
    }catch{if(token===revision){selection=null;controller.reset();}return false;}
  }
  const action=(method,value)=>{
    if(closed||blocked||!owned())return Promise.resolve(Object.freeze({status:'ignored'}));
    return controller[method](value);
  };
  return Object.freeze({selectInspection,reset,list:()=>action('list'),next:()=>action('next'),open:id=>action('open',id),
    confirm:()=>action('confirm'),activationChanged:close,close});
}
