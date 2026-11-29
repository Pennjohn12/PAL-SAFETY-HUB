import {createDailySafetyCompletionSdkPorts} from './daily-safety-completion-sdk-ports.js';

// Inactive browser connection to the actual V2 signature/completion contract.
// No automatic submit/finalize/retry, durable private storage, legacy overwrite,
// actor/role/MFA authority or fresh key generation. Server reauthorizes every call.
// The host must selectRevision before every project/revision switch and close on
// EVERY activation transition. An optional descriptor store supports explicit
// reload confirmation without retaining signatures. It never authorizes resend.
export const PAL_DAILY_SAFETY_SIGNOFF_MODE='disabled';
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const REV=/^r_[a-f0-9]{64}(?![\s\S])/,HEX=/^[a-f0-9]{64}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const fail=()=>{throw Error('DAILY_SIGNOFF_UNAVAILABLE');};
const state=status=>Object.freeze({status});
const owners=new WeakMap();
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  return Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];})));
}
function scalar(value,re){if(typeof value!=='string'||!re.test(value))return fail();return value;}
function uid(user){return user===null?null:scalar(user?.uid,UID);}
function copyDocument(value,depth=0,budget={nodes:0,chars:0}){
  if(depth>12||++budget.nodes>10000)return fail();
  if(value===null||typeof value==='boolean'||Number.isSafeInteger(value))return value;
  if(typeof value==='string'){budget.chars+=value.length;if(value.length>400000||budget.chars>800000)return fail();return value;}
  if(Array.isArray(value)){
    if(Object.getPrototypeOf(value)!==Array.prototype||value.length>500||Reflect.ownKeys(value).length!==value.length+1)return fail();
    return Object.freeze(Array.from({length:value.length},(_,i)=>{const d=Object.getOwnPropertyDescriptor(value,String(i));
      if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return copyDocument(d.value,depth+1,budget);}));
  }
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value)))return fail();const keys=Reflect.ownKeys(value);
  if(keys.length>100||keys.some(k=>typeof k!=='string'))return fail();
  return Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,copyDocument(d.value,depth+1,budget)];})));
}
function receipt(kind,value,request){
  const payload=exact(value,['data']).data;
  const held=kind==='signature'?'held-unresolved-signer':'held-incomplete-signoff';
  if(payload&&Object.getOwnPropertyDescriptor(payload,'status')?.value===held){exact(payload,['status']);return state(held);}
  const keys=kind==='signature'?['status','signatureId','revisionId','slotId','correlationId']:['status','completionId','revisionId','correlationId'];
  const r=exact(payload,keys);
  if(r.status!==(kind==='signature'?'signature-recorded-awaiting-completion':'revision-completed')||
    r.revisionId!==request.revisionId||r.correlationId!==request.correlationId||
    kind==='signature'&&r.slotId!==request.slotId)return fail();
  scalar(kind==='signature'?r.signatureId:r.completionId,HEX);return r;
}
export function createDailySafetySignoffWorkspace(options){
  const hasRecovery=options&&Object.hasOwn(options,'recoveryStore');
  const v=exact(options,['app','auth','onAuthStateChanged','getFunctions','httpsCallable','readActivationMode','view',...(hasRecovery?['recoveryStore']:[])]);
  const recovery=hasRecovery?exact(v.recoveryStore,['read','reserve']):null;
  if(recovery&&[recovery.read,recovery.reserve].some(f=>typeof f!=='function'))return fail();
  const view=exact(v.view,['clear','render']);
  if(!v.auth||typeof v.auth!=='object'||[v.onAuthStateChanged,v.readActivationMode,view.clear,view.render].some(f=>typeof f!=='function')||
    owners.has(v.view)||v.readActivationMode()!=='enabled')return fail();
  const owner={};owners.set(v.view,owner);
  let ports,closed=false,closeResult=false,blocked=false,epoch=0,actor=null,selection=null,unsubscribe=null,busy=null;
  let pending={signature:null,completion:null},opened=null;const used=new Set(),locators=new Map();
  const owned=()=>owners.get(v.view)===owner;
  function invalidate(){
    const token=++epoch;selection=null;pending={signature:null,completion:null};opened=null;busy=null;
    try{const ok=view.clear(()=>owned()&&!closed&&token===epoch)===true;
      if(token!==epoch||closed||!owned())return false;blocked=!ok;return ok;
    }catch{if(token===epoch)blocked=true;return false;}
  }
  function close(){
    if(closed)return closeResult;closed=true;++epoch;actor=null;selection=null;pending={signature:null,completion:null};opened=null;busy=null;locators.clear();
    let cleared=false,stopped=true;
    try{if(owned())cleared=view.clear(()=>owned())===true;}catch{}
    const stop=unsubscribe;unsubscribe=null;try{stop?.();}catch{stopped=false;}
    closeResult=cleared&&stopped&&owned();if(closeResult)owners.delete(v.view);return closeResult;
  }
  function context(){
    const token=epoch,a=actor,s=selection;
    if(closed||blocked||!owned()||a===null||s===null)return fail();
    if(v.readActivationMode()!=='enabled'||v.app?.options?.projectId!=='pal-safety-hub-staging'||uid(v.auth.currentUser)!==a||
      v.readActivationMode()!=='enabled'||uid(v.auth.currentUser)!==a||token!==epoch||closed||s!==selection||a!==actor)return fail();
    return Object.freeze({epoch:token,actor:a,selection:s});
  }
  const fresh=c=>{try{const now=context();return now.epoch===c.epoch&&now.actor===c.actor&&now.selection===c.selection;}catch{return false;}};
  const recoveryContext=c=>Object.freeze({actorUid:c.actor,...c.selection});
  const locatorKey=(kind,c)=>JSON.stringify([c.actor,kind,c.selection.projectId,c.selection.revisionId,c.selection.expectedRevisionFingerprint]);
  function stored(kind,c){
    if(!recovery)return locators.get(locatorKey(kind,c))??null;
    const descriptor=recovery.read(recoveryContext(c),kind);
    if(!fresh(c))return fail();
    if(descriptor===null)return null;
    const r=exact(descriptor,['schemaVersion','kind','actorUid','projectId','revisionId','expectedRevisionFingerprint',
      'correlationId','idempotencyKey',...(kind==='signature'?['slotId']:[])]);
    if(r.schemaVersion!=='daily-safety-signoff-pending-v1'||r.kind!==kind||r.actorUid!==c.actor||
      r.projectId!==c.selection.projectId||r.revisionId!==c.selection.revisionId||
      r.expectedRevisionFingerprint!==c.selection.expectedRevisionFingerprint)return fail();
    scalar(r.correlationId,KEY);scalar(r.idempotencyKey,KEY);
    if(kind==='signature')scalar(r.slotId,/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/);
    const {schemaVersion,kind:ignoredKind,actorUid,...body}=r;return Object.freeze(body);
  }
  function recoveryState(){const c=context(),signature=stored('signature',c);return Object.freeze({signature:signature!==null,
    signatureSlotId:signature?.slotId??null,completion:stored('completion',c)!==null});}
  function changed(user){
    if(closed||!owned())return;actor=null;const ok=invalidate(),token=epoch;
    try{const a=uid(user);if(ok&&a!==null&&v.readActivationMode()==='enabled'&&uid(v.auth.currentUser)===a&&token===epoch&&!closed)actor=a;}catch{}
  }
  try{
    ports=createDailySafetyCompletionSdkPorts({app:v.app,getFunctions:v.getFunctions,httpsCallable:v.httpsCallable,readActivationMode:v.readActivationMode});
    invalidate();const stop=v.onAuthStateChanged(v.auth,changed,()=>changed(null));
    if(typeof stop!=='function')return fail();if(closed){stop();return fail();}unsubscribe=stop;
  }catch{close();return fail();}
  function selectRevision(value){
    if(closed||!owned())return false;const oldActor=actor,ok=invalidate(),token=epoch;
    if(!ok)return false;if(value===null)return true;
    try{
      const s=exact(value,['projectId','revisionId','expectedRevisionFingerprint']);scalar(s.projectId,ID);scalar(s.revisionId,REV);scalar(s.expectedRevisionFingerprint,HEX);
      if(oldActor===null||v.readActivationMode()!=='enabled'||uid(v.auth.currentUser)!==oldActor||token!==epoch||closed)return false;
      selection=s;context();return true;
    }catch{if(token===epoch)selection=null;return false;}
  }
  function request(kind,input,c){
    const keys=kind==='signature'?['slotId','signature','confirmed','correlationId','idempotencyKey']:['correlationId','idempotencyKey'];
    const r=exact(input,keys);scalar(r.correlationId,KEY);scalar(r.idempotencyKey,KEY);
    if(kind==='signature'){
      scalar(r.slotId,/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/);
      if(typeof r.signature!=='string'||r.signature.length>200000||!r.signature.trim()||r.confirmed!==true)return fail();
    }
    return Object.freeze({...c.selection,...r});
  }
  async function openSignoff(input){
    let c=null,ticket=null;
    try{
      if(busy!==null)return state('busy');ticket={};busy=ticket;c=context();opened=null;
      const {slotId}=exact(input,['slotId']);scalar(slotId,/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/);
      if(view.clear(()=>fresh(c))!==true){if(fresh(c))blocked=true;return state('denied');}
      if(!fresh(c))return state('ignored');
      const response=await ports.getMyDailySafetySignoffV1({projectId:c.selection.projectId,revisionId:c.selection.revisionId,slotId});
      if(!fresh(c))return state('ignored');const data=exact(response,['data']).data;
      if(data&&Object.getOwnPropertyDescriptor(data,'status')?.value==='held-unresolved-signer'){
        exact(data,['status']);if(!fresh(c))return state('ignored');
        if(view.render(state('held-unresolved-signer'),()=>fresh(c))!==true){if(fresh(c))blocked=true;return state('denied');}
        return fresh(c)?state('held-unresolved-signer'):state('ignored');
      }
      const r=exact(data,['status','projectId','revisionId','slotId','revisionFingerprint','formKey','documentData']);
      if(r.status!=='ready-for-signoff'||r.projectId!==c.selection.projectId||r.revisionId!==c.selection.revisionId||r.slotId!==slotId||
        r.revisionFingerprint!==c.selection.expectedRevisionFingerprint||!['daily-safety-meeting','ai-daily-safety'].includes(r.formKey))return fail();
      const projection=Object.freeze({...r,documentData:copyDocument(r.documentData)});if(!fresh(c))return state('ignored');
      if(view.render(projection,()=>fresh(c))!==true){if(fresh(c))blocked=true;return state('denied');}
      if(!fresh(c))return state('ignored');opened=Object.freeze({slotId,revisionFingerprint:r.revisionFingerprint});return projection;
    }catch{return state(c&&!fresh(c)?'ignored':'denied');}
    finally{if(busy===ticket)busy=null;}
  }
  async function invoke(kind,input,confirm){
    let c=null,ticket=null,dispatched=false;
    try{
      if(busy!==null)return state('busy');ticket={};busy=ticket;c=context();
      const inMemory=pending[kind],saved=inMemory?null:stored(kind,c),prior=inMemory??saved;
      if(confirm&&!prior)return state('needs-original-request');
      if(!confirm&&prior)return state('needs-verification');
      const body=confirm?prior:request(kind,input,c);
      if(!fresh(c))return state('ignored');
      if(kind==='signature'&&!confirm&&(!opened||opened.slotId!==body.slotId||opened.revisionFingerprint!==body.expectedRevisionFingerprint))return state('needs-signoff-view');
      const key=JSON.stringify([c.actor,kind,body.projectId,body.revisionId,body.idempotencyKey]);
      if(!confirm&&(used.has(key)||used.size>=128))return state('needs-verification');
      // Clear old display before dispatch; a failed or reentrant clear cannot
      // adopt an actor, erase successor results or permit a write.
      if(view.clear(()=>fresh(c))!==true){if(fresh(c))blocked=true;return state('denied');}
      if(!fresh(c))return state('ignored');
      if(!confirm){
        // Durable intent is saved before dispatch, never after an uncertain
        // acknowledgement. Failed write/readback means no server request.
        if(recovery){recovery.reserve(recoveryContext(c),kind,body);if(!fresh(c))return state('ignored');}
        // Selection/Auth changes erase captured proof, not uncertainty. Keep
        // only a bounded non-secret locator for explicit read-only recovery in
        // this workspace. Reload/recreation still requires the recovery store.
        if(!recovery){const {signature,confirmed,...locator}=body;
          locators.set(locatorKey(kind,c),Object.freeze(locator));}
        used.add(key);pending[kind]=body;
      }
      const resumed=confirm&&!inMemory&&saved!==null;
      const name=resumed?(kind==='signature'?'recoverMyDailySafetySignatureV1':'recoverMyDailySafetyCompletionV1'):
        kind==='signature'?(confirm?'reconcileDailySafetyRevisionSignatureV2':'signDailySafetyRevisionV2'):
        (confirm?'reconcileDailySafetyRevisionCompletionV1':'finalizeDailySafetyRevisionV1');
      let call=ports[name];
      if(resumed){
        // Bind only this fixed read-only route on explicit confirmation. No
        // discovery, storage-derived callable name, SDK import or new app.
        const functions=v.getFunctions(v.app,'us-central1');if(!fresh(c))return state('ignored');
        call=v.httpsCallable(functions,name);if(typeof call!=='function')return fail();
      }
      if(!fresh(c))return state('ignored');
      dispatched=true;const response=await call(body);
      if(!fresh(c))return state('ignored');
      const value=receipt(kind,response,body);if(!fresh(c))return state('ignored');
      if(view.render(value,()=>fresh(c))!==true){if(fresh(c))blocked=true;return state('needs-verification');}
      if(!fresh(c))return state('ignored');
      // Preserve exact request for explicit read-only confirmation only. Never
      // auto-finalize after a signature, nor erase uncertainty after held status.
      return value;
    }catch{
      if(c&&!fresh(c))return state('ignored');
      return state(dispatched?'needs-verification':'denied');
    }finally{if(busy===ticket)busy=null;}
  }
  return Object.freeze({selectRevision,openSignoff,sign:input=>invoke('signature',input,false),confirmSignature:()=>invoke('signature',null,true),
    finalize:input=>invoke('completion',input,false),confirmCompletion:()=>invoke('completion',null,true),recoveryState,activationChanged:close,close});
}
