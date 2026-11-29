// Inactive explicit read of one completed revision, not a history catalogue.
// Uses the existing completion locator; never creates keys, writes or signs.
export const PAL_DAILY_SAFETY_COMPLETED_OWN_VIEW_MODE='disabled';
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const REV=/^r_[a-f0-9]{64}(?![\s\S])/,HEX=/^[a-f0-9]{64}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const owners=new WeakMap(),fail=()=>{throw Error('DAILY_COMPLETED_OWN_VIEW_UNAVAILABLE');};
const state=status=>Object.freeze({status});
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return fail();
  return Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];})));}
function scalar(v,re){if(typeof v!=='string'||!re.test(v))return fail();return v;}
function documentCopy(v,depth=0,budget={nodes:0,chars:0}){
  if(depth>12||++budget.nodes>10000)return fail();
  if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return v;
  if(typeof v==='string'){budget.chars+=v.length;if(v.length>400000||budget.chars>400000)return fail();return v;}
  if(Array.isArray(v)){if(Object.getPrototypeOf(v)!==Array.prototype||v.length>500||Reflect.ownKeys(v).length!==v.length+1)return fail();
    return Object.freeze(Array.from({length:v.length},(_,i)=>{const d=Object.getOwnPropertyDescriptor(v,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return documentCopy(d.value,depth+1,budget);}));}
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return fail();const keys=Reflect.ownKeys(v);
  if(keys.length>100||keys.some(k=>typeof k!=='string'))return fail();
  return Object.freeze(Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();
    // The server returns the unsigned content projection, not captured proof.
    if(['signature','supervisor_signature','supervisor_date'].includes(k)&&d.value!=='')return fail();
    return [k,documentCopy(d.value,depth+1,budget)];})));
}
export function createDailySafetyCompletedOwnView(options){
  const v=exact(options,['app','auth','onAuthStateChanged','getFunctions','httpsCallable','readActivationMode','recoveryStore','view']);
  const view=exact(v.view,['clear','render']);
  const read=Object.getOwnPropertyDescriptor(v.recoveryStore??{},'read');
  if(!read?.enumerable||!Object.hasOwn(read,'value')||typeof read.value!=='function'||!v.auth||
    [v.onAuthStateChanged,v.getFunctions,v.httpsCallable,v.readActivationMode,view.clear,view.render].some(f=>typeof f!=='function')||owners.has(v.view))return fail();
  const owner={};owners.set(v.view,owner);let closed=false,closeResult=false,initializing=true,blocked=false,epoch=0,actor=null,selection=null,busy=null,stop=null;
  const owned=()=>owners.get(v.view)===owner;
  function active(){if(closed||!owned())return false;const mode=v.readActivationMode();return !closed&&owned()&&mode==='enabled'&&v.app?.options?.projectId==='pal-safety-hub-staging';}
  function clear(){const token=++epoch;selection=null;busy=null;try{blocked=view.clear(()=>owned()&&!closed&&epoch===token)!==true;}catch{blocked=true;}return !blocked;}
  function close(){if(closed)return !initializing&&closeResult;closed=true;++epoch;actor=null;selection=null;busy=null;let ok=owned();
    try{if(view.clear(()=>owned())!==true)ok=false;}catch{ok=false;}
    try{if(stop&&stop()===false)ok=false;}catch{ok=false;}stop=null;closeResult=ok;
    if(ok&&!initializing&&owned())owners.delete(v.view);return !initializing&&ok;
  }
  function context(){const e=epoch,a=actor,s=selection;if(blocked||a===null||!s||!active()||v.auth.currentUser?.uid!==a||epoch!==e||actor!==a||selection!==s)return fail();return {epoch:e,actor:a,selection:s};}
  const fresh=c=>{try{const n=context();return n.epoch===c.epoch&&n.actor===c.actor&&n.selection===c.selection;}catch{return false;}};
  function selectRevision(value){const a=actor;if(!clear()||!active())return false;if(value===null)return true;
    try{const s=exact(value,['projectId','revisionId','expectedRevisionFingerprint','slotId']);scalar(s.projectId,ID);scalar(s.revisionId,REV);scalar(s.expectedRevisionFingerprint,HEX);
      if(s.slotId!=='supervisor'||a===null||actor!==a||v.auth.currentUser?.uid!==a)return false;selection=s;context();return true;
    }catch{selection=null;return false;}
  }
  async function open(){let c,ticket;
    try{if(busy)return state('busy');c=context();ticket={};busy=ticket;
      if(view.clear(()=>fresh(c))!==true){if(fresh(c))blocked=true;return state('denied');}if(!fresh(c))return state('ignored');
      const scope=Object.freeze({actorUid:c.actor,projectId:c.selection.projectId,revisionId:c.selection.revisionId,expectedRevisionFingerprint:c.selection.expectedRevisionFingerprint});
      const saved=read.value.call(v.recoveryStore,scope,'completion');if(!fresh(c))return state('ignored');if(saved===null)return state('needs-completion-confirmation');
      const d=exact(saved,['schemaVersion','kind','actorUid','projectId','revisionId','expectedRevisionFingerprint','correlationId','idempotencyKey']);
      if(d.schemaVersion!=='daily-safety-signoff-pending-v1'||d.kind!=='completion'||Object.keys(scope).some(k=>d[k]!==scope[k]))return fail();scalar(d.correlationId,KEY);scalar(d.idempotencyKey,KEY);
      const body=Object.freeze({...c.selection,correlationId:d.correlationId,idempotencyKey:d.idempotencyKey});
      if(!fresh(c))return state('ignored');const functions=v.getFunctions(v.app,'us-central1');if(!fresh(c))return state('ignored');
      const callable=v.httpsCallable(functions,'getMyCompletedDailySafetyRevisionV1');if(typeof callable!=='function'||!fresh(c))return fail();
      const response=await callable(body);if(!fresh(c))return state('ignored');
      const value=exact(exact(response,['data']).data,['status','projectId','revisionId','revisionFingerprint','slotId','formKey','documentData','completion']);
      const receipt=exact(value.completion,['status','completionId','revisionId','correlationId']);scalar(receipt.completionId,HEX);
      if(value.status!=='completed-own-revision'||value.projectId!==scope.projectId||value.revisionId!==scope.revisionId||value.revisionFingerprint!==scope.expectedRevisionFingerprint||value.slotId!=='supervisor'||
        !['daily-safety-meeting','ai-daily-safety'].includes(value.formKey)||receipt.status!=='revision-completed'||receipt.revisionId!==scope.revisionId||receipt.correlationId!==d.correlationId)return fail();
      if(!value.documentData||![Object.prototype,null].includes(Object.getPrototypeOf(value.documentData)))return fail();
      const documentData=documentCopy(value.documentData);if(new TextEncoder().encode(JSON.stringify(documentData)).length>400000)return fail();
      const projection=Object.freeze({...value,documentData,completion:receipt});if(!fresh(c))return state('ignored');
      if(view.render(projection,()=>fresh(c))!==true){if(fresh(c))blocked=true;return state('denied');}return fresh(c)?projection:state('ignored');
    }catch{return state(c&&!fresh(c)?'ignored':'denied');}finally{if(busy===ticket)busy=null;}
  }
  try{if(!active())return fail();const unsubscribe=v.onAuthStateChanged(v.auth,user=>{if(closed||!owned())return;actor=null;const ok=clear(),e=epoch;
      try{const a=scalar(user?.uid,UID);if(ok&&active()&&v.auth.currentUser?.uid===a&&epoch===e)actor=a;}catch{}
    },()=>{if(!closed){actor=null;clear();}});
    if(typeof unsubscribe!=='function')return fail();if(closed){try{if(unsubscribe()===false)closeResult=false;}catch{closeResult=false;}return fail();}stop=unsubscribe;
  }catch{close();throw Error('DAILY_COMPLETED_OWN_VIEW_UNAVAILABLE');}
  finally{initializing=false;if(closed&&closeResult&&owned())owners.delete(v.view);}
  return Object.freeze({selectRevision,open,close,activationChanged:close});
}
