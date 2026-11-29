import {normalizeLinkedFieldPendingEntry} from './linked-field-submission-recovery.js';
// INACTIVE server-backed ports. Payloads exist only in current-call memory,
// not browser durable storage. Existing Auth instance/observer supplied by page.
// No automatic RPC, activation, success receipt, resend, TTL or delete.
const ROUTES=['prepareLinkedFieldPendingV1','getLinkedFieldPendingV1','listLinkedFieldPendingV1'];
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/,ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,PENDING=/^p_[0-9a-f]{64}(?![\s\S])/;
const FORMS=new Set(['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']);
const fail=()=>{throw Error('FIELD_PENDING_STORAGE_UNAVAILABLE');};
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return fail();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
}
function uid(user){if(user===null)return null;const id=user?.uid;if(typeof id!=='string'||!UID.test(id))return fail();return id;}
async function pendingId(actor,key){
  if(typeof key!=='string'||!/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/.test(key))return fail();
  const digest=await globalThis.crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['linked-field-pending-v1','operation',actor,key])));
  return 'p_'+Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
}
export function createLinkedFieldServerPendingStorage(options){
  try{
  const v=exact(options,['auth','onAuthStateChanged','callables','readActivationMode']),ports=exact(v.callables,ROUTES);
  if(!v.auth||typeof v.auth!=='object'||[v.onAuthStateChanged,v.readActivationMode,...Object.values(ports)].some(f=>typeof f!=='function'))return fail();
  if(v.readActivationMode()!=='enabled')return fail();
  let actor=null,selected=null,epoch=0,closed=false,unsubscribe,closedResult=true;
  const invalidate=()=>{epoch++;selected=null;};
  function context(){
    const token=epoch,expected=actor,s=selected;
    if(closed||expected===null||s===null)return fail();
    try{
      if(v.readActivationMode()!=='enabled'||uid(v.auth.currentUser)!==expected||v.readActivationMode()!=='enabled'||
        uid(v.auth.currentUser)!==expected||token!==epoch||closed||s!==selected)return fail();
      return Object.freeze({actorUid:expected,projectId:s.projectId,formType:s.formType,epoch:token});
    }catch{if(token===epoch)invalidate();return fail();}
  }
  const fresh=start=>{const now=context();if(now.epoch!==start.epoch||now.actorUid!==start.actorUid||now.projectId!==start.projectId||now.formType!==start.formType)return fail();};
  async function invoke(name,start,body){fresh(start);try{const reply=await ports[name](body);fresh(start);return exact(reply,['data']).data;}catch{return fail();}}
  function decode(value,start){
    const entry=normalizeLinkedFieldPendingEntry(value);
    if(entry.actorUid!==start.actorUid||entry.request.projectId!==start.projectId||entry.request.formType!==start.formType)return fail();return entry;
  }
  async function openAt(id,start){
    if(typeof id!=='string'||!PENDING.test(id))return fail();
    const reply=exact(await invoke('getLinkedFieldPendingV1',start,{projectId:start.projectId,formType:start.formType,pendingId:id}),['pending']);
    fresh(start); // Reply descriptor/prototype callbacks can retire this selection, even for authorized absence.
    if(reply.pending===null)return null;const entry=decode(reply.pending,start);
    const expected=await pendingId(start.actorUid,entry.request.idempotencyKey);fresh(start);if(expected!==id)return fail();return entry;
  }
  try{
    unsubscribe=v.onAuthStateChanged(v.auth,user=>{
      if(closed)return;invalidate();actor=null;const token=epoch;
      try{const next=uid(user);if(v.readActivationMode()==='enabled'&&next!==null&&next===uid(v.auth.currentUser)&&token===epoch&&!closed)actor=next;}catch{}
    },()=>{if(!closed){invalidate();actor=null;}});
    if(typeof unsubscribe!=='function')return fail();
  }catch{closed=true;invalidate();return fail();}
  return Object.freeze({
    selectInspection(value){
      if(closed)return false;invalidate();const token=epoch;
      if(value===null)return true;
      try{const s=exact(value,['projectId','formType']);if(typeof s.projectId!=='string'||!ID.test(s.projectId)||!FORMS.has(s.formType)||actor===null||v.readActivationMode()!=='enabled'||uid(v.auth.currentUser)!==actor||token!==epoch)return false;selected=Object.freeze(s);context();return true;}catch{return false;}
    },
    readPending:async value=>{
      try{const s=context(),k=exact(value,['actorUid','projectId','idempotencyKey']);if(k.actorUid!==s.actorUid||k.projectId!==s.projectId)return fail();
        const id=await pendingId(s.actorUid,k.idempotencyKey);fresh(s);return await openAt(id,s);
      }catch{return fail();}
    },
    createPending:async value=>{
      try{const s=context(),entry=decode(value,s),reply=exact(await invoke('prepareLinkedFieldPendingV1',s,entry.request),['status']);
        if(!['pending-created','already-pending'].includes(reply.status))return fail();fresh(s);return reply.status==='pending-created';
      }catch{return fail();}
    },
    open:async id=>{try{return await openAt(id,context());}catch{return fail();}},
    list:async(after=null)=>{
      try{
        const s=context();if(after!==null&&(typeof after!=='string'||!PENDING.test(after)))return fail();
        const page=exact(await invoke('listLinkedFieldPendingV1',s,{projectId:s.projectId,formType:s.formType,after}),['items','nextAfter']);
        if(!Array.isArray(page.items)||Object.getPrototypeOf(page.items)!==Array.prototype||page.items.length>20||Reflect.ownKeys(page.items).length!==page.items.length+1)return fail();
        let last=after;const items=Array.from({length:page.items.length},(_,i)=>{
          const d=Object.getOwnPropertyDescriptor(page.items,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();
          const r=exact(d.value,['pendingId','formType','createdAt']),t=exact(r.createdAt,['seconds','nanoseconds']);
          if(typeof r.pendingId!=='string'||!PENDING.test(r.pendingId)||(last!==null&&r.pendingId<=last)||r.formType!==s.formType||
            !Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return fail();
          last=r.pendingId;return Object.freeze({...r,createdAt:Object.freeze(t)});
        });
        if(page.nextAfter!==(items.length===20?last:null))return fail();fresh(s);return Object.freeze({items:Object.freeze(items),nextAfter:page.nextAfter});
      }catch{return fail();}
    },
    close(){if(closed)return closedResult;closed=true;invalidate();actor=null;try{unsubscribe();}catch{closedResult=false;}return closedResult;}
  });
  }catch{return fail();}
}
