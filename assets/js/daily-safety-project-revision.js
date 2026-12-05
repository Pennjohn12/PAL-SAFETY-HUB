// Inactive original-to-revision connection. Existing SDK ports are injected;
// server authorization, not the local list or displayed names, owns authority.
export const PAL_DAILY_SAFETY_PROJECT_REVISION_MODE='disabled';
export const DAILY_SAFETY_REVISION_CONTENT_FIELDS=Object.freeze(['project_name','date','trade','foreman','items_discussed','tasks_locations','hazard1','control1','hazard2','control2','inspection_hazards','meeting_time','speaker_print_name','supervisor_printed_name','equipment','conditions','foreman_hazard_focus','work_description','notes']);
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const HEX=/^[a-f0-9]{64}(?![\s\S])/,REV=/^r_[a-f0-9]{64}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const deny=()=>{throw Error('DAILY_PROJECT_REVISION_UNAVAILABLE');};
const result=status=>Object.freeze({status});
const sessions=new WeakMap();
function record(v){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return deny();
  return Object.fromEntries(Reflect.ownKeys(v).map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);
    if(typeof k!=='string'||!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [k,d.value];}));
}
function exact(v,keys){const r=record(v);if(Object.keys(r).length!==keys.length||keys.some(k=>!Object.hasOwn(r,k)))return deny();return r;}
function scalar(v,re){if(typeof v!=='string'||!re.test(v))return deny();return v;}
function text(v,max=16000){if(typeof v!=='string'||v.length>max)return deny();return v;}
function array(v,max,copy){
  if(!Array.isArray(v)||Object.getPrototypeOf(v)!==Array.prototype||v.length>max||Reflect.ownKeys(v).length!==v.length+1)return deny();
  return Object.freeze(Array.from({length:v.length},(_,i)=>{const d=Object.getOwnPropertyDescriptor(v,String(i));
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return copy(d.value);}));
}
function bounded(v){if(new TextEncoder().encode(JSON.stringify(v)).length>400000)return deny();return Object.freeze(v);}
function changes(value){const r=record(value),out={};if(!Object.keys(r).length)return deny();
  for(const [k,v] of Object.entries(r)){
    if(k==='languages')out[k]=array(v,12,s=>text(s,80));
    else{if(!DAILY_SAFETY_REVISION_CONTENT_FIELDS.includes(k))return deny();out[k]=text(v);}
  }return bounded(out);
}
function unsignedDocument(value){const r=record(value),out={};
  for(const [k,v] of Object.entries(r)){
    if(DAILY_SAFETY_REVISION_CONTENT_FIELDS.includes(k))out[k]=text(v);
    else if(k==='languages')out[k]=array(v,12,s=>text(s,80));
    else if(k==='ai_assisted'){if(typeof v!=='boolean')return deny();out[k]=v;}
    else if(k==='supervisor_signature'||k==='supervisor_date'){if(v!=='')return deny();out[k]='';}
    else if(k==='signIns')out[k]=array(v,150,value=>{const s=record(value),keys=Object.keys(s);
      if(keys.some(x=>!['row','printName','signature'].includes(x))||s.signature!==''||typeof s.printName!=='string')return deny();
      const row={printName:text(s.printName,300),signature:''};
      if(Object.hasOwn(s,'row')){if(!Number.isSafeInteger(s.row)||s.row<0||s.row>150)return deny();row.row=s.row;}
      return Object.freeze(row);});
    else return deny();
  }return bounded(out);
}
export function createDailySafetyProjectRevision(options){
  const hasRecovery=options&&Object.hasOwn(options,'authoringRecoveryStore');
  const v=Object.freeze(exact(options,['app','auth','onAuthStateChanged','getFunctions','httpsCallable','readActivationMode','readContext','readOperationIds','clear','renderBase','onRevision',...(hasRecovery?['authoringRecoveryStore']:[])]));
  const recovery=hasRecovery?Object.freeze(exact(v.authoringRecoveryStore,['read','reserve'])):null;
  if(recovery&&[recovery.read,recovery.reserve].some(f=>typeof f!=='function'))return deny();
  if(!v.auth||['onAuthStateChanged','getFunctions','httpsCallable','readActivationMode','readContext','readOperationIds','clear','renderBase','onRevision'].some(k=>typeof v[k]!=='function'))return deny();
  let closed=false,closeResult=false,epoch=0,actor=null,selection=null,base=null,busy=null,stop=null,blocked=false;
  // Volatile exact create requests survive panel recreation on this same Auth
  // and App, not a page reload. No signatures or authority are retained.
  if(v.readActivationMode()!=='enabled'||v.app?.options?.projectId!=='pal-safety-hub-staging')return deny();
  const owner={},priorSession=sessions.get(v.auth);
  if(priorSession&&(priorSession.owner!==null||priorSession.app!==v.app))return deny();
  const session=priorSession??{app:v.app,intents:new Map(),owner:null};session.owner=owner;sessions.set(v.auth,session);
  const intents=session.intents;
  function active(){if(closed)return false;const enabled=v.readActivationMode()==='enabled';return !closed&&enabled&&v.app?.options?.projectId==='pal-safety-hub-staging';}
  function context(){
    if(!active()||blocked||!selection||actor===null)return deny();
    const e=epoch,a=actor,s=selection,c=exact(v.readContext(),['actorUid','projectId','authGeneration','projectGeneration']);
    scalar(c.actorUid,UID);scalar(c.projectId,ID);
    if(!Number.isSafeInteger(c.authGeneration)||c.authGeneration<0||!Number.isSafeInteger(c.projectGeneration)||c.projectGeneration<0||
      c.actorUid!==a||v.auth.currentUser?.uid!==a||c.projectId!==s.projectId||c.authGeneration!==s.authGeneration||c.projectGeneration!==s.projectGeneration||
      e!==epoch||s!==selection||a!==actor||!active())return deny();
    return Object.freeze({...c,parentId:s.parentId,epoch:e});
  }
  const fresh=c=>{try{const n=context();return Object.keys(c).every(k=>n[k]===c[k]);}catch{return false;}};
  const intentKey=c=>JSON.stringify([c.actorUid,c.projectId,c.parentId]);
  const recoveryContext=c=>Object.freeze({actorUid:c.actorUid,projectId:c.projectId,parentId:c.parentId});
  function saved(c){
    if(!recovery)return null;
    const value=recovery.read(recoveryContext(c));if(!fresh(c))return deny();
    const prior=intents.get(intentKey(c)),retained=prior&&prior.preparing!==true;
    if(value===null){if(retained)return deny();return null;}
    const d=exact(value,['schemaVersion','actorUid','projectId','parentId','expectedParentFingerprint','correlationId','idempotencyKey']);
    if(d.schemaVersion!=='daily-safety-revision-pending-v1'||Object.entries(recoveryContext(c)).some(([k,v])=>d[k]!==v))return deny();
    scalar(d.expectedParentFingerprint,HEX);scalar(d.correlationId,KEY);scalar(d.idempotencyKey,KEY);
    if(retained&&['projectId','parentId','expectedParentFingerprint','correlationId','idempotencyKey'].some(k=>d[k]!==prior[k]))return deny();
    return Object.freeze(d);
  }
  function erase(){++epoch;selection=null;base=null;busy=null;const e=epoch;
    try{blocked=v.clear(()=>!closed&&epoch===e)!==true;}catch{blocked=true;}
  }
  function close(){if(closed)return closeResult;erase();closed=true;++epoch;actor=null;let ok=!blocked;
    try{if(stop&&stop()===false)ok=false;}catch{ok=false;}stop=null;closeResult=ok;
    if(ok&&session.owner===owner)session.owner=null;return closeResult;
  }
  function selectOriginal(parentId){
    erase();if(parentId===null)return !blocked&&!closed;
    try{if(!active()||blocked)return false;scalar(parentId,ID);if(/^[rs]_[a-f0-9]{64}$/.test(parentId))return false;
      const c=exact(v.readContext(),['actorUid','projectId','authGeneration','projectGeneration']);
      selection=Object.freeze({...c,parentId});saved(context());return true;
    }catch{selection=null;return false;}
  }
  function state(){try{const c=context(),persisted=saved(c),pending=intents.has(intentKey(c))||persisted!==null;return Object.freeze({status:busy?'busy':pending?'needs-verification':base?'base-ready':'selected',pending,hasBase:base!==null});}
    catch{return Object.freeze({status:'denied',pending:false,hasBase:false});}}
  async function call(name,body,c){
    if(!fresh(c))return deny();const functions=v.getFunctions(v.app,'us-central1');if(!fresh(c))return deny();
    const fn=v.httpsCallable(functions,name);if(typeof fn!=='function'||!fresh(c))return deny();
    return exact(await fn(body),['data']).data;
  }
  async function loadBase(){let c,ticket;
    try{if(busy)return result('busy');c=context();const persisted=saved(c);if(intents.has(intentKey(c))||persisted!==null)return result('needs-verification');
      ticket={};busy=ticket;base=null;if(v.clear(()=>fresh(c))!==true||!fresh(c))return result('denied');
      const r=exact(await call('getDailySafetyRevisionBaseV1',{projectId:c.projectId,parentId:c.parentId},c),['proposalOnly','requiresFreshSignoff','parentId','projectId','formKey','parentFingerprint','documentData']);
      if(!fresh(c))return result('ignored');
      if(r.proposalOnly!==true||r.requiresFreshSignoff!==true||r.parentId!==c.parentId||r.projectId!==c.projectId||!['daily-safety-meeting','ai-daily-safety'].includes(r.formKey))return deny();
      scalar(r.parentFingerprint,HEX);const b=Object.freeze({...r,documentData:unsignedDocument(r.documentData)});
      if(!fresh(c)||v.renderBase(b,()=>fresh(c))!==true||!fresh(c))return result('denied');base=b;return result('base-ready');
    }catch{return result(c&&!fresh(c)?'ignored':'denied');}finally{if(busy===ticket)busy=null;}
  }
  async function deliverRevision(r,request,c){
    r=exact(r,['status','revisionId','correlationId']);
    if(r.status!=='awaiting-fresh-signoff'||r.correlationId!==request.correlationId)return deny();scalar(r.revisionId,REV);
    if(!fresh(c))return result('ignored');
    let own;
    try{own=await call('getMyDailySafetySignoffV1',{projectId:c.projectId,revisionId:r.revisionId,slotId:'supervisor'},c);}
    catch{return result(fresh(c)?'revision-created-signoff-unavailable':'ignored');}
    if(!fresh(c))return result('ignored');
    let view;
    try{
      const ownRecord=record(own);
      if(ownRecord.status==='held-unresolved-signer'){exact(ownRecord,['status']);return result('held-unresolved-signer');}
      view=exact(ownRecord,['status','projectId','revisionId','slotId','revisionFingerprint','formKey','documentData']);
      if(view.status!=='ready-for-signoff'||view.projectId!==c.projectId||view.revisionId!==r.revisionId||view.slotId!=='supervisor'||!['daily-safety-meeting','ai-daily-safety'].includes(view.formKey))return deny();
      scalar(view.revisionFingerprint,HEX);unsignedDocument(view.documentData);
    }catch{return result(fresh(c)?'revision-created-signoff-unavailable':'ignored');}
    const selection=Object.freeze({projectId:c.projectId,revisionId:r.revisionId,expectedRevisionFingerprint:view.revisionFingerprint,slotId:'supervisor'});
    if(!fresh(c)||v.onRevision(selection,()=>fresh(c))!==true||!fresh(c))return result('denied');
    return result('awaiting-fresh-signoff');
  }
  async function invoke(value,confirm){let c,ticket,reservation,reservationKey,dispatched=false;
    try{if(busy)return result('busy');c=context();ticket={};busy=ticket;const key=intentKey(c),persisted=saved(c),prior=intents.get(key);let request;
      const resumed=confirm&&!prior&&persisted!==null;
      if(confirm){if(!prior&&!persisted)return result('needs-original-request');if(prior?.preparing===true)return result('busy');
        if(prior)request=prior;else{const {schemaVersion,actorUid,...body}=persisted;request=Object.freeze(body);}}
      else{
        if(prior||persisted!==null)return result('needs-verification');if(!base)return result('needs-base');if(intents.size>=64)return result('denied');
        const copied=changes(value),fingerprint=base.parentFingerprint;
        reservation=Object.freeze({preparing:true});reservationKey=key;intents.set(key,reservation);
        const ids=exact(await v.readOperationIds('revision'),['correlationId','idempotencyKey']);if(!fresh(c))return result('ignored');
        scalar(ids.correlationId,KEY);scalar(ids.idempotencyKey,KEY);
        request=Object.freeze({projectId:c.projectId,parentId:c.parentId,expectedParentFingerprint:fingerprint,changes:copied,...ids});
      }
      if(v.clear(()=>fresh(c))!==true||!fresh(c))return result('denied');
      if(!confirm){
        if(recovery){
          // Persist only an own-operation locator. Never send changed content to
          // storage or dispatch when storage/write-readback cannot be verified.
          const descriptor=Object.freeze({schemaVersion:'daily-safety-revision-pending-v1',...recoveryContext(c),
            expectedParentFingerprint:request.expectedParentFingerprint,correlationId:request.correlationId,idempotencyKey:request.idempotencyKey});
          recovery.reserve(recoveryContext(c),descriptor);if(!fresh(c))return result('ignored');
          if(JSON.stringify(saved(c))!==JSON.stringify(descriptor))return deny();
        }
        intents.set(key,request);
      }
      // Reserve before binding/dispatch. Any uncertainty forbids another create.
      dispatched=true;
      const response=await call(resumed?'recoverMyDailySafetyRevisionV1':confirm?'reconcileDailySafetyRevisionV1':'createDailySafetyRevisionV1',request,c);
      if(!fresh(c))return result('ignored');return await deliverRevision(response,request,c);
    }catch{return result(c&&!fresh(c)?'ignored':dispatched?'needs-verification':'denied');}finally{
      if(reservation&&intents.get(reservationKey)===reservation)intents.delete(reservationKey);
      if(busy===ticket)busy=null;
    }
  }
  try{
    if(!active())return deny();
    const unsubscribe=v.onAuthStateChanged(v.auth,user=>{if(closed)return;actor=null;erase();
      try{const uid=scalar(user?.uid,UID);if(active()&&!blocked&&v.auth.currentUser?.uid===uid)actor=uid;}catch{}
    },()=>{if(!closed){actor=null;erase();}});
    if(typeof unsubscribe!=='function')return deny();if(closed){unsubscribe();return deny();}stop=unsubscribe;
  }catch{close();return deny();}
  return Object.freeze({selectOriginal,loadBase,create:value=>invoke(value,false),confirm:()=>invoke(null,true),state,close});
}
