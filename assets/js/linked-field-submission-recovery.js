// INACTIVE, port-only recovery for NEW canonical ordinary inspections. No page,
// SDK, browser storage choice, legacy queue conversion, resend or record removal.
// Persistence ports may be asynchronous and must provide ATOMIC durable
// create-if-absent across clients, plus exact readback after commit (not merely
// an IndexedDB request's success event). Never replace a competing entry.
// that storage adapter and real Auth/HTTP/browser acceptance remain UNQUALIFIED.
// Future Auth/selection wiring MUST call reset on every transition (including
// A-to-B-to-A); equality of the current UID/project is not a lifecycle epoch.
// Local state never grants authority: reconciliation is the current server's
// read-only confirmation of its existing exact submission/operation/audit trio.
const FORMS=new Set(['harness-checklist','scissor-lift-inspection','scaffold-checklist',
  'decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']);
const fail=()=>{throw Error('FIELD_SUBMISSION_RECOVERY_DENIED');};
const state=status=>Object.freeze({status});
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return fail();
  const result={};for(const key of keys){const d=Object.getOwnPropertyDescriptor(value,key);
    if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();result[key]=d.value;}return result;
}
function text(value,pattern){if(typeof value!=='string'||!pattern.test(value))return fail();return value;}
function request(value){
  const v=exact(value,['projectId','formType','boundedFormPayload','correlationId','idempotencyKey']);
  text(v.projectId,/^[A-Za-z0-9_-]{1,128}(?![\s\S])/);
  text(v.correlationId,/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/);text(v.idempotencyKey,/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/);
  if(!FORMS.has(v.formType))return fail();
  const input=v.boundedFormPayload;
  if(!input||![Object.prototype,null].includes(Object.getPrototypeOf(input)))return fail();
  const keys=Reflect.ownKeys(input);if(keys.length>256||keys.some(k=>typeof k!=='string'))return fail();
  const copy={};for(const key of keys.sort()){
    const d=Object.getOwnPropertyDescriptor(input,key);
    if(!key||key.length>128||['__proto__','constructor','prototype'].includes(key)||!d?.enumerable||!Object.hasOwn(d,'value')
      ||typeof d.value!=='string'||d.value.length>16384||/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(key+d.value))return fail();
    copy[key]=d.value;
  }
  if(new TextEncoder().encode(JSON.stringify(copy)).length>150000)return fail();
  return Object.freeze({...v,boundedFormPayload:Object.freeze(copy)}); // Shape only; server validates source-derived fields/completeness.
}
function context(get){
  const v=exact(get(),['actorUid','projectId']);text(v.actorUid,/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/);
  text(v.projectId,/^[A-Za-z0-9_-]{1,128}(?![\s\S])/);return Object.freeze(v);
}
function entry(value){
  const v=exact(value,['version','actorUid','request']);if(v.version!=='canonical-inspection-pending-v1')return fail();
  text(v.actorUid,/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/);return Object.freeze({...v,request:request(v.request)});
}
// Shared strict decoder for server-returned pending entries; not a receipt or
// permission. Reuses this module's bounded ordinary-inspection request shape.
export function normalizeLinkedFieldPendingEntry(value){return entry(value);}
export function createLinkedFieldSubmissionRecovery({getContext,readPending,createPending,submit,reconcile}={}){
  if([getContext,readPending,createPending,submit,reconcile].some(fn=>typeof fn!=='function'))return fail();
  let generation=0,activeGeneration=null;
  async function execute(value,recovery){
    if(activeGeneration===generation)return state('busy');
    const token=generation;activeGeneration=token;let start,durable=false,persistenceAttempted=false;
    const fresh=()=>{
      if(token!==generation)return false;const now=context(getContext);
      return token===generation&&now.actorUid===start.actorUid&&now.projectId===start.projectId;
    };
    try{
      start=context(getContext);if(token!==generation)return state('ignored');
      const body=request(value);if(body.projectId!==start.projectId)return fail();
      const pending=entry({version:'canonical-inspection-pending-v1',actorUid:start.actorUid,request:body});
      const serialized=JSON.stringify(pending),key=Object.freeze({actorUid:start.actorUid,projectId:start.projectId,idempotencyKey:body.idempotencyKey});
      if(!fresh())return state('ignored');
      const saved=await readPending(key);if(!fresh())return state('ignored');
      if(recovery){
        if(JSON.stringify(entry(saved))!==serialized)return fail();durable=true;
      }else{
        if(saved!==null)return state('needs-verification'); // Even an exact pending request must NEVER be submitted again.
        persistenceAttempted=true;
        const created=await createPending(pending);
        if(!fresh())return state('ignored');
        if(created!==true)return fail();
        const readback=await readPending(key);
        if(!fresh())return state('ignored');
        if(JSON.stringify(entry(readback))!==serialized)return fail();durable=true;
      }
      if(!fresh())return state('ignored');
      // Re-read immediately before dispatch. Storage is not an authorization
      // source, and a changed/replaced request cannot confirm this operation.
      const beforeDispatch=await readPending(key);
      if(!fresh())return state('ignored');
      if(JSON.stringify(entry(beforeDispatch))!==serialized)return fail();
      if(!fresh())return state('ignored');
      const reply=await (recovery?reconcile(body):submit(body));
      if(!fresh())return state('ignored');
      const envelope=exact(reply,['data']),result=exact(envelope.data,['status','submissionId','correlationId']);
      if(!['completed','completed-with-defects'].includes(result.status)||result.correlationId!==body.correlationId)return fail();
      text(result.submissionId,/^s_[0-9a-f]{64}(?![\s\S])/);
      const bytes=new TextEncoder().encode(JSON.stringify(['linked-field-submission-v1','operation',start.actorUid,body.idempotencyKey]));
      const digest=await globalThis.crypto.subtle.digest('SHA-256',bytes);
      const expected='s_'+Array.from(new Uint8Array(digest),b=>b.toString(16).padStart(2,'0')).join('');
      if(result.submissionId!==expected)return fail();
      if(!fresh())return state('ignored');
      const afterReply=await readPending(key);
      if(!fresh())return state('ignored');
      if(JSON.stringify(entry(afterReply))!==serialized)return fail();
      if(!fresh())return state('ignored');
      // Never persist a browser-authored success receipt or delete the pending
      // request. A later confirmation must call the live server again.
      return Object.freeze({status:recovery?'confirmed':'acknowledged',result:Object.freeze(result)});
    }catch{
      try{if(start&&!fresh())return state('ignored');}catch{return state('ignored');}
      // A storage commit may succeed even when its acknowledgement is lost.
      // No failure after attempting persistence proves the entry is absent.
      return state(durable||persistenceAttempted||recovery?'needs-verification':'denied');
    }finally{
      // An obsolete unresolved storage/RPC operation must not lock a NEW
      // session, nor clear that newer session's guard when it eventually ends.
      if(activeGeneration===token)activeGeneration=null;
    }
  }
  return Object.freeze({reset(){generation++;},begin:value=>execute(value,false),confirm:value=>execute(value,true)});
}
