'use strict';
const {createHash}=require('node:crypto');
const {normalizeLinkedFieldRequest}=require('./linked-field-request-contract');
const {normalizeFieldFormPayload}=require('./linked-field-form-payload');
const {reviewInspection}=require('./linked-field-completion-policy');
const {createLinkedFieldFactsReader}=require('./linked-field-facts-reader');
const {snapshotLinkedFieldAuth,snapshotLinkedFieldEmployee}=require('./linked-field-snapshot-providers');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {decideLinkedProjectAccess}=require('./linked-project-policy');
const {verifyLinkedFieldSubmissionBinding}=require('./linked-field-submission-binding');
const VERSION='linked-field-pending-v1',ROWS='employeeFieldPendingRequests',AUDIT='employeeFieldPendingAudits';
const ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/,PENDING=/^p_[0-9a-f]{64}(?![\s\S])/;
const FORMS=new Set(['harness-checklist','scissor-lift-inspection','scaffold-checklist','decon-setup-checklist','ppe-inspection-checklist','respirator-checklist','demolition-safety-checklist']);
const DOC=/^(?:users|employeeIdentityLinks|employeeIdentityClaims|employees|newHireIntakes)\/[A-Za-z0-9:_-]{1,128}(?![\s\S])/;
const QUERIES=new Set(['employees:emailCanonical','newHireIntakes:emailCanonical','employeeIdentityLinks:authUid','employeeIdentityLinks:employeeId']);
const deny=()=>{throw Error('LINKED_FIELD_PENDING_DENIED');};
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
function exact(value,keys){
  if(!value||![Object.prototype,null].includes(Object.getPrototypeOf(value))||Reflect.ownKeys(value).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return [k,d.value];}));
}
function stable(value,depth=0,budget={nodes:0}){
  if(++budget.nodes>8192||depth>8)return deny();
  if(value===null||typeof value==='boolean')return JSON.stringify(value);
  if(typeof value==='string'){if(value.length>16384)return deny();return JSON.stringify(value);}
  if(typeof value==='number'&&Number.isFinite(value))return JSON.stringify(value);
  if(!value||typeof value!=='object')return deny();
  const keys=Reflect.ownKeys(value);
  if(Array.isArray(value)){
    if(Object.getPrototypeOf(value)!==Array.prototype||value.length>500||keys.length!==value.length+1)return deny();
    return '['+Array.from({length:value.length},(_,i)=>{const d=Object.getOwnPropertyDescriptor(value,String(i));if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return stable(d.value,depth+1,budget);}).join(',')+']';
  }
  if(![Object.prototype,null].includes(Object.getPrototypeOf(value))||keys.length>256||keys.some(k=>typeof k!=='string'))return deny();
  return '{'+keys.sort().map(k=>{const d=Object.getOwnPropertyDescriptor(value,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return JSON.stringify(k)+':'+stable(d.value,depth+1,budget);}).join(',')+'}';
}
function normalize(body,actor){
  const n=normalizeLinkedFieldRequest(body,actor,normalizeFieldFormPayload);
  if(!n.allowed||!FORMS.has(n.request.formType))return deny();
  const completion=reviewInspection(n.request.formType,n.request.boundedFormPayload);
  if(completion.complete!==true)return deny(); // Accepted final-inspection policy; no draft/incident promotion.
  const r=n.request;
  return {body:Object.freeze({projectId:r.projectId,formType:r.formType,boundedFormPayload:r.boundedFormPayload,
    correlationId:r.correlationId,idempotencyKey:r.idempotencyKey}),fingerprint:n.requestFingerprint};
}
function selection(value,list){
  const s=exact(value,list?['projectId','formType','after']:['projectId','formType','pendingId']);
  if(typeof s.projectId!=='string'||!ID.test(s.projectId)||!FORMS.has(s.formType))return deny();
  if(list?(s.after!==null&&(typeof s.after!=='string'||!PENDING.test(s.after))):(typeof s.pendingId!=='string'||!PENDING.test(s.pendingId)))return deny();
  return Object.freeze(s);
}
function factsPort(db,tx){
  return {get:async path=>{
    if(typeof path!=='string'||(!DOC.test(path)&&!/^projects\/[A-Za-z0-9_-]{1,128}(?![\s\S])/.test(path)))return deny();
    const s=await tx.get(db.doc(path));if(!s||typeof s.exists!=='boolean')return deny();if(!s.exists)return null;
    if(typeof s.data!=='function')return deny();return s.data();
  },countMatches:async(c,f,v,cap)=>{
    if(!QUERIES.has(c+':'+f)||cap!==2||typeof v!=='string'||v.length<1||v.length>254)return deny();
    const s=await tx.get(db.collection(c).where(f,'==',v).limit(2));if(!s||!Number.isInteger(s.size)||s.size<0||s.size>2)return deny();return s.size;
  }};
}
// INACTIVE, server-only. No SDK/default app, submission, record update/delete,
// legacy conversion, TTL/retention, browser capability or configured export.
function createLinkedFieldPendingTransaction({db,authApi,serverTimestamp,readTimestamp}={}){
  if(typeof db?.runTransaction!=='function'||typeof db.doc!=='function'||typeof db.collection!=='function'||
    typeof authApi?.getUser!=='function'||typeof serverTimestamp!=='function'||typeof readTimestamp!=='function')return deny();
  async function authorize(tx,actor,s){
    if(typeof actor!=='string'||!UID.test(actor))return deny();
    const facts=await createLinkedFieldFactsReader({tx:factsPort(db,tx),authApi,snapshotAuth:snapshotLinkedFieldAuth,
      snapshotEmployee:snapshotLinkedFieldEmployee,normalizeProject:normalizeLinkedFieldProject})({actorUid:actor,projectId:s.projectId,formType:s.formType});
    const decision=decideLinkedProjectAccess(facts),verified=verifyLinkedFieldSubmissionBinding(decision,facts,actor);
    if(!verified.allowed)return deny();return verified.binding;
  }
  function shapes(body,actor,binding){
    const n=normalize(body,actor),pendingId='p_'+hash([VERSION,'operation',actor,n.body.idempotencyKey]);
    const common={schemaVersion:VERSION,pendingId,requestFingerprint:n.fingerprint};
    return {pendingId,entry:Object.freeze({version:'canonical-inspection-pending-v1',actorUid:actor,request:n.body}),
      row:{...common,actorUid:actor,projectId:n.body.projectId,formType:n.body.formType,binding,request:n.body},
      audit:{...common,event:'pending-inspection-prepared',actorHash:hash([VERSION,'actor',actor]),projectHash:hash([VERSION,'project',n.body.projectId])}};
  }
  function stamp(value){
    const t=exact(readTimestamp(value),['seconds','nanoseconds']);
    if(!Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return deny();
    return Object.freeze(t);
  }
  function verify(row,audit,expected){
    const r=exact(row,[...Object.keys(expected.row),'createdAt']),a=exact(audit,[...Object.keys(expected.audit),'createdAt']);
    const {createdAt:rTime,...rd}=r,{createdAt:aTime,...ad}=a;
    // Project exact own data against normalized copies before deep comparison.
    // Persisted records are server facts, never caller-supplied receipts.
    if(stable(rd)!==stable(expected.row)||stable(ad)!==stable(expected.audit)||stable(stamp(rTime))!==stable(stamp(aTime)))return deny();
    return stamp(rTime);
  }
  async function stored(tx,s,actor,binding){
    const pair=await Promise.all([tx.get(db.doc(ROWS+'/'+s.pendingId)),tx.get(db.doc(AUDIT+'/'+s.pendingId))]);
    if(pair.some(r=>!r||typeof r.exists!=='boolean'))return deny();
    if(pair.every(r=>!r.exists))return null;
    if(pair.some(r=>!r.exists||typeof r.data!=='function'))return deny();
    const row=pair[0].data(),audit=pair[1].data();
    const request=Object.getOwnPropertyDescriptor(row,'request');if(!request?.enumerable||!Object.hasOwn(request,'value'))return deny();
    const expected=shapes(request.value,actor,binding);
    if(expected.pendingId!==s.pendingId||expected.row.projectId!==s.projectId||expected.row.formType!==s.formType)return deny();
    return {expected,createdAt:verify(row,audit,expected)};
  }
  return Object.freeze({
    prepare:async(body,actor)=>{try{
      const normalized=normalize(body,actor),s=normalized.body;
      return await db.runTransaction(async tx=>{
        const binding=await authorize(tx,actor,s),expected=shapes(s,actor,binding);
        const old=await stored(tx,{...s,pendingId:expected.pendingId},actor,binding);
        if(old){if(stable(old.expected.row)!==stable(expected.row))return deny();return Object.freeze({status:'already-pending'});}
        if(typeof tx.create!=='function')return deny();const createdAt=serverTimestamp();if(!createdAt||typeof createdAt!=='object')return deny();
        tx.create(db.doc(ROWS+'/'+expected.pendingId),{...expected.row,createdAt});tx.create(db.doc(AUDIT+'/'+expected.pendingId),{...expected.audit,createdAt});
        return Object.freeze({status:'pending-created'}); // Resolves only after the transaction COMMIT.
      },{maxAttempts:3});
    }catch{return deny();}},
    get:async(value,actor)=>{try{
      const s=selection(value,false);
      return await db.runTransaction(async tx=>{
        const binding=await authorize(tx,actor,s),saved=await stored(tx,s,actor,binding);
        return Object.freeze({pending:saved?saved.expected.entry:null}); // Even authorized absence requires current facts.
      },{maxAttempts:3});
    }catch{return deny();}},
    list:async(value,actor)=>{try{
      const s=selection(value,true);
      return await db.runTransaction(async tx=>{
        const binding=await authorize(tx,actor,s);
        let query=db.collection(ROWS).where('actorUid','==',actor).where('projectId','==',s.projectId).where('formType','==',s.formType).orderBy('__name__','asc');
        if(s.after!==null)query=query.startAfter(s.after);const page=await tx.get(query.limit(20));
        if(!page||!Array.isArray(page.docs)||page.docs.length>20||page.size!==page.docs.length)return deny();
        const items=[];let last=s.after;
        for(const doc of page.docs){
          if(typeof doc.id!=='string'||!PENDING.test(doc.id)||(last!==null&&doc.id<=last))return deny();
          const saved=await stored(tx,{...s,pendingId:doc.id},actor,binding);if(!saved)return deny();
          items.push(Object.freeze({pendingId:doc.id,formType:s.formType,createdAt:saved.createdAt}));last=doc.id;
        }
        return Object.freeze({items:Object.freeze(items),nextAfter:items.length===20?last:null});
      },{maxAttempts:3});
    }catch{return deny();}}
  });
}
module.exports={createLinkedFieldPendingTransaction};
