'use strict';
const {createHash}=require('node:crypto');
const {createDailySafetyRevisionSignoffReader}=require('./daily-safety-revision-signoff-reader');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const VERSION='daily-safety-revision-signature-v2',ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,
  KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/,HEX=/^[a-f0-9]{64}(?![\s\S])/;
const deny=()=>{throw Object.assign(Error('Daily safety signature is unavailable.'),{code:'permission-denied'});};
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
function scalar(v,re){if(typeof v!=='string'||!re.test(v))return deny();return v;}
function canonical(v,depth=0,budget={nodes:0}){
  if(++budget.nodes>1024||depth>8)return deny();
  if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
  if(typeof v==='string'){if(v.length>200000)return deny();return JSON.stringify(v);}
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return deny();const keys=Reflect.ownKeys(v);
  if(keys.length>40||keys.some(k=>typeof k!=='string'))return deny();return '{'+keys.sort().map(k=>JSON.stringify(k)+':'+canonical(own(v,k),depth+1,budget)).join(',')+'}';
}
// INACTIVE. Current assigned Foreman or exactly Admin-mapped own-linked attendee
// only. Unresolved attendees stay held, with NO signature/operation writes.
// No public callable/export, assignment provisioning, completion or UI wiring.
// ServerAuth must come from verified transport, not request.data. Re-read all
// trusted revision/identity evidence in the SAME transaction before each write.
function createDailySafetyRevisionSignatureService(options){
  const v=exact(options,['db','authApi','now','readActivationMode','serverTimestamp','readTimestamp','canUseLegacyFieldForm']);
  if(typeof v.db?.runTransaction!=='function'||typeof v.serverTimestamp!=='function')return deny();
  const {serverTimestamp,...readOptions}=v,reader=createDailySafetyRevisionSignoffReader(readOptions);
  const gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  function timestamp(value){const t=exact(v.readTimestamp(value),['seconds','nanoseconds']);
    if(!Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return deny();return t;}
  function notBefore(a,b){return a.seconds>b.seconds||(a.seconds===b.seconds&&a.nanoseconds>=b.nanoseconds);}
  async function execute(kind,request){try{
    gate();const bound=bindLinkedFieldSessionAuth(own(request,'auth'),v.authApi,v.now);
    const d=exact(own(request,'data'),['projectId','revisionId','slotId','expectedRevisionFingerprint','signature','confirmed','correlationId','idempotencyKey']);
    if(typeof d.signature!=='string'||d.signature.length>200000||!d.signature.trim()||d.confirmed!==true)return deny();
    const r=Object.freeze({projectId:scalar(d.projectId,ID),revisionId:scalar(d.revisionId,/^r_[a-f0-9]{64}(?![\s\S])/),
      slotId:scalar(d.slotId,/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/),expectedRevisionFingerprint:scalar(d.expectedRevisionFingerprint,HEX),
      signature:d.signature,confirmed:true,correlationId:scalar(d.correlationId,KEY),idempotencyKey:scalar(d.idempotencyKey,KEY)});
    const selector=Object.freeze({projectId:r.projectId,revisionId:r.revisionId,slotId:r.slotId});
    const result=await v.db.runTransaction(async tx=>{
      gate();const permission=await reader.authorizeStoredSignerInTransaction(tx,bound.auth,selector);
      if(!permission.allowed){if(permission.status!=='held-unresolved-signer')return deny();return Object.freeze({status:'held-unresolved-signer'});}
      if(permission.actorUid!==bound.auth.uid||permission.revisionFingerprint!==r.expectedRevisionFingerprint)return deny();
      if(r.slotId==='supervisor'){
        if(permission.employeeId!==null||permission.linkVersion!==null||permission.assignmentId!==null||permission.assignmentCreatedAt!==null)return deny();
      }else if(typeof permission.employeeId!=='string'||!permission.employeeId||!Number.isSafeInteger(permission.linkVersion)||permission.linkVersion<1
        ||typeof permission.assignmentId!=='string'||!HEX.test(permission.assignmentId)||!permission.assignmentCreatedAt)return deny();
      const operationId=hash([VERSION,'operation',bound.auth.uid,r.idempotencyKey]);
      const signatureId=hash([VERSION,'slot',r.projectId,r.revisionId,r.slotId]),fingerprint=hash([VERSION,bound.auth.uid,r]);
      const result={status:'signature-recorded-awaiting-completion',signatureId,revisionId:r.revisionId,slotId:r.slotId,correlationId:r.correlationId};
      const common={schemaVersion:VERSION,operationId,requestFingerprint:fingerprint,correlationId:r.correlationId};
      const refs={signature:v.db.doc('dailySafetyRevisionSignatures/'+signatureId),operation:v.db.doc('dailySafetyRevisionSignoffOperations/'+operationId),
        audit:v.db.doc('dailySafetyRevisionSignoffAudits/'+operationId)};
      const expected={signature:{...common,projectId:r.projectId,revisionId:r.revisionId,revisionFingerprint:r.expectedRevisionFingerprint,
        slotId:r.slotId,actorUid:bound.auth.uid,employeeId:permission.employeeId,linkVersion:permission.linkVersion,assignmentId:permission.assignmentId,
        signature:r.signature,confirmed:true},operation:{...common,request:r,result},
        audit:{...common,event:'daily-safety-revision-signed',actorHash:hash([VERSION,bound.auth.uid]),projectHash:hash([VERSION,r.projectId]),
          revisionId:r.revisionId,revisionFingerprint:r.expectedRevisionFingerprint,slotId:r.slotId,signatureId}};
      const rows=await Promise.all(Object.values(refs).map(ref=>tx.get(ref)));
      if(rows.some(s=>!s||typeof s.exists!=='boolean'))return deny();
      const exists=rows.some(s=>s.exists);
      if(exists){
        if(!rows.every(s=>s.exists&&typeof s.data==='function'))return deny();let stamp;
        for(const [i,key]of Object.keys(refs).entries()){
          const row=exact(rows[i].data(),[...Object.keys(expected[key]),'createdAt']),time=timestamp(row.createdAt),{createdAt,...data}=row;
          const value=canonical(time);
          if(canonical(data)!==canonical(expected[key])||(stamp!==undefined&&stamp!==value)||!notBefore(time,permission.revisionCreatedAt)
            ||(permission.assignmentCreatedAt!==null&&!notBefore(time,permission.assignmentCreatedAt)))return deny();stamp=value;
        }
      }else if(kind==='reconcile')return deny();
      // Authorization is not cached across async receipt reads. No writes before
      // this last trusted read. Native transaction retries execute it afresh.
      const current=await reader.authorizeStoredSignerInTransaction(tx,bound.auth,selector);
      if(!current.allowed||canonical(current)!==canonical(permission))return deny();gate();
      if(!exists){
        const createdAt=serverTimestamp();if(!createdAt||typeof createdAt!=='object'||typeof tx.create!=='function')return deny();
        for(const key of Object.keys(refs))tx.create(refs[key],{...expected[key],createdAt});gate();
      }
      return Object.freeze(result);
    },{maxAttempts:3});
    // Provider settlement can be ambiguous: do not delete or auto-resend after
    // a denied response. Explicit current-authorized reconciliation is read-only.
    gate();await bound.authApi.getUser(bound.auth.uid);gate();return result;
  }catch{return deny();}}
  return Object.freeze({signRevision:request=>execute('create',request),reconcileRevisionSignature:request=>execute('reconcile',request)});
}
module.exports={createDailySafetyRevisionSignatureService};
