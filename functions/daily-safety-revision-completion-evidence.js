'use strict';
const {createHash}=require('node:crypto');
const {canonicalEmail}=require('./employee-link-policy');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {readDailySafetyLinkedIdentity}=require('./daily-safety-revision-linked-identity');
const {readDailySafetyAssignment}=require('./daily-safety-revision-assignment-records');
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/,HEX=/^[a-f0-9]{64}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const SIGNATURE_VERSION='daily-safety-revision-signature-v2';
const deny=()=>{throw Error('DAILY_SAFETY_COMPLETION_EVIDENCE_DENIED');};
const hash=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
function scalar(v,re){if(typeof v!=='string'||!re.test(v))return deny();return v;}
function canonical(v,depth=0,budget={nodes:0}){
  if(++budget.nodes>10000||depth>12)return deny();
  if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
  if(typeof v==='string'){if(v.length>200000)return deny();return JSON.stringify(v);}
  if(Array.isArray(v)){if(Object.getPrototypeOf(v)!==Array.prototype||v.length>151||Reflect.ownKeys(v).length!==v.length+1)return deny();return '['+Array.from({length:v.length},(_,i)=>canonical(own(v,String(i)),depth+1,budget)).join(',')+']';}
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return deny();const keys=Reflect.ownKeys(v);
  if(keys.length>100||keys.some(k=>typeof k!=='string'))return deny();return '{'+keys.sort().map(k=>JSON.stringify(k)+':'+canonical(own(v,k),depth+1,budget)).join(',')+'}';
}
function timestamp(read,value){const t=exact(read(value),['seconds','nanoseconds']);if(!Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799
  ||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return deny();return Object.freeze(t);}
const notBefore=(a,b)=>a.seconds>b.seconds||(a.seconds===b.seconds&&a.nanoseconds>=b.nanoseconds);
async function readRow(tx,db,path){const s=await tx.get(db.doc(path));if(!s||typeof s.exists!=='boolean')return deny();if(!s.exists)return null;if(typeof s.data!=='function')return deny();return s.data();}
function liveAccount(user,uid,signedAt){
  if(own(user,'uid')!==uid||own(user,'disabled')!==false||own(user,'emailVerified')!==true)return deny();
  const email=canonicalEmail(own(user,'email')),raw=own(user,'tokensValidAfterTime');if(typeof raw!=='string')return deny();
  const after=Date.parse(raw);if(!Number.isFinite(after)||after<0||after>signedAt.seconds*1000+Math.floor(signedAt.nanoseconds/1000000))return deny();
  return {uid,email,disabled:false,emailVerified:true,tokensValidAfterTime:raw};
}
// INACTIVE trusted transaction evidence reader. No fabricated signer sessions,
// browser authority, writes, repair, implicit finalization or SDK imports.
async function readDailySafetyCompletionEvidence({tx,db,authApi,readTimestamp,context}){
  const {revision:r,plan,revisionCreatedAt}=context,evidence=[];
  for(const slot of plan.slots){
    const signatureId=hash([SIGNATURE_VERSION,'slot',r.projectId,r.revisionId,slot.slotId]);
    const stored=await readRow(tx,db,'dailySafetyRevisionSignatures/'+signatureId);if(stored===null)return null;
    const signature=exact(stored,['schemaVersion','operationId','requestFingerprint','correlationId','projectId','revisionId','revisionFingerprint',
      'slotId','actorUid','employeeId','linkVersion','assignmentId','signature','confirmed','createdAt']);
    const operationId=scalar(signature.operationId,HEX),actorUid=scalar(signature.actorUid,UID);scalar(signature.requestFingerprint,HEX);scalar(signature.correlationId,KEY);
    if(signature.schemaVersion!==SIGNATURE_VERSION||signature.projectId!==r.projectId||signature.revisionId!==r.revisionId
      ||signature.revisionFingerprint!==plan.revisionFingerprint||signature.slotId!==slot.slotId||signature.confirmed!==true
      ||typeof signature.signature!=='string'||!signature.signature.trim()||signature.signature.length>200000)return deny();
    const signedAt=timestamp(readTimestamp,signature.createdAt);if(!notBefore(signedAt,revisionCreatedAt))return deny();
    const common={schemaVersion:SIGNATURE_VERSION,operationId,requestFingerprint:signature.requestFingerprint,correlationId:signature.correlationId};
    const op=exact(await readRow(tx,db,'dailySafetyRevisionSignoffOperations/'+operationId),[...Object.keys(common),'request','result','createdAt']);
    const request=exact(op.request,['projectId','revisionId','slotId','expectedRevisionFingerprint','signature','confirmed','correlationId','idempotencyKey']);
    scalar(request.idempotencyKey,KEY);
    const expectedRequest={projectId:r.projectId,revisionId:r.revisionId,slotId:slot.slotId,expectedRevisionFingerprint:plan.revisionFingerprint,
      signature:signature.signature,confirmed:true,correlationId:signature.correlationId,idempotencyKey:request.idempotencyKey};
    if(canonical(request)!==canonical(expectedRequest)||operationId!==hash([SIGNATURE_VERSION,'operation',actorUid,request.idempotencyKey])
      ||signature.requestFingerprint!==hash([SIGNATURE_VERSION,actorUid,expectedRequest]))return deny();
    const audit=exact(await readRow(tx,db,'dailySafetyRevisionSignoffAudits/'+operationId),[...Object.keys(common),'event','actorHash','projectHash',
      'revisionId','revisionFingerprint','slotId','signatureId','createdAt']);
    const {createdAt:ot,...operation}=op,{createdAt:at,...event}=audit;
    if(canonical(operation)!==canonical({...common,request:expectedRequest,result:{status:'signature-recorded-awaiting-completion',signatureId,revisionId:r.revisionId,slotId:slot.slotId,correlationId:signature.correlationId}})
      ||canonical(event)!==canonical({...common,event:'daily-safety-revision-signed',actorHash:hash([SIGNATURE_VERSION,actorUid]),projectHash:hash([SIGNATURE_VERSION,r.projectId]),
        revisionId:r.revisionId,revisionFingerprint:plan.revisionFingerprint,slotId:slot.slotId,signatureId})
      ||canonical(signedAt)!==canonical(timestamp(readTimestamp,ot))||canonical(signedAt)!==canonical(timestamp(readTimestamp,at)))return deny();
    const before=liveAccount(await authApi.getUser(actorUid),actorUid,signedAt);
    const profile=await readRow(tx,db,'users/'+actorUid),project=normalizeLinkedFieldProject(await readRow(tx,db,'projects/'+r.projectId),r.projectId);
    if(own(profile,'uid')!==actorUid||own(profile,'accountState')!=='active'||own(profile,'disabled')!==false||canonicalEmail(own(profile,'email'))!==before.email)return deny();
    if(Object.hasOwn(profile,'status')&&own(profile,'status')!=='active')return deny();
    for(const k of ['operationLock','factorOperationLock'])if(Object.hasOwn(profile,k)&&own(profile,k)!==null)return deny();
    if(!project.memberUids.includes(actorUid)&&!project.foremanUids.includes(actorUid))return deny();
    if(slot.kind==='supervisor'){
      if(own(profile,'role')!=='foreman'||own(profile,'accessLevel')!=='foreman'||!project.foremanUids.includes(actorUid)
        ||signature.employeeId!==null||signature.linkVersion!==null||signature.assignmentId!==null)return deny();
    }else{
      const assignment=await readDailySafetyAssignment({tx,db,readTimestamp,selector:{projectId:r.projectId,revisionId:r.revisionId,slotId:slot.slotId,
        revisionFingerprint:plan.revisionFingerprint,revisionCreatedAt}});
      if(!assignment||assignment.authUid!==actorUid||assignment.employeeId!==signature.employeeId||assignment.linkVersion!==signature.linkVersion
        ||assignment.assignmentId!==signature.assignmentId||!notBefore(signedAt,assignment.createdAt))return deny();
      const identity=await readDailySafetyLinkedIdentity({tx,db,authApi,actorUid,projectId:r.projectId});
      if(identity.authUid!==actorUid||identity.employeeId!==signature.employeeId||identity.linkVersion!==signature.linkVersion)return deny();
    }
    if(canonical(before)!==canonical(liveAccount(await authApi.getUser(actorUid),actorUid,signedAt)))return deny();
    // Signature content remains in protected original receipts. Completion binds
    // exact receipt content and timestamp, not names or a caller's checklist.
    evidence.push(Object.freeze({slotId:slot.slotId,signatureId,actorUid,receiptFingerprint:hash(canonical({...signature,createdAt:signedAt})),signedAt}));
  }
  return Object.freeze(evidence);
}
module.exports={readDailySafetyCompletionEvidence,own,exact,scalar,canonical,timestamp,notBefore,readRow,hash};
