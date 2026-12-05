'use strict';
const {createHash}=require('node:crypto');
const {createDailySafetyRevisionSignerAuthorization}=require('./daily-safety-revision-signer-authorization');
const {prepareDailySafetyRevisionSignoff}=require('./daily-safety-revision-signoff-policy');
const {prepareDailySafetyRevisionBase,copyDailySafetyRevisionDocument}=require('./daily-safety-revision-policy');
const {readDailySafetyAssignment}=require('./daily-safety-revision-assignment-records');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {canonicalEmail}=require('./employee-link-policy');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const VERSION='daily-safety-revision-v1',HEX=/^[a-f0-9]{64}(?![\s\S])/,ID=/^[A-Za-z0-9_-]{1,128}(?![\s\S])/,UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/,KEY=/^[A-Za-z0-9_:-]{12,120}(?![\s\S])/;
const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const deny=()=>{throw Object.assign(Error('Daily safety signoff is unavailable.'),{code:'permission-denied'});};
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
function scalar(v,re){if(typeof v!=='string'||!re.test(v))return deny();return v;}
function canonical(v,depth=0,budget={nodes:0}){
  if(++budget.nodes>10000||depth>12)return deny();
  if(v===null||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
  if(typeof v==='string'){if(v.length>400000)return deny();return JSON.stringify(v);}
  if(Array.isArray(v)){if(Object.getPrototypeOf(v)!==Array.prototype||v.length>500||Reflect.ownKeys(v).length!==v.length+1)return deny();return '['+Array.from({length:v.length},(_,i)=>canonical(own(v,String(i)),depth+1,budget)).join(',')+']';}
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return deny();const keys=Reflect.ownKeys(v);
  if(keys.length>100||keys.some(k=>typeof k!=='string'))return deny();return '{'+keys.sort().map(k=>JSON.stringify(k)+':'+canonical(own(v,k),depth+1,budget)).join(',')+'}';
}
// INACTIVE authoritative-source READ adapter for the CURRENT authoring schema.
// It cannot accept a caller's revision, roster, role, receipt or slotBinding.
// Missing trusted attendee-slot assignments stay HELD. Never infer or persist
// a mapping from names, emails, old crew receipts or a browser.
// No signature/assignment/completion writes, endpoint or default activation.
function createDailySafetyRevisionSignoffReader(options){
  const v=exact(options,['db','authApi','now','readActivationMode','readTimestamp','canUseLegacyFieldForm']);
  if(typeof v.readTimestamp!=='function'||typeof v.canUseLegacyFieldForm!=='function')return deny();
  const authorization=createDailySafetyRevisionSignerAuthorization({db:v.db,authApi:v.authApi,now:v.now,readActivationMode:v.readActivationMode});
  const gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  async function get(tx,path){const s=await tx.get(v.db.doc(path));if(!s||s.exists!==true||typeof s.data!=='function')return deny();return s.data();}
  function stamp(value){const t=exact(v.readTimestamp(value),['seconds','nanoseconds']);
    if(!Number.isSafeInteger(t.seconds)||t.seconds<0||t.seconds>253402300799||!Number.isInteger(t.nanoseconds)||t.nanoseconds<0||t.nanoseconds>999999999)return deny();return Object.freeze(t);}
  async function readContext(tx,serverAuth,selector){try{
    gate();if(!tx||typeof tx.get!=='function')return deny();
    const input=exact(selector,['projectId','revisionId','slotId']),s=Object.freeze({projectId:scalar(input.projectId,ID),
      revisionId:scalar(input.revisionId,/^r_[a-f0-9]{64}(?![\s\S])/),slotId:scalar(input.slotId,/^(?:supervisor|attendee:(?:0|[1-9][0-9]{0,2}))(?![\s\S])/)});
    const bound=bindLinkedFieldSessionAuth(serverAuth,v.authApi,v.now),uid=bound.auth.uid;
    const [live,profile,p]=await Promise.all([bound.authApi.getUser(uid),get(tx,'users/'+uid),get(tx,'projects/'+s.projectId)]);
    if(own(profile,'uid')!==uid||own(profile,'accountState')!=='active'||own(profile,'disabled')!==false||canonicalEmail(own(profile,'email'))!==canonicalEmail(own(live,'email')))return deny();
    if(Object.hasOwn(profile,'status')&&own(profile,'status')!=='active')return deny();
    for(const k of ['operationLock','factorOperationLock'])if(Object.hasOwn(profile,k)&&own(profile,k)!==null)return deny();
    const project=normalizeLinkedFieldProject(p,s.projectId);if(!project.memberUids.includes(uid)&&!project.foremanUids.includes(uid))return deny();gate();
    const common=['schemaVersion','operationId','requestFingerprint','correlationId'];
    const row=exact(await get(tx,'projects/'+s.projectId+'/fieldForms/'+s.revisionId),[...common,'parentId','parentFingerprint','projectId','formKey','documentData','signoffRequirement','state','createdBy','createdAt']);
    if(row.schemaVersion!==VERSION||row.projectId!==s.projectId||row.state!=='awaiting-fresh-signoff')return deny();
    scalar(row.operationId,HEX);scalar(row.requestFingerprint,HEX);scalar(row.correlationId,KEY);scalar(row.parentId,ID);scalar(row.parentFingerprint,HEX);scalar(row.createdBy,UID);
    if(/^[sr]_[a-f0-9]{64}(?![\s\S])/.test(row.parentId))return deny();
    if(s.revisionId!=='r_'+hash([VERSION,'child',s.projectId,row.parentId,row.parentFingerprint]))return deny();
    const revision={revisionId:s.revisionId,projectId:s.projectId,parentFingerprint:row.parentFingerprint,formKey:row.formKey,documentData:row.documentData};
    const plan=prepareDailySafetyRevisionSignoff(revision);if(canonical(row.signoffRequirement)!==canonical(plan))return deny();
    const slot=plan.slots.find(item=>item.slotId===s.slotId);
    if(!slot)return deny();
    const [operation,audit,original]=await Promise.all([get(tx,'dailySafetyRevisionOperations/'+row.operationId),
      get(tx,'dailySafetyRevisionAudits/'+row.operationId),get(tx,'projects/'+s.projectId+'/fieldForms/'+row.parentId)]);
    const expectedCommon=Object.fromEntries(common.map(k=>[k,row[k]]));
    const op=exact(operation,[...common,'result','createdAt']),event=exact(audit,[...common,'event','actorHash','projectHash','parentHash','parentFingerprint','revisionId','createdAt']);
    const {createdAt:opTime,...opData}=op,{createdAt:eventTime,...eventData}=event;
    const revisionCreatedAt=stamp(row.createdAt);
    if(canonical(opData)!==canonical({...expectedCommon,result:{status:'awaiting-fresh-signoff',revisionId:s.revisionId,correlationId:row.correlationId}})
      ||canonical(eventData)!==canonical({...expectedCommon,event:'daily-safety-revision-created',actorHash:hash([VERSION,row.createdBy]),
        projectHash:hash([VERSION,s.projectId]),parentHash:hash([VERSION,row.parentId]),parentFingerprint:row.parentFingerprint,revisionId:s.revisionId})
      ||canonical(revisionCreatedAt)!==canonical(stamp(opTime))||canonical(revisionCreatedAt)!==canonical(stamp(eventTime)))return deny();
    if(!v.canUseLegacyFieldForm({...original,id:row.parentId})||(Object.hasOwn(original,'projectId')&&own(original,'projectId')!==s.projectId))return deny();
    const base=prepareDailySafetyRevisionBase({id:row.parentId,projectId:s.projectId,formKey:own(original,'formKey'),documentData:own(original,'documentData')});
    if(base.formKey!==row.formKey||base.parentFingerprint!==row.parentFingerprint)return deny();
    // Return a detached frozen normalized snapshot only to trusted callers in
    // this same transaction. No default endpoint exposes this internal method.
    const copied={...revision,documentData:copyDailySafetyRevisionDocument(row.documentData)};
    const freeze=v=>{if(v&&typeof v==='object'){Object.values(v).forEach(freeze);Object.freeze(v);}return v;};
    gate();return Object.freeze({revision:freeze(copied),plan,slot,revisionCreatedAt});
  }catch{return deny();}}
  return Object.freeze({readStoredRevisionContextInTransaction:readContext,authorizeStoredSignerInTransaction:async(tx,serverAuth,selector)=>{try{
    gate();const bound=bindLinkedFieldSessionAuth(serverAuth,v.authApi,v.now);
    const context=await readContext(tx,bound.auth,selector),r=context.revision;
    let assignment=null;
    if(context.slot.kind==='attendee')assignment=await readDailySafetyAssignment({tx,db:v.db,readTimestamp:v.readTimestamp,
      selector:{projectId:r.projectId,revisionId:r.revisionId,slotId:context.slot.slotId,revisionFingerprint:context.plan.revisionFingerprint,revisionCreatedAt:context.revisionCreatedAt}});
    const slotBinding=assignment===null?null:{projectId:r.projectId,revisionFingerprint:context.plan.revisionFingerprint,slotId:context.slot.slotId,
      authUid:assignment.authUid,employeeId:assignment.employeeId,linkVersion:assignment.linkVersion};
    const result=await authorization.authorizeInTransaction(tx,bound.auth,{revision:r,slotId:context.slot.slotId,slotBinding});gate();
    if(!result.allowed)return result;
    return Object.freeze({...result,revisionCreatedAt:context.revisionCreatedAt,assignmentId:assignment?.assignmentId??null,assignmentCreatedAt:assignment?.createdAt??null});
  }catch{return deny();}}});
}
module.exports={createDailySafetyRevisionSignoffReader};
