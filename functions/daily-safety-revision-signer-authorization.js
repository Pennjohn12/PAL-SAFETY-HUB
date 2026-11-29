'use strict';
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {canonicalEmail}=require('./employee-link-policy');
const {readDailySafetyLinkedIdentity}=require('./daily-safety-revision-linked-identity');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {prepareDailySafetyRevisionSignoff}=require('./daily-safety-revision-signoff-policy');
const {copyDailySafetyRevisionDocument}=require('./daily-safety-revision-policy');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const UID=/^[A-Za-z0-9_:-]{1,128}(?![\s\S])/;
const deny=()=>{throw Object.assign(Error('Daily safety signoff is unavailable.'),{code:'permission-denied'});};
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;
  if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();
  return Object.fromEntries(keys.map(k=>[k,own(v,k)]));
}
function id(v){if(typeof v!=='string'||!UID.test(v))return deny();return v;}
function copyRevision(value){const r=exact(value,['revisionId','projectId','parentFingerprint','formKey','documentData']);
  return {...r,documentData:copyDailySafetyRevisionDocument(r.documentData)};}
function deepFreeze(v){if(v&&typeof v==='object'){Object.values(v).forEach(deepFreeze);Object.freeze(v);}return v;}
// INACTIVE internal READ binding, not an endpoint, assignment writer or receipt.
// Context MUST be exact-read/validated by a trusted revision/assignment reader
// in THIS transaction. Caller injection does NOT attest that provenance. Old
// revision rows have no slotBinding: they remain HELD, never matched by name.
// No such trusted assignment reader/writer is implemented or defaulted here.
function createDailySafetyRevisionSignerAuthorization(options){
  const v=exact(options,['db','authApi','now','readActivationMode']);
  if(typeof v.db?.doc!=='function'||typeof v.db?.collection!=='function'||typeof v.authApi?.getUser!=='function'
    ||typeof v.now!=='function'||typeof v.readActivationMode!=='function')return deny();
  const gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  async function get(tx,path){const s=await tx.get(v.db.doc(path));
    if(!s||s.exists!==true||typeof s.data!=='function')return deny();return s.data();}
  return Object.freeze({authorizeInTransaction:async(tx,serverAuth,serverContext)=>{try{
    gate();if(!tx||typeof tx.get!=='function')return deny();
    const input=exact(serverContext,['revision','slotId','slotBinding']),revision=copyRevision(input.revision),plan=prepareDailySafetyRevisionSignoff(revision);
    const slot=plan.slots.find(s=>s.slotId===input.slotId);if(!slot)return deny();
    const binding=input.slotBinding===null?null:exact(input.slotBinding,['projectId','revisionFingerprint','slotId','authUid','employeeId','linkVersion']);
    if(binding&&(binding.projectId!==revision.projectId||binding.revisionFingerprint!==plan.revisionFingerprint||binding.slotId!==slot.slotId
      ||!Number.isSafeInteger(binding.linkVersion)||binding.linkVersion<1))return deny();
    if(binding){id(binding.authUid);id(binding.employeeId);}deepFreeze(revision);deepFreeze(binding);
    const bound=bindLinkedFieldSessionAuth(serverAuth,v.authApi,v.now),uid=bound.auth.uid;
    const [auth,profile,projectRow]=await Promise.all([bound.authApi.getUser(uid),get(tx,'users/'+uid),get(tx,'projects/'+revision.projectId)]);
    gate();const email=canonicalEmail(own(auth,'email'));
    if(own(profile,'uid')!==uid||own(profile,'accountState')!=='active'||own(profile,'disabled')!==false||canonicalEmail(own(profile,'email'))!==email)return deny();
    if(Object.hasOwn(profile,'status')&&own(profile,'status')!=='active')return deny();
    for(const key of ['operationLock','factorOperationLock'])if(Object.hasOwn(profile,key)&&own(profile,key)!==null)return deny();
    const project=normalizeLinkedFieldProject(projectRow,revision.projectId);
    if(!project.memberUids.includes(uid)&&!project.foremanUids.includes(uid))return deny();
    let identity=null;
    if(slot.kind==='supervisor'){
      // Authoring privileges do NOT imply supervisor eligibility: Office/Admin,
      // creator, project-member and matching display name cannot substitute.
      if(binding!==null||own(profile,'role')!=='foreman'||own(profile,'accessLevel')!=='foreman'||!project.foremanUids.includes(uid))return deny();
    }else{
      identity=await readDailySafetyLinkedIdentity({tx,db:v.db,authApi:bound.authApi,actorUid:uid,projectId:revision.projectId});
      if(binding&&(binding.authUid!==uid||binding.employeeId!==identity.employeeId||binding.linkVersion!==identity.linkVersion))return deny();
    }
    await bound.authApi.getUser(uid);gate();
    if(slot.kind==='attendee'&&binding===null)return Object.freeze({allowed:false,status:'held-unresolved-signer',authorizesCompletion:false});
    // Valid ONLY for this transaction's trusted context. Not a persistent grant,
    // signature receipt, freshness proof after return, or completion decision.
    return deepFreeze({allowed:true,status:'eligible-in-transaction',projectId:revision.projectId,revisionFingerprint:plan.revisionFingerprint,
      slotId:slot.slotId,actorUid:uid,employeeId:identity?.employeeId??null,linkVersion:identity?.linkVersion??null,authorizesCompletion:false});
  }catch{return deny();}}});
}
module.exports={createDailySafetyRevisionSignerAuthorization};
