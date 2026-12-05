'use strict';
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {createPrivilegedAuthPolicy}=require('../functions-employee-link/privileged-auth-policy');
const {normalizeLinkedFieldProject}=require('./linked-field-project-normalizer');
const {readDailySafetyLinkedIdentity}=require('./daily-safety-revision-linked-identity');
const {createDailySafetyRevisionSignoffReader}=require('./daily-safety-revision-signoff-reader');
const {normalizeAssignmentRequest,assignmentRecords,assignmentCanonical,readDailySafetyAssignment}=require('./daily-safety-revision-assignment-records');
const {requireEmployeeLinkActivation}=require('../functions-employee-link/activation-mode');
const deny=()=>{throw Object.assign(Error('Daily safety attendee assignment is unavailable.'),{code:'permission-denied'});};
function own(v,k){const d=v&&typeof v==='object'?Object.getOwnPropertyDescriptor(v,k):null;if(!d?.enumerable||!Object.hasOwn(d,'value'))return deny();return d.value;}
function exact(v,keys){if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==keys.length)return deny();return Object.fromEntries(keys.map(k=>[k,own(v,k)]));}
// INACTIVE immutable Admin-only resolver, not an IAM change, identity-link
// grant, endpoint or name matcher. Human identityVerified is explicit reviewed
// attestation, NOT machine proof of who a legacy name denotes. False stays held.
// First assignment only: no overwrite, replacement, revoke/migration or cleanup.
function createDailySafetyRevisionAssignmentService(options){
  const v=exact(options,['db','authApi','now','readActivationMode','serverTimestamp','readTimestamp','canUseLegacyFieldForm']);
  if(typeof v.db?.runTransaction!=='function'||typeof v.serverTimestamp!=='function')return deny();
  const {serverTimestamp,...readOptions}=v,reader=createDailySafetyRevisionSignoffReader(readOptions),gate=()=>requireEmployeeLinkActivation(v.readActivationMode());
  async function get(tx,path){const s=await tx.get(v.db.doc(path));if(!s||typeof s.exists!=='boolean')return deny();if(!s.exists)return null;if(typeof s.data!=='function')return deny();return s.data();}
  async function admin(tx,bound,projectId){
    gate();const uid=bound.auth.uid,[profile,p]=await Promise.all([get(tx,'users/'+uid),get(tx,'projects/'+projectId)]);
    if(!profile||own(profile,'accountState')!=='active'||own(profile,'disabled')!==false)return deny();
    for(const k of ['operationLock','factorOperationLock'])if(Object.hasOwn(profile,k)&&own(profile,k)!==null)return deny();
    const project=normalizeLinkedFieldProject(p,projectId);if(!project.memberUids.includes(uid)&&!project.foremanUids.includes(uid))return deny();
    const policy=createPrivilegedAuthPolicy({readProfile:async()=>profile,authApi:bound.authApi,nowSeconds:v.now});
    const session={auth:bound.auth},authority=await policy.requireAdminAuthority(session),fresh=await policy.requireFreshMfa(session);
    if(authority.uid!==uid||fresh.uid!==uid||fresh.role!=='admin')return deny();gate();
  }
  async function target(tx,bound,r){
    const identity=await readDailySafetyLinkedIdentity({tx,db:v.db,authApi:bound.authApi,actorUid:r.attendeeUid,projectId:r.projectId});
    if(identity.authUid!==r.attendeeUid||identity.employeeId!==r.expectedEmployeeId||identity.linkVersion!==r.expectedLinkVersion)return deny();return identity;
  }
  async function execute(kind,request){try{
    gate();const bound=bindLinkedFieldSessionAuth(own(request,'auth'),v.authApi,v.now),r=normalizeAssignmentRequest(own(request,'data'),bound.auth.uid);
    const selector=Object.freeze({projectId:r.projectId,revisionId:r.revisionId,slotId:r.slotId}),records=assignmentRecords(r);
    const result=await v.db.runTransaction(async tx=>{
      gate();await admin(tx,bound,r.projectId);
      const context=await reader.readStoredRevisionContextInTransaction(tx,bound.auth,selector);
      if(context.slot.kind!=='attendee'||context.plan.revisionFingerprint!==r.expectedRevisionFingerprint)return deny();
      if(!r.identityVerified){await admin(tx,bound,r.projectId);return Object.freeze({status:'held-unverified-identity'});}
      await target(tx,bound,r);
      const current=await readDailySafetyAssignment({tx,db:v.db,readTimestamp:v.readTimestamp,
        selector:{...selector,revisionFingerprint:r.expectedRevisionFingerprint,revisionCreatedAt:context.revisionCreatedAt}});
      const rows=await Promise.all(Object.values(records.paths).map(path=>get(tx,path)));
      if(current){
        if(assignmentCanonical({...current,createdAt:null})!==assignmentCanonical({...records.rows.binding,createdAt:null}))return deny();
        // Full provenance was read above, but exact current operation must match
        // this request too; another reason/key/correlation is not an exact replay.
        const op=rows[Object.keys(records.paths).indexOf('operation')];
        if(!op||own(op,'requestFingerprint')!==records.rows.operation.requestFingerprint||assignmentCanonical(own(op,'request'))!==assignmentCanonical(r))return deny();
      }else{
        if(rows.some(row=>row!==null)||kind==='reconcile')return deny();
      }
      await target(tx,bound,r);await admin(tx,bound,r.projectId);gate();
      if(!current){
        const createdAt=serverTimestamp();if(!createdAt||typeof createdAt!=='object'||typeof tx.create!=='function')return deny();
        for(const key of Object.keys(records.rows))tx.create(v.db.doc(records.paths[key]),{...records.rows[key],createdAt});gate();
      }
      return Object.freeze({...records.result});
    },{maxAttempts:3});gate();await bound.authApi.getUser(bound.auth.uid);gate();return result;
  }catch{return deny();}}
  return Object.freeze({assignRevisionAttendee:request=>execute('create',request),reconcileRevisionAttendeeAssignment:request=>execute('reconcile',request)});
}
module.exports={createDailySafetyRevisionAssignmentService};
