'use strict';
const {randomUUID,createHash}=require('node:crypto');
const {bindLinkedFieldSessionAuth}=require('./linked-field-session-service');
const {createPrivilegedAuthPolicy}=require('../functions-employee-link/privileged-auth-policy');
const {chainedAuditEvent,validatePurpose}=require('../functions-public-intake/sensitive-vault-policy');
const {copyPayrollReviewRecord}=require('./sensitive-payroll-review-policy');
const fail=()=>{throw Object.assign(Error('Protected payroll review is unavailable.'),{code:'permission-denied'});};
function exact(v,names){
  if(!v||![Object.prototype,null].includes(Object.getPrototypeOf(v))||Reflect.ownKeys(v).length!==names.length)return fail();
  return Object.fromEntries(names.map(k=>{const d=Object.getOwnPropertyDescriptor(v,k);if(!d?.enumerable||!Object.hasOwn(d,'value'))return fail();return [k,d.value];}));
}
function scalar(v,re){if(typeof v!=='string'||/[\r\n]/.test(v)||!re.test(v))return fail();return v;}
async function row(tx,ref){const snap=await tx.get(ref);if(!snap||typeof snap.exists!=='boolean')return fail();return snap.exists?snap.data():null;}
// INACTIVE internal service. Future transport must verify the ID-token signature
// and supply request.auth; browser data cannot provide actor/role/entitlement.
// No grants, user writes, arbitrary query/path, export, file URL or write API.
function createSensitivePayrollReviewService(options){
  const v=exact(options,['db','authApi','now','readActivationMode','serverTimestamp']);
  if(typeof v.db?.runTransaction!=='function'||typeof v.db?.doc!=='function'||typeof v.serverTimestamp!=='function'||typeof v.now!=='function'||typeof v.readActivationMode!=='function')return fail();
  const gate=()=>{if(v.readActivationMode()!=='enabled')return fail();};
  async function authorize(bound,readProfile){
    gate();const profile=await readProfile(bound.auth.uid);
    if(!profile||profile.accountState!=='active'||profile.disabled!==false||profile.operationLock!=null||profile.factorOperationLock!=null)return fail();
    const policy=createPrivilegedAuthPolicy({readProfile:async()=>profile,authApi:bound.authApi,nowSeconds:v.now});
    const actor=await policy.requireFreshMfa({auth:bound.auth});
    if(actor.role!=='admin'&&profile.sensitiveVaultAccess!==true)return fail();
    gate();return {uid:actor.uid,email:actor.email,role:actor.role,entitled:profile.sensitiveVaultAccess===true};
  }
  async function audit(tx,eventId,actor,payrollId,purposeHash,correlationId,decision){
    const headRef=v.db.doc('sensitiveVaultAuditState/head'),head=await row(tx,headRef);
    const event=chainedAuditEvent({action:'vault-read',actorUid:actor.uid,actorEmail:actor.email,intakeId:'',
      objectPath:'sensitivePayrollForms/'+payrollId,purpose:'Protected payroll review',decision,correlationId,
      reason:purposeHash?'purpose-sha256:'+purposeHash:'payroll-review-denied'},head?.eventHash||'',new Date(v.now()*1000).toISOString());
    gate();return ()=>{const time=v.serverTimestamp();if(!time||typeof time!=='object')return fail();
      tx.create(v.db.doc('sensitiveVaultAuditEvents/'+eventId),{...event,occurredAtTimestamp:time});
      tx.set(headRef,{version:1,eventId,eventHash:event.eventHash,updatedAt:time});};
  }
  return Object.freeze({async readPayroll(request){
    let bound,verified=false,selector,actor;
    try{
      gate();const r=exact(request,['auth','data']);bound=bindLinkedFieldSessionAuth(r.auth,v.authApi,v.now);
      await bound.authApi.getUser(bound.auth.uid);verified=true;
      const d=exact(r.data,['payrollId','purpose','correlationId']);
      const payrollId=scalar(d.payrollId,/^[A-Za-z0-9_-]{1,128}$/),correlationId=scalar(d.correlationId,/^[A-Za-z0-9_:-]{12,120}$/);
      if(typeof d.purpose!=='string'||d.purpose.length>240)return fail();
      const purpose=validatePurpose(d.purpose),purposeHash=createHash('sha256').update(purpose).digest('hex');
      selector={payrollId,correlationId,purposeHash};const eventId=randomUUID();
      const result=await v.db.runTransaction(async tx=>{
        const readProfile=uid=>row(tx,v.db.doc('users/'+uid));
        actor=await authorize(bound,readProfile);
        const data=await row(tx,v.db.doc('sensitivePayrollForms/'+payrollId));
        if(data===null)return fail();const record=copyPayrollReviewRecord(payrollId,data);
        const recordAudit=await audit(tx,eventId,actor,payrollId,purposeHash,correlationId,'allowed');
        const current=await authorize(bound,readProfile);if(JSON.stringify(current)!==JSON.stringify(actor))return fail();
        recordAudit();return Object.freeze({status:'payroll-review-ready',record});
      },{maxAttempts:3});
      // New current account/profile check AFTER transaction settlement. No data
      // leaves this service if role, entitlement, revocation or activation drift.
      const current=await authorize(bound,async uid=>{const snap=await v.db.doc('users/'+uid).get();return snap.exists?snap.data():null;});
      if(JSON.stringify(current)!==JSON.stringify(actor))return fail();gate();return result;
    }catch{
      // Verified actors receive a denied audit where storage permits; never
      // serialize provider errors, raw purpose text, SSNs or payloads to logs.
      if(verified&&selector){try{
        const user=await bound.authApi.getUser(bound.auth.uid);
        const who={uid:bound.auth.uid,email:user.email},eventId=randomUUID();
        await v.db.runTransaction(async tx=>{const write=await audit(tx,eventId,who,selector.payrollId,selector.purposeHash,selector.correlationId,'denied');write();},{maxAttempts:3});
      }catch{}}
      return fail();
    }
  }});
}
module.exports={createSensitivePayrollReviewService};
