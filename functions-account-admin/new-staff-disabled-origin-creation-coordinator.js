'use strict';

// Local, unwired orchestration only. All persistence decisions remain in the
// reviewed reservation/fence/finalization adapters. The injected provider is
// called once only after a one-use authorization and must return an explicit
// disabled-account acknowledgement. No SDK, endpoint or recovery lookup lives here.
const HEX=/^[a-f0-9]{64}$/;
const UID=/^staff_[a-f0-9]{48}$/;
const RECEIPT_KEYS=['uid','email','createdAt','disabled'];
const AUTH_KEYS=['uid','email','createdAt','disabled','emailVerified','enrolledFactors'];
const DURABLE_KEYS=['decision','operationId','targetUid','receiptHash','createReceipt'];
function deny(){const error=Error('New staff disabled-origin creation denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function result(value,allowed){if(!value||typeof value!=='object'||Array.isArray(value)
  ||!allowed.includes(value.decision)||typeof value.operationId!=='string'
  ||!HEX.test(value.operationId)||typeof value.targetUid!=='string'||!UID.test(value.targetUid))deny();
  return value;}
function durable(value,operationId,targetUid){exact(value,DURABLE_KEYS);
  if(!['PERSIST_CREATE_RECEIPT','OBSERVE_ONLY'].includes(value.decision)
    ||value.operationId!==operationId||value.targetUid!==targetUid
    ||typeof value.receiptHash!=='string'||!HEX.test(value.receiptHash))deny();
  exact(value.createReceipt,['source','operationId','uid','email','authCreatedAt']);
  if(value.createReceipt.source!=='acknowledged-createUser-result'
    ||value.createReceipt.operationId!==operationId||value.createReceipt.uid!==targetUid
    ||!Number.isSafeInteger(value.createReceipt.authCreatedAt))deny();return value;}
function pending(value){return Object.freeze({operationId:value.operationId,
  targetUid:value.createReceipt.uid,targetEmail:value.createReceipt.email,
  createdAt:value.createReceipt.authCreatedAt,createReceipt:value.createReceipt});}

function createNewStaffDisabledOriginCreationCoordinator(
  {reservation,fence,authProvider,receiptAuthority,finalizer}={}){
  if(typeof reservation?.reserve!=='function'||typeof fence?.acquire!=='function'
    ||typeof fence?.authorizeCreateOnce!=='function'
    ||typeof authProvider?.createDisabled!=='function'
    ||typeof authProvider?.getCurrent!=='function'
    ||typeof receiptAuthority?.persistDirectAcknowledgement!=='function'
    ||typeof receiptAuthority?.readExact!=='function'||typeof finalizer?.finalize!=='function')
    throw new TypeError('Trusted disabled-origin creation dependencies required.');
  const pendingFinalization=new Map();

  async function finish(operationId){
    const pending=pendingFinalization.get(operationId);if(!pending)deny();
    const current=exact(await authProvider.getCurrent(pending.targetUid),AUTH_KEYS);
    if(!Array.isArray(current.enrolledFactors)||current.uid!==pending.targetUid
      ||current.email!==pending.targetEmail||current.createdAt!==pending.createdAt
      ||current.disabled!==true||current.emailVerified!==false
      ||current.enrolledFactors.length!==0)deny();
    const evidence=Object.freeze({operationId,
      createReceipt:pending.createReceipt,
      currentAuth:Object.freeze({...current,enrolledFactors:Object.freeze([])})});
    const completed=await finalizer.finalize(evidence);
    result(completed,['CONFIRM_DISABLED_ORIGIN','OBSERVE_ONLY']);
    if(completed.operationId!==operationId||completed.targetUid!==evidence.currentAuth.uid)deny();
    pendingFinalization.delete(operationId);return completed;
  }

  async function execute(input){
    try{
      const reserved=result(await reservation.reserve(input),
        ['CREATE_RESERVATION','OBSERVE_ONLY']);
      if(pendingFinalization.has(reserved.operationId)){
        if(pendingFinalization.get(reserved.operationId).targetUid!==reserved.targetUid)deny();
        return await finish(reserved.operationId);
      }
      const acquired=await fence.acquire({operationId:reserved.operationId,issuer:input?.issuer});
      if(acquired?.decision==='OBSERVE_ONLY'){
        if(acquired.operationId!==reserved.operationId)deny();
        const observed=durable(await receiptAuthority.readExact({operationId:reserved.operationId}),
          reserved.operationId,reserved.targetUid);
        pendingFinalization.set(reserved.operationId,pending(observed));
        return await finish(reserved.operationId);
      }
      result(acquired,['FENCE_CREATION']);
      if(acquired.operationId!==reserved.operationId||acquired.targetUid!==reserved.targetUid
        ||typeof acquired.targetEmail!=='string'||!acquired.ticket)deny();
      const authorization=result(await fence.authorizeCreateOnce({ticket:acquired.ticket,
        operationId:acquired.operationId,issuer:input?.issuer}),['AUTHORIZE_CREATE_ONCE']);
      if(authorization.operationId!==acquired.operationId
        ||authorization.targetUid!==acquired.targetUid
        ||authorization.targetEmail!==acquired.targetEmail)deny();
      const acknowledged=exact(await authProvider.createDisabled(Object.freeze({
        uid:authorization.targetUid,email:authorization.targetEmail,disabled:true})),RECEIPT_KEYS);
      if(acknowledged.uid!==authorization.targetUid
        ||acknowledged.email!==authorization.targetEmail
        ||acknowledged.disabled!==true||!Number.isSafeInteger(acknowledged.createdAt)
        ||acknowledged.createdAt<0)deny();
      const recorded=durable(await receiptAuthority.persistDirectAcknowledgement({
        operationId:authorization.operationId,providerAcknowledgement:acknowledged}),
      authorization.operationId,authorization.targetUid);
      pendingFinalization.set(authorization.operationId,pending(recorded));
      return await finish(authorization.operationId);
    }catch{deny();}
  }
  return Object.freeze({execute});
}

module.exports={createNewStaffDisabledOriginCreationCoordinator};
