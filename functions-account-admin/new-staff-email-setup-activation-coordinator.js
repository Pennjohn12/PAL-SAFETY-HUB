'use strict';

// Local, unwired orchestration only. A newly committed activation fence is
// replay-validated immediately before the one external enable attempt. The
// explicit acknowledgement is retained only in memory for outcome persistence
// recovery; no observed fence can authorize a second provider call.
const crypto=require('crypto');
const HEX=/^[a-f0-9]{64}$/;
const UID=/^[A-Za-z0-9:_-]{1,128}$/;
const EMAIL_KEYS=['operationId','issuer','createReceipt','invitationSecret',
  'activationAttemptId'];
const FENCE_KEYS=['decision','operationId','setupId'];
const OUTCOME_KEYS=['decision','operationId','setupId','outcomeId','setupWindowConfirmed'];
const PROVIDER_KEYS=['uid','email','createdAt','disabled'];
function deny(){const error=Error('New staff email setup activation denied.');
  error.code='permission-denied';throw error;}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)
  ||Object.keys(value).sort().join('|')!==[...keys].sort().join('|'))deny();return value;}
function hex(value){if(typeof value!=='string'||!HEX.test(value))deny();return value;}
function uid(value){if(typeof value!=='string'||!UID.test(value))deny();return value;}
function snapshotInput(value){
  exact(value,EMAIL_KEYS);hex(value.operationId);hex(value.activationAttemptId);
  exact(value.issuer,['uid','email','role','factorType','factorUid','authTime']);
  uid(value.issuer.uid);uid(value.issuer.factorUid);
  exact(value.createReceipt,['source','operationId','uid','email','authCreatedAt']);
  if(value.createReceipt.source!=='acknowledged-createUser-result'
    ||value.createReceipt.operationId!==value.operationId
    ||typeof value.invitationSecret!=='string')deny();
  return structuredClone(value);
}
function bindingFor(input){return crypto.createHash('sha256').update(JSON.stringify([
  input.operationId,input.issuer.uid,input.issuer.email,input.issuer.role,
  input.issuer.factorType,input.issuer.factorUid,input.issuer.authTime,
  input.createReceipt.source,input.createReceipt.operationId,input.createReceipt.uid,
  input.createReceipt.email,input.createReceipt.authCreatedAt,
  input.invitationSecret,input.activationAttemptId])).digest('hex');}
function fence(value){exact(value,FENCE_KEYS);hex(value.operationId);hex(value.setupId);
  if(!['FENCE_ACTIVATION_ATTEMPT','OBSERVE_ONLY'].includes(value.decision))deny();return value;}
function outcome(value,pending){exact(value,OUTCOME_KEYS);hex(value.operationId);
  hex(value.setupId);hex(value.outcomeId);
  if(!['CONFIRM_LIMITED_SETUP_WINDOW','QUARANTINE_ACTIVATION','OBSERVE_ONLY']
    .includes(value.decision)||typeof value.setupWindowConfirmed!=='boolean'
    ||value.operationId!==pending.input.operationId||value.setupId!==pending.setupId
    ||value.setupWindowConfirmed!==(value.decision==='CONFIRM_LIMITED_SETUP_WINDOW'))deny();
  return value;
}

function createNewStaffEmailSetupActivationCoordinator(
  {setupFence,authProvider,outcomeAdapter}={}){
  if(typeof setupFence?.fenceActivation!=='function'
    ||typeof authProvider?.enableDisabledAccount!=='function'
    ||typeof outcomeAdapter?.decide!=='function')
    throw new TypeError('Trusted email setup activation dependencies required.');
  const pendingOutcomes=new Map();

  async function finish(pending){
    const result=outcome(await outcomeAdapter.decide({operationId:pending.input.operationId,
      issuerUid:pending.input.issuer.uid,createReceipt:pending.input.createReceipt,
      providerEnableResult:pending.providerEnableResult}),pending);
    pendingOutcomes.delete(pending.input.operationId);return result;
  }

  async function execute(raw){
    let input;try{input=snapshotInput(raw);}catch{deny();}
    const requestBinding=bindingFor(input),pending=pendingOutcomes.get(input.operationId);
    if(pending){if(pending.requestBinding!==requestBinding)deny();
      try{return await finish(pending);}catch{deny();}}
    try{
      const committed=fence(await setupFence.fenceActivation(input));
      if(committed.operationId!==input.operationId)return deny();
      if(committed.decision==='OBSERVE_ONLY')return Object.freeze({
        decision:'OBSERVE_ONLY',operationId:input.operationId,setupId:committed.setupId,
        setupWindowConfirmed:false});

      // The second exact replay obtains fresh issuer/target evidence through the
      // reviewed fence adapter. It must observe the just-committed fence before
      // any provider call can begin.
      const rechecked=fence(await setupFence.fenceActivation(input));
      if(rechecked.decision!=='OBSERVE_ONLY'||rechecked.operationId!==input.operationId
        ||rechecked.setupId!==committed.setupId)deny();
      const acknowledged=exact(await authProvider.enableDisabledAccount(Object.freeze({
        uid:input.createReceipt.uid,email:input.createReceipt.email,disabled:false})),
      PROVIDER_KEYS);
      if(acknowledged.uid!==input.createReceipt.uid
        ||acknowledged.email!==input.createReceipt.email
        ||acknowledged.createdAt!==input.createReceipt.authCreatedAt
        ||acknowledged.disabled!==false)deny();
      const providerEnableResult=Object.freeze({
        source:'acknowledged-updateUser-disabled-false-result',operationId:input.operationId,
        setupId:committed.setupId,activationAttemptId:input.activationAttemptId,
        uid:acknowledged.uid,email:acknowledged.email,
        authCreatedAt:acknowledged.createdAt,disabled:false});
      const next=Object.freeze({input:Object.freeze(input),requestBinding,
        setupId:committed.setupId,providerEnableResult});
      pendingOutcomes.set(input.operationId,next);
      return await finish(next);
    }catch{deny();}
  }
  return Object.freeze({execute});
}

module.exports={createNewStaffEmailSetupActivationCoordinator};
