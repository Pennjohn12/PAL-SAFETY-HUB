import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createNewStaffEmailSetupActivationCoordinator}=require(
  '../functions-account-admin/new-staff-email-setup-activation-coordinator.js');
const OP='a'.repeat(64),SETUP='b'.repeat(64),ATTEMPT='c'.repeat(64);
const OUTCOME='d'.repeat(64),UID=`staff_${'e'.repeat(48)}`,EMAIL='new@example.com';
const CREATED=1_800_000_000_000,denial={code:'permission-denied'};
const input=()=>({operationId:OP,issuer:{uid:'admin-1',email:'admin@example.com',role:'admin',
  factorType:'phone',factorUid:'admin-phone',authTime:1_800_000_000},
createReceipt:{source:'acknowledged-createUser-result',operationId:OP,uid:UID,email:EMAIL,
  authCreatedAt:CREATED},invitationSecret:'S'.repeat(43),activationAttemptId:ATTEMPT});

function fixture(){
  const calls=[],enableInputs=[];let fenceMode='normal',providerMode='ok',outcomeMode='confirm';
  let fenceCalls=0,outcomeCalls=0;
  const setupFence={fenceActivation:async()=>{calls.push('fence');fenceCalls++;
      if(fenceMode==='ambiguous'&&fenceCalls===1)throw Error('commit response lost');
      if(fenceMode==='recheck-deny'&&fenceCalls===2)throw Error('authority drift');
      if(fenceMode==='observe'||fenceCalls>1)return {decision:'OBSERVE_ONLY',operationId:OP,
        setupId:SETUP};
      return {decision:'FENCE_ACTIVATION_ATTEMPT',operationId:OP,setupId:SETUP};}};
  const authProvider={enableDisabledAccount:async value=>{calls.push('enable');
      enableInputs.push(value);if(providerMode==='loss')throw Error('provider response lost');
      if(providerMode==='malformed')return {uid:'wrong',email:EMAIL,createdAt:CREATED,
        disabled:false};return {uid:UID,email:EMAIL,createdAt:CREATED,disabled:false};}};
  const outcomeAdapter={decide:async value=>{calls.push('outcome');outcomeCalls++;
      if(outcomeMode==='loss'&&outcomeCalls===1)throw Error('outcome response lost');
      const decision=outcomeMode==='quarantine'?'QUARANTINE_ACTIVATION':
        outcomeCalls>1?'OBSERVE_ONLY':'CONFIRM_LIMITED_SETUP_WINDOW';
      return {decision,operationId:OP,setupId:SETUP,outcomeId:OUTCOME,
        setupWindowConfirmed:decision==='CONFIRM_LIMITED_SETUP_WINDOW'};}};
  const coordinator=createNewStaffEmailSetupActivationCoordinator({setupFence,authProvider,
    outcomeAdapter});
  return {coordinator,calls,enableInputs,setFence:value=>fenceMode=value,
    setProvider:value=>providerMode=value,setOutcome:value=>outcomeMode=value,
    fenceCalls:()=>fenceCalls,outcomeCalls:()=>outcomeCalls};
}

test('new committed fence is replay-validated then enables exactly once',async()=>{
  const f=fixture(),value=await f.coordinator.execute(input());
  assert.equal(value.decision,'CONFIRM_LIMITED_SETUP_WINDOW');
  assert.deepEqual(f.calls,['fence','fence','enable','outcome']);
  assert.deepEqual(f.enableInputs,[{uid:UID,email:EMAIL,disabled:false}]);
});

test('observed or ambiguous fence never reaches the provider',async()=>{
  const observed=fixture();observed.setFence('observe');
  assert.equal((await observed.coordinator.execute(input())).decision,'OBSERVE_ONLY');
  assert.deepEqual(observed.calls,['fence']);
  const ambiguous=fixture();ambiguous.setFence('ambiguous');
  await assert.rejects(ambiguous.coordinator.execute(input()),denial);
  assert.deepEqual(ambiguous.calls,['fence']);
});

test('fresh replay authority failure denies before provider call',async()=>{
  const f=fixture();f.setFence('recheck-deny');
  await assert.rejects(f.coordinator.execute(input()),denial);
  assert.deepEqual(f.calls,['fence','fence']);
});

test('ambiguous or malformed provider result is never retried',async()=>{
  for(const mode of ['loss','malformed']){const f=fixture();f.setProvider(mode);
    await assert.rejects(f.coordinator.execute(input()),denial);
    f.setFence('observe');
    assert.equal((await f.coordinator.execute(input())).decision,'OBSERVE_ONLY');
    assert.equal(f.calls.filter(value=>value==='enable').length,1,mode);
    assert.equal(f.calls.filter(value=>value==='outcome').length,0,mode);
  }
});

test('outcome response loss retains acknowledgement but never repeats enable',async()=>{
  const f=fixture();f.setOutcome('loss');
  await assert.rejects(f.coordinator.execute(input()),denial);
  const replay=await f.coordinator.execute(input());
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(f.calls.filter(value=>value==='enable').length,1);
  assert.equal(f.calls.filter(value=>value==='outcome').length,2);
  assert.equal(f.fenceCalls(),2);
});

test('retained acknowledgement is exact-bound and can persist quarantine',async()=>{
  const quarantined=fixture();quarantined.setOutcome('quarantine');
  assert.equal((await quarantined.coordinator.execute(input())).decision,
    'QUARANTINE_ACTIVATION');
  const lost=fixture();lost.setOutcome('loss');
  await assert.rejects(lost.coordinator.execute(input()),denial);
  await assert.rejects(lost.coordinator.execute({...input(),activationAttemptId:'f'.repeat(64)}),
    denial);
  assert.equal(lost.calls.filter(value=>value==='enable').length,1);
});

test('concurrent execution has one provider call and one observer',async()=>{
  let fenceCalls=0,enableCalls=0;
  const setupFence={fenceActivation:async()=>{
    const call=++fenceCalls;await new Promise(resolve=>setImmediate(resolve));
    return {decision:call===1?'FENCE_ACTIVATION_ATTEMPT':'OBSERVE_ONLY',
      operationId:OP,setupId:SETUP};}};
  const authProvider={enableDisabledAccount:async()=>{enableCalls++;return {uid:UID,email:EMAIL,
    createdAt:CREATED,disabled:false};}};
  const outcomeAdapter={decide:async()=>({decision:'CONFIRM_LIMITED_SETUP_WINDOW',
    operationId:OP,setupId:SETUP,outcomeId:OUTCOME,setupWindowConfirmed:true})};
  const coordinator=createNewStaffEmailSetupActivationCoordinator({setupFence,authProvider,
    outcomeAdapter});
  const values=await Promise.all([coordinator.execute(input()),coordinator.execute(input())]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['CONFIRM_LIMITED_SETUP_WINDOW','OBSERVE_ONLY']);
  assert.equal(enableCalls,1);
});

test('coordinator is unwired and exposes no SDK link role retry worker or endpoint',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-activation-coordinator.js',
    import.meta.url),'utf8');
  for(const forbidden of ['firebase-admin','updateUser(', 'generatePasswordResetLink',
    'sendEmail','sendSms','onCall(', 'onRequest(','setInterval','setTimeout','role:',
    'accessLevel:'])assert.equal(source.includes(forbidden),false,forbidden);
  assert.match(source,/enableDisabledAccount/);
  assert.match(source,/pendingOutcomes/);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('new-staff-email-setup-activation-coordinator'),false);
});
