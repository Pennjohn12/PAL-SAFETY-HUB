import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createNewStaffDisabledOriginCreationCoordinator}=require(
  '../functions-account-admin/new-staff-disabled-origin-creation-coordinator.js');
const OP='a'.repeat(64),UID=`staff_${'b'.repeat(48)}`,EMAIL='new@example.com',CREATED=1_800_000_000_000;
const denial={code:'permission-denied'};
function fixture(){
  const calls=[],createInputs=[],ticket=Object.freeze({});let reserveDecision='CREATE_RESERVATION';
  let reserveUid=UID,acquireDecision='FENCE_CREATION',createMode='ok',currentMode='ok';
  let finalizeMode='ok',durableReceipt=null;
  const reservation={reserve:async input=>{calls.push('reserve');return {decision:reserveDecision,
    operationId:OP,targetUid:reserveUid};}};
  const fence={acquire:async()=>{calls.push('acquire');if(acquireDecision==='denied')
      throw Error('deadline');return acquireDecision==='OBSERVE_ONLY'
    ?{decision:'OBSERVE_ONLY',operationId:OP}:{decision:'FENCE_CREATION',operationId:OP,
      targetUid:UID,targetEmail:EMAIL,ticket};},authorizeCreateOnce:async()=>{
      calls.push('authorize');return {decision:'AUTHORIZE_CREATE_ONCE',operationId:OP,
        targetUid:UID,targetEmail:EMAIL};}};
  const authProvider={createDisabled:async input=>{calls.push('create');createInputs.push(input);
      if(createMode==='malformed')return {uid:'wrong',email:EMAIL,createdAt:CREATED};
      if(createMode!=='ok')throw Error(createMode);return {uid:UID,email:EMAIL,createdAt:CREATED,
        disabled:true};},
    getCurrent:async()=>{calls.push('current');if(currentMode==='read-fail')throw Error(currentMode);
      const value={uid:UID,email:EMAIL,createdAt:CREATED,disabled:true,emailVerified:false,
        enrolledFactors:[]};
      if(currentMode==='malformed'||currentMode==='disabled-drift')value.disabled=false;
      if(currentMode==='email-drift')value.email='changed@example.com';
      if(currentMode==='uid-drift')value.uid=`staff_${'c'.repeat(48)}`;
      if(currentMode==='time-drift')value.createdAt++;
      if(currentMode==='factor-drift')value.enrolledFactors=['factor'];
      return value;}};
  const receiptAuthority={persistDirectAcknowledgement:async({operationId,
      providerAcknowledgement})=>{calls.push('receipt-persist');durableReceipt={
        decision:'PERSIST_CREATE_RECEIPT',operationId,targetUid:providerAcknowledgement.uid,
        receiptHash:'f'.repeat(64),createReceipt:{source:'acknowledged-createUser-result',
          operationId,uid:providerAcknowledgement.uid,email:providerAcknowledgement.email,
          authCreatedAt:providerAcknowledgement.createdAt}};return durableReceipt;},
    readExact:async()=>{calls.push('receipt-read');if(!durableReceipt)throw Error('absent');
      return {...durableReceipt,decision:'OBSERVE_ONLY'};}};
  const finalizer={finalize:async evidence=>{calls.push('finalize');
      if(finalizeMode==='loss'){finalizeMode='observe';throw Error('response loss');}
      const decision=finalizeMode==='observe'?'OBSERVE_ONLY':'CONFIRM_DISABLED_ORIGIN';
      finalizeMode='observe';return {decision,
        operationId:OP,targetUid:UID};}};
  const coordinator=createNewStaffDisabledOriginCreationCoordinator({reservation,fence,
    authProvider,receiptAuthority,finalizer});
  const input={issuer:{uid:'admin-1'}};
  return {coordinator,calls,createInputs,input,setReserve:v=>reserveDecision=v,
    setReserveUid:v=>reserveUid=v,
    setAcquire:v=>acquireDecision=v,
    setCreate:v=>createMode=v,setCurrent:v=>currentMode=v,setFinalize:v=>finalizeMode=v};
}

test('one ticket permits exactly one disabled create then verified finalization',async()=>{
  const f=fixture();const value=await f.coordinator.execute(f.input);
  assert.equal(value.decision,'CONFIRM_DISABLED_ORIGIN');
  assert.deepEqual(f.calls,['reserve','acquire','authorize','create','receipt-persist','current',
    'finalize']);
  assert.deepEqual(f.createInputs,[{uid:UID,email:EMAIL,disabled:true}]);
});

test('concurrent observation and same-key replay never issue a second create',async()=>{
  const f=fixture();await f.coordinator.execute(f.input);f.setReserve('OBSERVE_ONLY');
  f.setAcquire('OBSERVE_ONLY');const replay=await f.coordinator.execute(f.input);
  assert.equal(replay.decision,'OBSERVE_ONLY');assert.equal(f.calls.filter(x=>x==='create').length,1);
});

test('concurrent same-key executions have one ticket owner and one observer',async()=>{
  let fenceCalls=0,createCalls=0;
  const reservation={reserve:async()=>({decision:'OBSERVE_ONLY',operationId:OP,targetUid:UID})};
  const fence={acquire:async()=>++fenceCalls===1
    ?{decision:'FENCE_CREATION',operationId:OP,targetUid:UID,targetEmail:EMAIL,ticket:{}}
    :{decision:'OBSERVE_ONLY',operationId:OP},
  authorizeCreateOnce:async()=>({decision:'AUTHORIZE_CREATE_ONCE',operationId:OP,
    targetUid:UID,targetEmail:EMAIL})};
  const authProvider={createDisabled:async()=>{createCalls++;return {uid:UID,email:EMAIL,
    createdAt:CREATED,disabled:true};},getCurrent:async()=>({uid:UID,email:EMAIL,createdAt:CREATED,
    disabled:true,emailVerified:false,enrolledFactors:[]})};
  let receipt=null,finalizeCalls=0;
  const receiptAuthority={persistDirectAcknowledgement:async({operationId,
      providerAcknowledgement})=>{receipt={decision:'PERSIST_CREATE_RECEIPT',operationId,
        targetUid:UID,receiptHash:'f'.repeat(64),createReceipt:{
          source:'acknowledged-createUser-result',operationId,uid:UID,email:EMAIL,
          authCreatedAt:providerAcknowledgement.createdAt}};return receipt;},
    readExact:async()=>{for(let i=0;i<5&&!receipt;i++)await new Promise(r=>setImmediate(r));
      if(!receipt)throw Error('absent');return {...receipt,decision:'OBSERVE_ONLY'};}};
  const finalizer={finalize:async()=>({decision:++finalizeCalls===1
      ?'CONFIRM_DISABLED_ORIGIN':'OBSERVE_ONLY',operationId:OP,targetUid:UID})};
  const coordinator=createNewStaffDisabledOriginCreationCoordinator({reservation,fence,
    authProvider,receiptAuthority,finalizer});
  const values=await Promise.all([coordinator.execute({issuer:{uid:'admin-1'}}),
    coordinator.execute({issuer:{uid:'admin-1'}})]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['CONFIRM_DISABLED_ORIGIN','OBSERVE_ONLY']);assert.equal(createCalls,1);
});

test('ambiguous create response and explicit collision never retry or inspect Auth',async()=>{
  for(const mode of ['response-lost','already-exists']){const f=fixture();f.setCreate(mode);
    await assert.rejects(f.coordinator.execute(f.input),denial);f.setReserve('OBSERVE_ONLY');
    f.setAcquire('OBSERVE_ONLY');await assert.rejects(f.coordinator.execute(f.input),denial);
    assert.equal(f.calls.filter(x=>x==='create').length,1);
    assert.equal(f.calls.filter(x=>x==='current').length,0);}
});

test('issuer drift or deadline denial before authorization never calls provider',async()=>{
  for(const stage of ['acquire','authorize']){const f=fixture();
    if(stage==='acquire')f.setAcquire('denied');
    else f.setAcquire('FENCE_CREATION');
    if(stage==='authorize'){
      // Replace the coordinator with a fence whose final authority check denies.
      const reservation={reserve:async()=>({decision:'CREATE_RESERVATION',operationId:OP,targetUid:UID})};
      const fence={acquire:async()=>({decision:'FENCE_CREATION',operationId:OP,targetUid:UID,
        targetEmail:EMAIL,ticket:{}}),authorizeCreateOnce:async()=>{throw Error('issuer drift');}};
      const authProvider={createDisabled:async()=>assert.fail(),getCurrent:async()=>assert.fail()};
      const receiptAuthority={persistDirectAcknowledgement:async()=>assert.fail(),
        readExact:async()=>assert.fail()};
      const finalizer={finalize:async()=>assert.fail()};
      const coordinator=createNewStaffDisabledOriginCreationCoordinator({reservation,fence,
        authProvider,receiptAuthority,finalizer});await assert.rejects(
          coordinator.execute(f.input),denial);
    }else await assert.rejects(f.coordinator.execute(f.input),denial);
    assert.equal(f.calls.filter(x=>x==='create').length,0);}
});

test('malformed acknowledgement or Auth snapshot cannot reach finalizer',async()=>{
  const badReceipt=fixture();badReceipt.setCreate('malformed');
  await assert.rejects(badReceipt.coordinator.execute(badReceipt.input),denial);
  const badCurrent=fixture();badCurrent.setCurrent('malformed');
  await assert.rejects(badCurrent.coordinator.execute(badCurrent.input),denial);
  assert.equal(badReceipt.calls.includes('finalize'),false);
  assert.equal(badCurrent.calls.includes('finalize'),false);
});

test('finalization response loss retries only finalization in the same process',async()=>{
  const f=fixture();f.setFinalize('loss');await assert.rejects(f.coordinator.execute(f.input),denial);
  f.setReserve('OBSERVE_ONLY');const replay=await f.coordinator.execute(f.input);
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(f.calls.filter(x=>x==='create').length,1);
  assert.equal(f.calls.filter(x=>x==='finalize').length,2);
});

test('every finalization retry re-reads target Auth and stale or failed reads deny',async()=>{
  for(const drift of ['disabled-drift','email-drift','uid-drift','time-drift','factor-drift',
    'read-fail']){
    const f=fixture();f.setFinalize('loss');
    await assert.rejects(f.coordinator.execute(f.input),denial);
    f.setReserve('OBSERVE_ONLY');f.setCurrent(drift);
    await assert.rejects(f.coordinator.execute(f.input),denial);
    assert.equal(f.calls.filter(x=>x==='create').length,1,drift);
    assert.equal(f.calls.filter(x=>x==='current').length,2,drift);
    assert.equal(f.calls.filter(x=>x==='finalize').length,1,drift);
  }
});

test('pending receipt is bound to replay reservation target UID',async()=>{
  const f=fixture();f.setFinalize('loss');await assert.rejects(f.coordinator.execute(f.input),denial);
  f.setReserve('OBSERVE_ONLY');f.setReserveUid(`staff_${'d'.repeat(48)}`);
  await assert.rejects(f.coordinator.execute(f.input),denial);
  assert.equal(f.calls.filter(x=>x==='create').length,1);
  assert.equal(f.calls.filter(x=>x==='current').length,1);
  assert.equal(f.calls.filter(x=>x==='finalize').length,1);
});

test('coordinator is unwired and has no lookup, enablement, deletion or recovery surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-disabled-origin-creation-coordinator.js',
    import.meta.url),'utf8');
  for(const forbidden of ['firebase-admin','createUser(', 'getUser(', 'getUserByEmail(',
    'updateUser(', 'deleteUser(', 'sendEmail', 'sendSms', 'onCall(', 'onRequest('])
    assert.equal(source.includes(forbidden),false,forbidden);
  assert.match(source,/createDisabled/);assert.match(source,/disabled:true/);
  assert.match(source,/pendingFinalization/);
});
