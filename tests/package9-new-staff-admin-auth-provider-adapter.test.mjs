import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createNewStaffAdminAuthProviderAdapter}=require(
  '../functions-account-admin/new-staff-admin-auth-provider-adapter.js');
const {createNewStaffDisabledOriginCreationCoordinator}=require(
  '../functions-account-admin/new-staff-disabled-origin-creation-coordinator.js');
const {createNewStaffEmailSetupActivationCoordinator}=require(
  '../functions-account-admin/new-staff-email-setup-activation-coordinator.js');

const OP='a'.repeat(64),SETUP='b'.repeat(64),ATTEMPT='c'.repeat(64);
const UID=`staff_${'d'.repeat(48)}`,EMAIL='new@example.com',CREATED=1_800_000_000_000;
const denial={code:'permission-denied'};
const clone=value=>structuredClone(value);
function user({uid=UID,email=EMAIL,createdAt=CREATED,disabled=true,emailVerified=false,
  factors=[]}={}){const value={uid,email,disabled,emailVerified,
    metadata:{creationTime:new Date(createdAt).toISOString()}};
  if(factors.length>0)value.multiFactor={enrolledFactors:factors};return value;}
function provider({createValue=user(),updateValue=user({disabled:false}),getValue=user(),
  createError=null,updateError=null,getError=null}={}){
  const calls=[];const auth={createUser:async input=>{calls.push(['createUser',clone(input)]);
      if(createError)throw Error(createError);return clone(createValue);},
    updateUser:async(uid,input)=>{calls.push(['updateUser',uid,clone(input)]);
      if(updateError)throw Error(updateError);return clone(updateValue);},
    getUser:async uid=>{calls.push(['getUser',uid]);if(getError)throw Error(getError);
      return clone(getValue);}};
  return {calls,adapter:createNewStaffAdminAuthProviderAdapter({auth})};
}

test('maps exact create enable and UID read to minimized evidence',async()=>{
  const p=provider();
  assert.deepEqual(await p.adapter.createDisabled({uid:UID,email:EMAIL,disabled:true}),
    {uid:UID,email:EMAIL,createdAt:CREATED,disabled:true});
  assert.deepEqual(await p.adapter.enableDisabledAccount({uid:UID,email:EMAIL,disabled:false}),
    {uid:UID,email:EMAIL,createdAt:CREATED,disabled:false});
  assert.deepEqual(await p.adapter.getCurrent(UID),{uid:UID,email:EMAIL,createdAt:CREATED,
    disabled:true,emailVerified:false,enrolledFactors:[]});
  assert.deepEqual(p.calls,[['createUser',{uid:UID,email:EMAIL,emailVerified:false,disabled:true}],
    ['updateUser',UID,{disabled:false}],['getUser',UID]]);
});

test('sanitizes one phone factor and rejects malformed factor evidence',async()=>{
  const valid=provider({getValue:user({factors:[{uid:'phone-factor',factorId:'phone',
    phoneNumber:'+15555550123',displayName:'private'}]})});
  assert.deepEqual((await valid.adapter.getCurrent(UID)).enrolledFactors,
    [{uid:'phone-factor',factorId:'phone'}]);
  for(const factors of [[{uid:'phone-factor',factorId:'totp'}],[{factorId:'phone'}],null]){
    const value=user();value.multiFactor={enrolledFactors:factors};
    await assert.rejects(provider({getValue:value}).adapter.getCurrent(UID),denial);}
});

test('wrong identity state timestamp or malformed provider records deny',async()=>{
  const cases=[
    {createValue:user({uid:'other'})},{createValue:user({email:'other@example.com'})},
    {createValue:user({disabled:false})},{createValue:{...user(),metadata:{creationTime:'bad'}}},
    {createValue:{...user(),multiFactor:null}},{createValue:user({emailVerified:true})},
    {createValue:user({factors:[{uid:'phone-factor',factorId:'phone'}]})},
  ];
  for(const options of cases)await assert.rejects(provider(options).adapter.createDisabled({
    uid:UID,email:EMAIL,disabled:true}),denial);
  await assert.rejects(provider({getValue:user({uid:'other'})}).adapter.getCurrent(UID),denial);
});

test('thrown or ambiguous provider results deny once without retry search or delete',async()=>{
  for(const [method,options,request] of [
    ['createDisabled',{createError:'ambiguous'},{uid:UID,email:EMAIL,disabled:true}],
    ['enableDisabledAccount',{updateError:'ambiguous'},{uid:UID,email:EMAIL,disabled:false}],
    ['getCurrent',{getError:'ambiguous'},UID],
  ]){const p=provider(options);await assert.rejects(p.adapter[method](request),denial);
    assert.equal(p.calls.length,1);}
});

test('existing creation coordinator enforces one provider create across observation replay',
  async()=>{
    const p=provider();let fenced=false,receipt=null,finalized=false;
    const reservation={reserve:async()=>({decision:'OBSERVE_ONLY',operationId:OP,targetUid:UID})};
    const fence={acquire:async()=>fenced
        ?{decision:'OBSERVE_ONLY',operationId:OP,targetUid:UID}
        :(fenced=true,{decision:'FENCE_CREATION',operationId:OP,targetUid:UID,
          targetEmail:EMAIL,ticket:{}}),
      authorizeCreateOnce:async()=>({decision:'AUTHORIZE_CREATE_ONCE',operationId:OP,
        targetUid:UID,targetEmail:EMAIL})};
    const receiptAuthority={persistDirectAcknowledgement:async({providerAcknowledgement})=>
      (receipt={decision:'PERSIST_CREATE_RECEIPT',operationId:OP,targetUid:UID,
        receiptHash:'e'.repeat(64),createReceipt:{source:'acknowledged-createUser-result',
          operationId:OP,uid:UID,email:EMAIL,authCreatedAt:providerAcknowledgement.createdAt}}),
    readExact:async()=>({...receipt,decision:'OBSERVE_ONLY'})};
    const finalizer={finalize:async()=>({decision:finalized?'OBSERVE_ONLY'
      :(finalized=true,'CONFIRM_DISABLED_ORIGIN'),operationId:OP,targetUid:UID})};
    const coordinator=createNewStaffDisabledOriginCreationCoordinator({reservation,fence,
      authProvider:p.adapter,receiptAuthority,finalizer});
    await coordinator.execute({issuer:{uid:'admin-1'}});
    await coordinator.execute({issuer:{uid:'admin-1'}});
    assert.equal(p.calls.filter(call=>call[0]==='createUser').length,1);
    assert.equal(p.calls.some(call=>call[0]==='updateUser'),false);
  });

test('existing activation coordinator enforces one provider enable across replay',async()=>{
  const p=provider(),input={operationId:OP,issuer:{uid:'admin-1',email:'admin@example.com',
      role:'admin',factorType:'phone',factorUid:'phone-factor',authTime:1_800_000_000},
    createReceipt:{source:'acknowledged-createUser-result',operationId:OP,uid:UID,email:EMAIL,
      authCreatedAt:CREATED},invitationSecret:'S'.repeat(43),activationAttemptId:ATTEMPT};
  let calls=0;const setupFence={fenceActivation:async()=>({decision:++calls===1
      ?'FENCE_ACTIVATION_ATTEMPT':'OBSERVE_ONLY',operationId:OP,setupId:SETUP})};
  const outcomeAdapter={decide:async()=>({decision:'CONFIRM_LIMITED_SETUP_WINDOW',
    operationId:OP,setupId:SETUP,outcomeId:'f'.repeat(64),setupWindowConfirmed:true})};
  const coordinator=createNewStaffEmailSetupActivationCoordinator({setupFence,
    authProvider:p.adapter,outcomeAdapter});
  await coordinator.execute(input);await coordinator.execute(input);
  assert.equal(p.calls.filter(call=>call[0]==='updateUser').length,1);
  assert.equal(p.calls.some(call=>call[0]==='createUser'),false);
});

test('activation coordinator rejects provider-mapped creation timestamp drift',async()=>{
  const p=provider({updateValue:user({createdAt:CREATED+1,disabled:false})});
  const input={operationId:OP,issuer:{uid:'admin-1',email:'admin@example.com',role:'admin',
      factorType:'phone',factorUid:'phone-factor',authTime:1_800_000_000},
    createReceipt:{source:'acknowledged-createUser-result',operationId:OP,uid:UID,email:EMAIL,
      authCreatedAt:CREATED},invitationSecret:'S'.repeat(43),activationAttemptId:ATTEMPT};
  let calls=0;const setupFence={fenceActivation:async()=>({decision:++calls===1
      ?'FENCE_ACTIVATION_ATTEMPT':'OBSERVE_ONLY',operationId:OP,setupId:SETUP})};
  const outcomeAdapter={decide:async()=>assert.fail()};
  const coordinator=createNewStaffEmailSetupActivationCoordinator({setupFence,
    authProvider:p.adapter,outcomeAdapter});
  await assert.rejects(coordinator.execute(input),denial);
  assert.equal(p.calls.filter(call=>call[0]==='updateUser').length,1);
});

test('provider mapper is unwired and exposes no lookup search delete role or retry surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-admin-auth-provider-adapter.js',import.meta.url),'utf8');
  for(const forbidden of ['firebase-admin','getUserByEmail','listUsers','deleteUser','setCustomUserClaims',
    'revokeRefreshTokens','onCall(','onRequest(','while (','for ('])
    assert.equal(source.includes(forbidden),false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('new-staff-admin-auth-provider-adapter'),false);
});
