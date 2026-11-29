import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createPrivilegedSmsMfaController} from '../assets/js/security/privileged-sms-mfa.js';

const denied = error => error?.code === 'failed-precondition'
  && error.message === 'Privileged SMS MFA setup is unavailable.';
const phone = '+15165550123';
function setup(overrides = {}) {
  const calls = [];
  let time = 2_100_000_000;
  const adapter = {
    getRecoveryState: () => 'ready',
    readSetupEligibility: async session => { calls.push(['eligibility', session.uid]);
      return {uid:session.uid,role:'office',emailVerified:true,firstFactorRecent:true,setupOnly:true}; },
    reauthenticateFirstFactor: async session => { calls.push(['reauth', session.uid]);
      return {uid:session.uid,emailVerified:true,firstFactorRecent:true}; },
    sendEnrollmentCode: async input => { calls.push(['enrollment-send',input.phoneNumber]);
      return {verificationId:'enrollment-token',expiresAt:time+300}; },
    finishEnrollment: async input => { calls.push(['enrollment-finish',input.smsCode]);
      return {uid:input.session.uid,factorUid:'phone-factor',factorId:'phone',phoneNumber:phone}; },
    signOutAfterEnrollment: async session => { calls.push(['sign-out',session.uid]); },
    getChallengeResolver: async error => { calls.push(['resolver',error.code]);
      return {hints:[{uid:'phone-factor',factorId:'phone',phoneNumber:'+1******0123'}],session:{opaque:true}}; },
    sendChallengeCode: async input => { calls.push(['challenge-send',input.hint.uid,
      Object.hasOwn(input,'phoneNumber')]);return {verificationId:'challenge-token',expiresAt:time+300}; },
    resolveChallenge: async input => { calls.push(['challenge-finish',input.smsCode]);
      return {factorUid:input.hint.uid,factorId:'phone'}; },
    clearTransient: async () => { calls.push(['clear']); },
    ...overrides
  };
  return {calls,adapter,controller:createPrivilegedSmsMfaController({enabled:true,adapter,now:()=>time}),
    setTime:value=>{time=value;}};
}

test('feature is disabled by default and no page or production entrypoint imports it',async()=>{
  const controller=createPrivilegedSmsMfaController();
  assert.deepEqual(controller.view(),{phase:'disabled',maskedPhone:null,codeRequired:false});
  await assert.rejects(controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone}),denied);
  await assert.rejects(controller.beginChallenge({kind:'sign-in',error:{code:'auth/multi-factor-auth-required'}}),denied);
  assert.equal((await controller.cancel()).phase,'disabled');
  for(const path of ['projects.html','index.html','functions/index.js','functions-employee-link/index.js'])
    assert.equal(fs.readFileSync(new URL(`../${path}`,import.meta.url),'utf8').includes('privileged-sms-mfa'),false);
});

test('recovery state is required, fixed, fail-closed and cannot be cleared by cancel',async()=>{
  assert.throws(()=>setup({getRecoveryState:undefined}),denied);
  let state='ready';
  const env=setup({getRecoveryState:()=>state});
  state='reauthentication-required';
  assert.deepEqual(env.controller.view(),{phase:'reauthentication-required',maskedPhone:null,codeRequired:false});
  state='ready'; // An observed terminal boundary cannot be retracted by a port.
  assert.equal((await env.controller.cancel()).phase,'reauthentication-required');
  assert.equal((await env.controller.accountChanged()).phase,'reauthentication-required');
  await assert.rejects(env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone}),denied);
  await assert.rejects(env.controller.beginChallenge({kind:'sign-in',error:{code:'auth/multi-factor-auth-required'}}),denied);
  assert.equal(env.calls.some(row=>row[0]!=='clear'),false);
});

test('unavailable recovery observation hides code entry and denies mutations without exposing errors',async()=>{
  for(const unavailable of [()=>undefined,()=>({state:'ready'}),()=>{throw Error('private status');}]){
    let observe=()=> 'ready';
    const env=setup({getRecoveryState:()=>observe()});
    await env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
    observe=unavailable;
    assert.deepEqual(env.controller.view(),{phase:'blocked',maskedPhone:null,codeRequired:false});
    await assert.rejects(env.controller.confirmEnrollment({smsCode:'123456'}),denied);
    assert.equal(env.calls.some(row=>row[0]==='enrollment-finish'),false);
    await env.controller.cancel();
    await assert.rejects(env.controller.beginChallenge({kind:'sign-in',error:{code:'auth/multi-factor-auth-required'}}),denied);
  }
});

test('a recovery boundary observed after awaited challenge work prevents completion',async()=>{
  let state='ready';
  const env=setup({getRecoveryState:()=>state,
    resolveChallenge:async()=>{
      state='reauthentication-required';
      return {factorUid:'phone-factor',factorId:'phone'};
    }});
  await env.controller.beginChallenge({kind:'fresh-reauth',error:{code:'auth/multi-factor-auth-required'}});
  await assert.rejects(env.controller.confirmChallenge({smsCode:'123456'}),denied);
  assert.deepEqual(env.controller.view(),{phase:'reauthentication-required',maskedPhone:null,codeRequired:false});
  assert.equal((await env.controller.cancel()).phase,'reauthentication-required');
});

test('setup requires privileged setup-only eligibility and first-factor reauth, not Employee registration',async()=>{
  for(const eligibility of [{uid:'user-1',role:'employee',emailVerified:true,firstFactorRecent:true,setupOnly:true},
    {uid:'user-1',role:'admin',emailVerified:false,firstFactorRecent:true,setupOnly:true},
    {uid:'user-1',role:'admin',emailVerified:true,firstFactorRecent:false,setupOnly:true},
    {uid:'user-1',role:'admin',emailVerified:true,firstFactorRecent:true,setupOnly:false}]){
    const env=setup({readSetupEligibility:async()=>eligibility});
    await assert.rejects(env.controller.beginEnrollment({session:{uid:'user-1'},phoneNumber:phone}),denied);
    assert.equal(env.controller.view().phase,'idle');
    assert.equal(env.calls.some(row=>row[0]==='enrollment-send'),false);
  }
  const env=setup({reauthenticateFirstFactor:async()=>({uid:'other',emailVerified:true,firstFactorRecent:true})});
  await assert.rejects(env.controller.beginEnrollment({session:{uid:'user-1'},phoneNumber:phone}),denied);
  assert.equal(env.calls.some(row=>row[0]==='enrollment-send'),false);
});

test('SMS enrollment retains only a masked view and requires a later MFA sign-in',async()=>{
  const env=setup(),session={uid:'admin-1'};
  assert.deepEqual(await env.controller.beginEnrollment({session,phoneNumber:phone}),
    {phase:'enrollment-code',maskedPhone:'•••0123',codeRequired:true});
  assert.equal(JSON.stringify(env.controller.view()).includes(phone),false);
  assert.deepEqual(await env.controller.confirmEnrollment({smsCode:'123456'}),
    {phase:'sign-in-required',maskedPhone:null,codeRequired:false});
  assert.ok(env.calls.some(row=>row[0]==='sign-out'));
  assert.equal(JSON.stringify(env.controller.view()).includes('verifiedMfa'),false);
  assert.equal(env.calls.some(row=>row[0]==='role-write'),false);
});

test('phone views use printable Unicode bullets for enrollment and masked challenge hints',async()=>{
  const env=setup();
  const enrollment=await env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  await env.controller.cancel();
  const challenge=await env.controller.beginChallenge({kind:'sign-in',
    error:{code:'auth/multi-factor-auth-required'}});
  for(const view of [enrollment,challenge]){
    assert.equal(view.maskedPhone,'\u2022\u2022\u20220123');
    assert.equal(/[\u0000-\u001f\u007f-\u009f]/u.test(view.maskedPhone),false);
    assert.equal(view.maskedPhone.includes(phone),false);
  }
});

test('challenge uses the enrolled phone hint, never a caller-supplied replacement number',async()=>{
  const env=setup(),error={code:'auth/multi-factor-auth-required'};
  assert.deepEqual(await env.controller.beginChallenge({kind:'sign-in',error}),
    {phase:'challenge-code',maskedPhone:'•••0123',codeRequired:true});
  assert.deepEqual(env.calls.find(row=>row[0]==='challenge-send'),['challenge-send','phone-factor',false]);
  assert.deepEqual(await env.controller.confirmChallenge({smsCode:'654321'}),
    {status:'CHALLENGE_COMPLETE',kind:'sign-in'});
  assert.deepEqual(env.controller.view(),{phase:'challenge-complete',maskedPhone:null,codeRequired:false});
  await env.controller.cancel();
  await env.controller.beginChallenge({kind:'fresh-reauth',error});
  assert.deepEqual(await env.controller.confirmChallenge({smsCode:'123456'}),
    {status:'CHALLENGE_COMPLETE',kind:'fresh-reauth'});
  assert.equal(JSON.stringify(env.controller.view()).includes('freshMfa'),false);
});

test('unsupported or ambiguous enrolled factor and malformed challenge fail closed',async()=>{
  for(const resolver of [
    {hints:[{uid:'totp',factorId:'totp',phoneNumber:phone}],session:{}},
    {hints:[{uid:'one',factorId:'phone',phoneNumber:phone},{uid:'two',factorId:'phone',phoneNumber:phone}],session:{}},
    {hints:[{uid:'one',factorId:'phone',phoneNumber:phone}],session:{},phoneNumber:'+15550000000'}
  ]){
    const env=setup({getChallengeResolver:async()=>resolver});
    await assert.rejects(env.controller.beginChallenge({kind:'sign-in',
      error:{code:'auth/multi-factor-auth-required'}}),denied);
    assert.equal(env.calls.some(row=>row[0]==='challenge-send'),false);
    assert.equal(env.controller.view().phase,'idle');
  }
  const env=setup();
  await assert.rejects(env.controller.beginChallenge({kind:'sign-in',error:{code:'auth/wrong-password'}}),denied);
  await assert.rejects(env.controller.beginChallenge({kind:'sign-in',
    error:{code:'auth/multi-factor-auth-required'},phoneNumber:'+15550000000'}),denied);
  assert.equal(env.calls.some(row=>row[0]==='challenge-send'),false);
});

test('enrollment and challenge reject a provider result for the wrong account or factor',async()=>{
  for(const result of [
    {uid:'other-account',factorUid:'phone-factor',factorId:'phone',phoneNumber:phone},
    {uid:'admin-1',factorUid:'phone-factor',factorId:'totp',phoneNumber:phone},
    {uid:'admin-1',factorUid:'phone-factor',factorId:'phone',phoneNumber:'+15165550999'}
  ]){
    const env=setup({finishEnrollment:async()=>result});
    await env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
    await assert.rejects(env.controller.confirmEnrollment({smsCode:'123456'}),denied);
    assert.equal(env.calls.some(row=>row[0]==='sign-out'),false);
    assert.deepEqual(env.controller.view(),{phase:'idle',maskedPhone:null,codeRequired:false});
  }
  const env=setup({resolveChallenge:async()=>({factorUid:'other-factor',factorId:'phone'})});
  await env.controller.beginChallenge({kind:'sign-in',error:{code:'auth/multi-factor-auth-required'}});
  await assert.rejects(env.controller.confirmChallenge({smsCode:'123456'}),denied);
  assert.deepEqual(env.controller.view(),{phase:'idle',maskedPhone:null,codeRequired:false});
});

test('cancel, account switch, expiry and provider error clear transient enrollment/challenge state',async()=>{
  const env=setup();
  await env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  await env.controller.accountChanged();
  assert.deepEqual(env.controller.view(),{phase:'idle',maskedPhone:null,codeRequired:false});
  await env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  env.setTime(2_100_000_300);
  await assert.rejects(env.controller.confirmEnrollment({smsCode:'123456'}),denied);
  assert.equal(env.controller.view().phase,'idle');
  const challenge=setup({resolveChallenge:async()=>{throw Error('secret provider failure');}});
  await challenge.controller.beginChallenge({kind:'sign-in',error:{code:'auth/multi-factor-auth-required'}});
  await assert.rejects(challenge.controller.confirmChallenge({smsCode:'123456'}),denied);
  assert.deepEqual(challenge.controller.view(),{phase:'idle',maskedPhone:null,codeRequired:false});
  assert.ok(challenge.calls.some(row=>row[0]==='clear'));
});

test('an account switch invalidates an in-flight setup before it can send SMS',async()=>{
  let release;
  const gate=new Promise(resolve=>{release=resolve;});
  const env=setup({readSetupEligibility:async()=>{await gate;return {
    uid:'admin-1',role:'admin',emailVerified:true,firstFactorRecent:true,setupOnly:true};}});
  const first=env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  assert.equal(env.controller.view().phase,'sending-enrollment');
  await env.controller.accountChanged();
  release();
  await assert.rejects(first,denied);
  assert.equal(env.calls.some(row=>row[0]==='enrollment-send'),false);
  assert.deepEqual(env.controller.view(),{phase:'idle',maskedPhone:null,codeRequired:false});
});

test('late canceled sends clear only their own transient resources',async()=>{
  let release,entered;
  const gate=new Promise(resolve=>{release=resolve;});
  const sendStarted=new Promise(resolve=>{entered=resolve;});
  const resources=new Map(),cleanups=[];
  const env=setup({
    sendEnrollmentCode:async({flowId})=>{
      if(flowId===0){entered();await gate;}
      resources.set(flowId,'captcha');
      return {verificationId:`token-${flowId}`,expiresAt:2_100_000_300};
    },
    clearTransient:async({flowId})=>{cleanups.push(flowId);resources.delete(flowId);}
  });
  const canceled=env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  await sendStarted;
  await env.controller.accountChanged();
  await env.controller.beginEnrollment({session:{uid:'admin-2'},phoneNumber:phone});
  release();
  await assert.rejects(canceled,denied);
  assert.deepEqual([...resources.keys()],[1]);
  assert.deepEqual(cleanups,[0,0]);
  assert.equal(env.controller.view().phase,'enrollment-code');
});

test('challenge completion denies when cleanup fails or is superseded',async()=>{
  const failedCleanup=setup({clearTransient:async()=>{throw Error('private cleanup error');}});
  await failedCleanup.controller.beginChallenge({kind:'sign-in',
    error:{code:'auth/multi-factor-auth-required'}});
  await assert.rejects(failedCleanup.controller.confirmChallenge({smsCode:'123456'}),denied);
  assert.equal(failedCleanup.controller.view().phase,'blocked');

  let release,entered;
  const gate=new Promise(resolve=>{release=resolve;});
  const started=new Promise(resolve=>{entered=resolve;});
  let clears=0;
  const superseded=setup({clearTransient:async()=>{if(++clears===1){entered();await gate;}}});
  await superseded.controller.beginChallenge({kind:'sign-in',
    error:{code:'auth/multi-factor-auth-required'}});
  const completion=superseded.controller.confirmChallenge({smsCode:'123456'});
  await started;
  const switched=superseded.controller.accountChanged();
  release();
  await switched;
  await assert.rejects(completion,denied);
  assert.deepEqual(superseded.controller.view(),{phase:'idle',maskedPhone:null,codeRequired:false});
});

test('enrollment completion cannot return a newer flow view after cancellation',async()=>{
  let release,entered;
  const gate=new Promise(resolve=>{release=resolve;});
  const started=new Promise(resolve=>{entered=resolve;});
  let clears=0;
  const env=setup({clearTransient:async()=>{if(++clears===1){entered();await gate;}}});
  await env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  const completion=env.controller.confirmEnrollment({smsCode:'123456'});
  await started;
  const switched=env.controller.accountChanged();
  release();
  await switched;
  await assert.rejects(completion,denied);
  assert.deepEqual(env.controller.view(),{phase:'idle',maskedPhone:null,codeRequired:false});
});

test('failed transient cleanup blocks another flow until cleanup succeeds',async()=>{
  let fail=true;
  const resources=new Map([[0,'captcha']]),cleanups=[];
  const env=setup({clearTransient:async({flowId})=>{
    cleanups.push(flowId);
    if(fail && flowId===0)throw Error('private cleanup error');
    resources.delete(flowId);
  }});
  await env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  await env.controller.cancel();
  assert.equal(env.controller.view().phase,'blocked');
  assert.deepEqual([...resources.keys()],[0]);
  await assert.rejects(env.controller.beginChallenge({kind:'sign-in',
    error:{code:'auth/multi-factor-auth-required'}}),denied);
  fail=false;
  await env.controller.cancel();
  assert.deepEqual(cleanups,[0,0,1]);
  assert.equal(resources.size,0);
  assert.equal(env.controller.view().phase,'idle');
});

test('failed late-flow cleanup remains debt without overwriting the newer flow',async()=>{
  let release,entered;
  const gate=new Promise(resolve=>{release=resolve;});
  const sendStarted=new Promise(resolve=>{entered=resolve;});
  const resources=new Map(),cleanups=[];
  let failOld=true;
  const env=setup({
    sendEnrollmentCode:async({flowId})=>{
      if(flowId===0){entered();await gate;}
      resources.set(flowId,'captcha');
      return {verificationId:`token-${flowId}`,expiresAt:2_100_000_300};
    },
    clearTransient:async({flowId})=>{
      cleanups.push(flowId);
      if(flowId===0 && failOld && resources.has(0))throw Error('private cleanup error');
      resources.delete(flowId);
    }
  });
  const canceled=env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  await sendStarted;
  await env.controller.accountChanged();
  await env.controller.beginEnrollment({session:{uid:'admin-2'},phoneNumber:phone});
  release();
  await assert.rejects(canceled,denied);
  assert.equal(env.controller.view().phase,'enrollment-code');
  assert.deepEqual([...resources.keys()],[1,0]);
  await assert.rejects(env.controller.confirmEnrollment({smsCode:'123456'}),denied);
  await env.controller.accountChanged();
  assert.equal(env.controller.view().phase,'blocked');
  assert.deepEqual([...resources.keys()],[0]);
  failOld=false;
  await env.controller.cancel();
  assert.equal(env.controller.view().phase,'idle');
  assert.equal(resources.size,0);
  assert.deepEqual(cleanups,[0,0,0,1,0,2]);
});

test('late cleanup debt is visibly blocked when no newer flow is active',async()=>{
  let release,entered;
  const gate=new Promise(resolve=>{release=resolve;});
  const sendStarted=new Promise(resolve=>{entered=resolve;});
  const resources=new Map();
  let failLate=true;
  const env=setup({
    sendEnrollmentCode:async({flowId})=>{
      entered();await gate;
      resources.set(flowId,'captcha');
      return {verificationId:'late-token',expiresAt:2_100_000_300};
    },
    clearTransient:async({flowId})=>{
      if(flowId===0 && failLate && resources.has(0))throw Error('late cleanup failed');
      resources.delete(flowId);
    }
  });
  const canceled=env.controller.beginEnrollment({session:{uid:'admin-1'},phoneNumber:phone});
  await sendStarted;
  await env.controller.cancel();
  release();
  await assert.rejects(canceled,denied);
  assert.equal(env.controller.view().phase,'blocked');
  await assert.rejects(env.controller.beginEnrollment({session:{uid:'admin-2'},phoneNumber:phone}),denied);
  failLate=false;
  await env.controller.cancel();
  assert.equal(env.controller.view().phase,'idle');
  assert.equal(resources.size,0);
});
