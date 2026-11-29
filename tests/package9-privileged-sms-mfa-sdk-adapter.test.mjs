import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createPrivilegedSmsMfaController} from '../assets/js/security/privileged-sms-mfa.js';
import {createPrivilegedSmsMfaSdkAdapter} from '../assets/js/security/privileged-sms-mfa-sdk-adapter.js';
import {createPrivilegedSmsFirstFactorProvider} from '../assets/js/security/privileged-sms-first-factor.js';

const denied = error => error?.code === 'failed-precondition';
const phone = '+15165550123';
const errorFor = operationType => ({code:'auth/multi-factor-auth-required',
  customData:{operationType,appName:'PAL'}});
function deferred() {
  let release,reject;
  const promise=new Promise((resolve,no)=>{release=resolve;reject=no;});
  return {promise,release,reject};
}
function fixture(overrides={}) {
  const user={uid:'admin-1',emailVerified:true};
  const auth={name:'PAL',currentUser:user};
  const calls=[];
  const state={factors:[],verifiers:[],sent:[],enrollGate:null,sendGate:null,
    verifierGate:null,resolveGate:null,failClear:false,signInUser:{uid:'admin-1'},currentAfterResolve:null,
    verifierEntered:deferred(),sendEntered:deferred(),enrollEntered:deferred(),resolveEntered:deferred()};
  class PhoneAuthProvider {
    constructor(boundAuth){assert.equal(boundAuth,auth);}
    async verifyPhoneNumber(options,verifier){
      calls.push(['send',options]);
      state.sent.push(options);
      state.sendEntered.release();
      assert.ok(state.verifiers.includes(verifier));
      if(state.sendGate)await state.sendGate.promise;
      if(Object.hasOwn(state,'sendResult'))return state.sendResult;
      return `verification-${state.sent.length}`;
    }
    static credential(verificationId,smsCode){return {verificationId,smsCode};}
  }
  const sdk={
    PhoneAuthProvider,
    PhoneMultiFactorGenerator:{assertion:credential=>({credential})},
    multiFactor:boundUser=>{
      assert.equal(boundUser,user);
      return {enrolledFactors:state.factors,getSession:async()=>({enrollSession:true}),
        enroll:async assertion=>{
          calls.push(['enroll',assertion.credential.smsCode]);
          state.enrollEntered.release();
          if(state.enrollGate)await state.enrollGate.promise;
          state.factors=[{uid:'factor-1',factorId:'phone',phoneNumber:phone}];
        }};
    },
    reload:async boundUser=>{assert.equal(boundUser,user);calls.push(['reload']);},
    signOut:async boundAuth=>{assert.equal(boundAuth,auth);calls.push(['signout']);auth.currentUser=null;},
    getMultiFactorResolver:(boundAuth,error)=>{
      assert.equal(boundAuth,auth);
      calls.push(['resolver',error.customData.operationType]);
      const operationType=error.customData.operationType;
      return {hints:[{uid:'factor-1',factorId:'phone',phoneNumber:'+1******0123'}],
        session:{challengeSession:true},resolveSignIn:async assertion=>{
          calls.push(['resolve',assertion.credential.smsCode]);
          state.resolveEntered.release();
          if(state.resolveGate)await state.resolveGate.promise;
          if(operationType==='signIn')auth.currentUser=state.currentAfterResolve || state.signInUser;
          return {user:operationType==='signIn' ? state.signInUser : user,operationType};
        }};
    }
  };
  const inputs={auth,sdk,now:()=>2_100_000_000,
    setupEligibility:async()=>({uid:user.uid,role:'admin',emailVerified:true,
      firstFactorRecent:true,setupOnly:true}),
    reauthenticateFirstFactor:async()=>({user,operationType:'reauthenticate'}),
    verifierFactory:async()=>{
      state.verifierEntered.release();
      if(state.verifierGate)await state.verifierGate.promise;
      const verifier={clear:()=>{calls.push(['clear-verifier']);if(state.failClear)throw Error('private');}};
      state.verifiers.push(verifier);
      return verifier;
    },...overrides};
  const adapter=createPrivilegedSmsMfaSdkAdapter(inputs);
  const controller=createPrivilegedSmsMfaController({enabled:true,adapter,now:inputs.now});
  return {user,auth,calls,state,sdk,adapter,controller};
}

test('composed first-factor cancellation prevents new SDK effects after credentials or an earlier call settle',async()=>{
  for(const phase of ['credential','reauth','token']){
    const entered=deferred(),gate=deferred(),calls=[];let provider;
    const env=fixture({reauthenticateFirstFactor:input=>provider(input)});
    const wait=async at=>{if(phase===at){entered.release();await gate.promise;}};
    env.sdk.reauthenticateWithCredential=async()=>{
      calls.push('reauth');await wait('reauth');return {user:env.user,operationType:'reauthenticate'};
    };
    env.sdk.getIdTokenResult=async()=>{
      calls.push('token');await wait('token');return {claims:{auth_time:2_100_000_000}};
    };
    provider=createPrivilegedSmsFirstFactorProvider({auth:env.auth,sdk:env.sdk,now:()=>2_100_000_000,
      acquireCredential:async()=>{await wait('credential');return {opaque:true};}});
    await env.adapter.readSetupEligibility(env.user,{flowId:1});
    const pending=env.adapter.reauthenticateFirstFactor(env.user,{flowId:1});
    const rejection=assert.rejects(pending,denied);
    await entered.promise;
    await assert.rejects(env.adapter.clearTransient({flowId:1}),denied);
    await assert.rejects(env.adapter.readSetupEligibility(env.user,{flowId:2}),denied);
    gate.release();await rejection;
    assert.deepEqual(calls,phase==='credential'?[]:phase==='reauth'?['reauth']:['reauth','token']);
    assert.equal(env.state.sent.length,0);assert.equal(env.auth.currentUser,env.user);
    await env.adapter.clearTransient({flowId:1});
  }
});

test('adapter has no SDK import or live page wiring, and missing trusted eligibility denies before SMS',async()=>{
  const source=fs.readFileSync(new URL('../assets/js/security/privileged-sms-mfa-sdk-adapter.js',import.meta.url),'utf8');
  assert.equal(source.includes('firebase-auth.js'),false);
  for(const path of ['projects.html','index.html','functions/index.js'])
    assert.equal(fs.readFileSync(new URL(`../${path}`,import.meta.url),'utf8')
      .includes('privileged-sms-mfa-sdk-adapter'),false);
  const env=fixture({setupEligibility:undefined});
  await assert.rejects(env.controller.beginEnrollment({session:env.user,phoneNumber:phone}),denied);
  assert.equal(env.state.sent.length,0);
  assert.equal(env.controller.view().phase,'idle');
});

test('initial enrollment uses entered phone, verifies new factor, then signs out without activation',async()=>{
  const env=fixture();
  assert.equal((await env.controller.beginEnrollment({session:env.user,phoneNumber:phone})).maskedPhone,'•••0123');
  assert.equal(env.state.sent[0].phoneNumber,phone);
  assert.equal(env.state.sent[0].session.enrollSession,true);
  assert.deepEqual(await env.controller.confirmEnrollment({smsCode:'123456'}),
    {phase:'sign-in-required',maskedPhone:null,codeRequired:false});
  assert.equal(env.auth.currentUser,null);
  assert.equal(env.state.factors[0].uid,'factor-1');
  assert.equal(env.calls.some(row=>row[0]==='clear-verifier'),true);
  assert.equal(JSON.stringify(env.controller.view()).includes('verifiedMfa'),false);
});

test('uncertain SMS acknowledgement in enrollment or either challenge cannot be erased by cleanup or a replacement flow',async()=>{
  for(const kind of ['enrollment','sign-in','fresh-reauth'])for(const malformed of [false,true]){
    const env=fixture();if(kind==='sign-in')env.auth.currentUser=null;
    const begin=()=>kind==='enrollment'?env.controller.beginEnrollment({session:env.user,phoneNumber:phone}):
      env.controller.beginChallenge({kind,error:errorFor(kind==='sign-in'?'signIn':'reauthenticate')});
    if(malformed)env.state.sendResult=null;else env.state.sendGate=deferred();
    const rejected=assert.rejects(begin(),denied);
    await env.state.sendEntered.promise;if(!malformed)env.state.sendGate.reject(Error('PRIVATE uncertain SMS'));
    await rejected;
    assert.equal(env.state.sent.length,1);assert.equal(env.adapter.getRecoveryState(),'reauthentication-required');
    assert.equal(env.controller.view().phase,'reauthentication-required');
    await env.controller.cancel();await env.controller.accountChanged();await assert.rejects(begin(),denied);
    assert.equal(env.state.sent.length,1);assert.equal(env.calls.filter(c=>c[0]==='clear-verifier').length,1);
    assert.equal(JSON.stringify(env.controller.view()).includes('PRIVATE'),false);
  }
});

test('duplicate factor, changed user, wrong reauth credential and bad trusted setup deny before send',async()=>{
  const already=fixture();
  already.state.factors=[{uid:'existing',factorId:'phone',phoneNumber:phone}];
  await assert.rejects(already.controller.beginEnrollment({session:already.user,phoneNumber:phone}),denied);
  assert.equal(already.state.sent.length,0);
  const changed=fixture();
  changed.auth.currentUser={uid:'admin-1',emailVerified:true};
  await assert.rejects(changed.controller.beginEnrollment({session:changed.user,phoneNumber:phone}),denied);
  const wrongReauth=fixture({reauthenticateFirstFactor:async()=>({user:{uid:'other'},operationType:'reauthenticate'})});
  await assert.rejects(wrongReauth.controller.beginEnrollment({session:wrongReauth.user,phoneNumber:phone}),denied);
  assert.equal(wrongReauth.state.sent.length,0);
  const staleSameUid=fixture({reauthenticateFirstFactor:async()=>({
    user:{uid:'admin-1',emailVerified:true},operationType:'reauthenticate'})});
  await assert.rejects(staleSameUid.controller.beginEnrollment({session:staleSameUid.user,
    phoneNumber:phone}),denied);
  assert.equal(staleSameUid.state.sent.length,0);
  const wrongSetup=fixture({setupEligibility:async()=>({uid:'other',role:'admin',emailVerified:true,
    firstFactorRecent:true,setupOnly:true})});
  await assert.rejects(wrongSetup.controller.beginEnrollment({session:wrongSetup.user,phoneNumber:phone}),denied);
  assert.equal(wrongSetup.state.sent.length,0);
});

test('sign-in and fresh reauth use only actual resolver hint and SDK user credential',async()=>{
  const signIn=fixture();
  signIn.auth.currentUser=null;
  await signIn.controller.beginChallenge({kind:'sign-in',error:errorFor('signIn')});
  assert.equal(signIn.state.sent[0].multiFactorHint.uid,'factor-1');
  assert.equal(Object.hasOwn(signIn.state.sent[0],'phoneNumber'),false);
  assert.deepEqual(await signIn.controller.confirmChallenge({smsCode:'123456'}),
    {status:'CHALLENGE_COMPLETE',kind:'sign-in'});
  const fresh=fixture();
  await fresh.controller.beginChallenge({kind:'fresh-reauth',error:errorFor('reauthenticate')});
  assert.deepEqual(await fresh.controller.confirmChallenge({smsCode:'654321'}),
    {status:'CHALLENGE_COMPLETE',kind:'fresh-reauth'});
  const wrongKind=fixture();
  await assert.rejects(wrongKind.controller.beginChallenge({kind:'fresh-reauth',error:errorFor('signIn')}),denied);
  assert.equal(wrongKind.state.sent.length,0);
  const wrongApp=fixture();
  await assert.rejects(wrongApp.controller.beginChallenge({kind:'fresh-reauth',error:{
    ...errorFor('reauthenticate'),customData:{operationType:'reauthenticate',appName:'other'}}}),denied);
  const missingApp=fixture();
  await assert.rejects(missingApp.controller.beginChallenge({kind:'fresh-reauth',error:{
    ...errorFor('reauthenticate'),customData:{operationType:'reauthenticate'}}}),denied);
  assert.throws(()=>createPrivilegedSmsMfaSdkAdapter({auth:{currentUser:null,name:''},sdk:missingApp.sdk}),denied);
});

test('fabricated resolver/hint and wrong SDK credential cannot complete a challenge',async()=>{
  const env=fixture();
  env.auth.currentUser=null;
  const projected=await env.adapter.getChallengeResolver(errorFor('signIn'),{flowId:0,kind:'sign-in'});
  await assert.rejects(env.adapter.sendChallengeCode({flowId:0,resolver:{...projected},
    hint:projected.hints[0]}),denied);
  await assert.rejects(env.adapter.sendChallengeCode({flowId:0,resolver:projected,
    hint:{...projected.hints[0]}}),denied);
  assert.equal(env.state.sent.length,0);
  await env.adapter.clearTransient({flowId:0});
  const wrong=fixture();
  wrong.auth.currentUser=null;
  wrong.state.currentAfterResolve={uid:'other'};
  await wrong.controller.beginChallenge({kind:'sign-in',error:errorFor('signIn')});
  await assert.rejects(wrong.controller.confirmChallenge({smsCode:'123456'}),denied);
});

test('canceled in-flight send and late verifier creation retain flow ownership and cleanup debt',async()=>{
  const send=fixture();
  send.state.sendGate=deferred();
  const pending=send.controller.beginEnrollment({session:send.user,phoneNumber:phone});
  await send.state.sendEntered.promise;
  await send.controller.cancel();
  assert.equal(send.controller.view().phase,'blocked');
  await assert.rejects(send.controller.beginChallenge({kind:'sign-in',error:errorFor('signIn')}),denied);
  send.state.sendGate.release();
  await assert.rejects(pending,denied);
  await send.controller.cancel();
  assert.equal(send.controller.view().phase,'idle');
  assert.equal(send.calls.some(row=>row[0]==='clear-verifier'),true);

  const late=fixture();
  late.state.verifierGate=deferred();
  const original=late.controller.beginEnrollment({session:late.user,phoneNumber:phone});
  await late.state.verifierEntered.promise;
  await late.controller.cancel();
  late.state.verifierGate.release();
  await assert.rejects(original,denied);
  await late.controller.cancel();
  assert.equal(late.state.verifiers.length,1);
  assert.equal(late.calls.filter(row=>row[0]==='clear-verifier').length,1);
});

test('late committed enrollment after account switch never signs out the new account',async()=>{
  const env=fixture();
  await env.controller.beginEnrollment({session:env.user,phoneNumber:phone});
  env.state.enrollGate=deferred();
  const pending=env.controller.confirmEnrollment({smsCode:'123456'});
  await env.state.enrollEntered.promise;
  const nextUser={uid:'admin-2',emailVerified:true};
  env.auth.currentUser=nextUser;
  await env.controller.accountChanged();
  env.state.enrollGate.release();
  await assert.rejects(pending,denied);
  assert.equal(env.auth.currentUser,nextUser);
  assert.equal(env.calls.some(row=>row[0]==='signout'),false);
  await env.controller.cancel();
  assert.equal(env.controller.view().phase,'reauthentication-required');
  await assert.rejects(env.controller.beginChallenge({kind:'sign-in',error:errorFor('signIn')}),denied);
});

test('delayed resolution after cancel does not return completion or assert server authority',async()=>{
  const env=fixture();
  env.auth.currentUser=null;
  await env.controller.beginChallenge({kind:'sign-in',error:errorFor('signIn')});
  env.state.resolveGate=deferred();
  const pending=env.controller.confirmChallenge({smsCode:'123456'});
  await env.state.resolveEntered.promise;
  await env.controller.cancel();
  env.state.resolveGate.release();
  await assert.rejects(pending,denied);
  await env.controller.cancel();
  assert.equal(env.controller.view().phase,'reauthentication-required');
  assert.equal(JSON.stringify(env.controller.view()).includes('freshMfa'),false);
});

test('verifier cleanup failure remains blocked until that flow can be cleared',async()=>{
  const env=fixture();
  await env.controller.beginEnrollment({session:env.user,phoneNumber:phone});
  env.state.failClear=true;
  await env.controller.cancel();
  assert.equal(env.controller.view().phase,'blocked');
  env.state.failClear=false;
  await env.controller.cancel();
  assert.equal(env.controller.view().phase,'idle');
});

test('failed post-enrollment signout requires a new trusted authentication boundary',async()=>{
  const env=fixture();
  env.sdk.signOut=async()=>{throw Error('private signout failure');};
  await env.controller.beginEnrollment({session:env.user,phoneNumber:phone});
  await assert.rejects(env.controller.confirmEnrollment({smsCode:'123456'}),denied);
  assert.equal(env.state.factors.length,1);
  assert.equal(env.controller.view().phase,'reauthentication-required');
  await assert.rejects(env.controller.beginEnrollment({session:env.user,phoneNumber:phone}),denied);
});

test('rejected challenge resolution requires a fresh boundary even if Auth appears unchanged',async()=>{
  for(const kind of ['sign-in','fresh-reauth']){
    const env=fixture();
    if(kind==='sign-in')env.auth.currentUser=null;
    const error=errorFor(kind==='sign-in'?'signIn':'reauthenticate');
    await env.controller.beginChallenge({kind,error});
    env.state.resolveGate=deferred();
    const pending=env.controller.confirmChallenge({smsCode:'123456'});
    await env.state.resolveEntered.promise;
    env.state.resolveGate.reject(Error('private provider result unknown'));
    await assert.rejects(pending,e=>denied(e)&&e.message==='Privileged SMS MFA setup is unavailable.');
    assert.deepEqual(env.controller.view(),{phase:'reauthentication-required',maskedPhone:null,codeRequired:false});
    assert.equal(env.adapter.getRecoveryState(),'reauthentication-required');
    await env.controller.cancel();
    await assert.rejects(env.controller.beginChallenge({kind,error}),denied);
    assert.equal(env.calls.filter(row=>row[0]==='resolve').length,1);
    assert.equal(env.state.sent.length,1);
    assert.equal(env.calls.some(row=>row[0]==='signout'),false);
  }
});

test('recovery observation is local and cleanup debt takes precedence over authentication recovery',async()=>{
  const env=fixture();
  assert.equal(env.adapter.getRecoveryState(),'ready');
  assert.deepEqual(env.calls,[]);
  await env.controller.beginChallenge({kind:'fresh-reauth',error:errorFor('reauthenticate')});
  env.state.resolveGate=deferred();
  const pending=env.controller.confirmChallenge({smsCode:'123456'});
  await env.state.resolveEntered.promise;
  env.state.failClear=true;
  env.state.resolveGate.reject(Error('private result'));
  await assert.rejects(pending,denied);
  assert.equal(env.adapter.getRecoveryState(),'reauthentication-required');
  assert.deepEqual(env.controller.view(),{phase:'blocked',maskedPhone:null,codeRequired:false});
  env.state.failClear=false;
  assert.deepEqual(await env.controller.cancel(),{phase:'reauthentication-required',maskedPhone:null,codeRequired:false});
  const count=env.calls.length;
  env.controller.view();env.adapter.getRecoveryState();
  assert.equal(env.calls.length,count);
});

test('rejected resolution after an Auth effect cannot restart through reauthentication',async()=>{
  const env=fixture();
  env.auth.currentUser=null;
  await env.controller.beginChallenge({kind:'sign-in',error:errorFor('signIn')});
  env.state.resolveGate=deferred();
  const pending=env.controller.confirmChallenge({smsCode:'123456'});
  await env.state.resolveEntered.promise;
  env.auth.currentUser=env.user; // Provider-side effect before an acknowledgement failure.
  env.state.resolveGate.reject(Error('private response lost'));
  await assert.rejects(pending,denied);
  await env.controller.accountChanged();
  await assert.rejects(env.controller.beginChallenge({kind:'fresh-reauth',error:errorFor('reauthenticate')}),denied);
  await assert.rejects(env.controller.beginEnrollment({session:env.user,phoneNumber:phone}),denied);
  assert.equal(env.auth.currentUser,env.user);
  assert.equal(env.state.sent.length,1);
  assert.equal(env.calls.some(row=>row[0]==='signout'),false);
});

test('late resolution rejection retains the boundary across cancellation and cleanup failure',async()=>{
  const env=fixture();
  await env.controller.beginChallenge({kind:'fresh-reauth',error:errorFor('reauthenticate')});
  env.state.resolveGate=deferred();
  const pending=env.controller.confirmChallenge({smsCode:'123456'});
  await env.state.resolveEntered.promise;
  const nextUser={uid:'admin-2',emailVerified:true};
  env.auth.currentUser=nextUser;
  await env.controller.accountChanged();
  assert.equal(env.controller.view().phase,'blocked');
  env.state.failClear=true;
  env.state.resolveGate.reject(Error('private late rejection'));
  await assert.rejects(pending,denied);
  assert.equal(env.controller.view().phase,'blocked');
  env.state.failClear=false;
  await env.controller.cancel();
  await assert.rejects(env.controller.beginChallenge({kind:'fresh-reauth',error:errorFor('reauthenticate')}),denied);
  assert.equal(env.auth.currentUser,nextUser);
  assert.equal(env.state.sent.length,1);
  assert.equal(env.calls.some(row=>row[0]==='signout'),false);
});
