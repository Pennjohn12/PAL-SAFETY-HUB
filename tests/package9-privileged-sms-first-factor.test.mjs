import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createPrivilegedSmsFirstFactorProvider} from '../assets/js/security/privileged-sms-first-factor.js';

const NOW=2_100_000_000;
const denied=error=>error?.code==='failed-precondition';
function fixture(overrides={}) {
  const user={uid:'admin-1',emailVerified:true},auth={currentUser:user},calls=[];
  const credential={opaque:true};
  const sdk={reauthenticateWithCredential:async(given,secret)=>{
    calls.push(['reauth',given,secret]);return {user,operationType:'reauthenticate'};},
  getIdTokenResult:async(given,force)=>{calls.push(['token',given,force]);
    return {claims:{auth_time:NOW-5,firebase:{sign_in_provider:'password'}}};}};
  const rawProvider=createPrivilegedSmsFirstFactorProvider({auth,sdk,
    acquireCredential:async()=>credential,now:()=>NOW,...overrides});
  const provider=input=>rawProvider({isOwned:()=>true,...input});
  return {user,auth,calls,credential,sdk,provider};
}

test('exact current user, SDK reauth credential and fresh forced token produce only UserCredential',async()=>{
  const f=fixture();
  const result=await f.provider({auth:f.auth,user:f.user,uid:f.user.uid,flowId:0});
  assert.equal(result.user,f.user);
  assert.equal(result.operationType,'reauthenticate');
  assert.deepEqual(f.calls,[['reauth',f.user,f.credential],['token',f.user,true]]);
  const source=fs.readFileSync(new URL('../assets/js/security/privileged-sms-first-factor.js',import.meta.url),'utf8');
  assert.equal(/localStorage|sessionStorage|console\.|fetch\(|firebase-auth\.js/.test(source),false);
  for(const path of ['projects.html','index.html'])
    assert.equal(fs.readFileSync(new URL(`../${path}`,import.meta.url),'utf8')
      .includes('privileged-sms-first-factor'),false);
});

test('missing, false, nonboolean or throwing flow authority denies before credential acquisition',async()=>{
  for(const isOwned of [undefined,()=>false,()=>1,()=>{throw Error('private authority');}]){
    let acquired=0;
    const f=fixture({acquireCredential:async()=>{acquired++;return {opaque:true};}});
    await assert.rejects(f.provider({auth:f.auth,user:f.user,uid:f.user.uid,flowId:0,isOwned}),denied);
    assert.equal(acquired,0);assert.equal(f.calls.length,0);
  }
});

test('lost flow authority after each await blocks the next SDK effect or final freshness result',async()=>{
  for(const phase of ['credential','reauth','token']){
    let owned=true;
    const f=fixture({acquireCredential:async()=>{
      if(phase==='credential')owned=false;
      return {opaque:true};
    }});
    f.sdk.reauthenticateWithCredential=async()=>{
      f.calls.push(['reauth']);if(phase==='reauth')owned=false;
      return {user:f.user,operationType:'reauthenticate'};
    };
    f.sdk.getIdTokenResult=async()=>{
      f.calls.push(['token']);if(phase==='token')owned=false;
      return {claims:{auth_time:NOW}};
    };
    await assert.rejects(f.provider({auth:f.auth,user:f.user,uid:f.user.uid,flowId:0,isOwned:()=>owned}),denied);
    assert.deepEqual(f.calls,phase==='credential'?[]:phase==='reauth'?[['reauth']]:[['reauth'],['token']]);
  }
});

test('missing credential provider and switched account deny before SDK reauthentication',async()=>{
  const missing=fixture({acquireCredential:undefined});
  await assert.rejects(missing.provider({auth:missing.auth,user:missing.user,uid:'admin-1',flowId:0}),denied);
  assert.equal(missing.calls.length,0);
  const switched=fixture({acquireCredential:async({user})=>{
    switched.auth.currentUser={uid:user.uid};return {opaque:true};}});
  await assert.rejects(switched.provider({auth:switched.auth,user:switched.user,uid:'admin-1',flowId:0}),denied);
  assert.equal(switched.calls.length,0);
});

test('wrong Auth or UID and same-UID different UserCredential object deny',async()=>{
  const f=fixture();
  await assert.rejects(f.provider({auth:{currentUser:f.user},user:f.user,uid:'admin-1',flowId:0}),denied);
  await assert.rejects(f.provider({auth:f.auth,user:f.user,uid:'other',flowId:1}),denied);
  const stale=fixture();
  stale.sdk.reauthenticateWithCredential=async()=>({user:{uid:'admin-1'},operationType:'reauthenticate'});
  await assert.rejects(stale.provider({auth:stale.auth,user:stale.user,uid:'admin-1',flowId:0}),denied);
  const wrongOperation=fixture();
  wrongOperation.sdk.reauthenticateWithCredential=async()=>({user:wrongOperation.user,operationType:'signIn'});
  await assert.rejects(wrongOperation.provider({auth:wrongOperation.auth,user:wrongOperation.user,
    uid:'admin-1',flowId:0}),denied);
});

test('stale, future, malformed or second-factor token result cannot claim freshness',async()=>{
  for(const claims of [
    {auth_time:NOW-301}, {auth_time:NOW+31}, {auth_time:'not-a-number'},
    {auth_time:NOW-5,firebase:{sign_in_second_factor:'phone'}},
    {auth_time:NOW-5,firebase:{second_factor_identifier:'factor'}}
  ]){
    const f=fixture();
    f.sdk.getIdTokenResult=async()=>({claims});
    await assert.rejects(f.provider({auth:f.auth,user:f.user,uid:'admin-1',flowId:0}),denied);
  }
});

test('SDK/token/credential failures are fixed denials with no raw provider message',async()=>{
  for(const override of [
    {acquireCredential:async()=>{throw Error('private credential');}},
    {sdk:{reauthenticateWithCredential:async()=>{throw Error('private SDK');},
      getIdTokenResult:async()=>({claims:{auth_time:NOW}})}},
    {now:()=>{throw Error('private clock');}}
  ]){
    const f=fixture(override);
    await assert.rejects(f.provider({auth:f.auth,user:f.user,uid:'admin-1',flowId:0}),denied);
  }
});
