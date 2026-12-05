import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createPrivilegedAuthPolicy}=require('../functions-employee-link/privileged-auth-policy.js');

const NOW=2_100_000_000;
const EMAIL='admin@pal.example';
const denied=error=>error?.code==='permission-denied';
function facts() {
  return {
    profile:{uid:'admin-1',email:EMAIL,role:'admin',accessLevel:'admin',disabled:false,accountState:'active'},
    user:{uid:'admin-1',email:EMAIL,disabled:false,emailVerified:true,
      tokensValidAfterTime:new Date((NOW-600)*1000).toUTCString()},
    request:{auth:{uid:'admin-1',token:{email:EMAIL,email_verified:true,
      auth_time:NOW-100,iat:NOW-90,firebase:{sign_in_provider:'password'}}}}
  };
}
function fixture({profile,user,request,provenance=async()=>true,clock=()=>NOW}={}) {
  const base=facts(),reads=[];
  const currentProfile=profile===undefined?base.profile:profile;
  const currentUser=user===undefined?base.user:user;
  const policy=createPrivilegedAuthPolicy({readProfile:async uid=>{reads.push(['profile',uid]);
    return typeof currentProfile==='function'?currentProfile():currentProfile;},
  authApi:{getUser:async uid=>{reads.push(['auth',uid]);
    return typeof currentUser==='function'?currentUser():currentUser;}},
  nowSeconds:clock,verifyInitialSetupProvenance:provenance});
  return {policy,reads,request:request===undefined?base.request:request};
}

test('trusted initial setup returns only a fixed setup-only result and cannot satisfy MFA authority',async()=>{
  const f=fixture();
  assert.deepEqual(await f.policy.requireInitialSmsSetup(f.request),{
    uid:'admin-1',role:'admin',emailVerified:true,firstFactorRecent:true,setupOnly:true});
  assert.equal(f.reads.filter(row=>row[0]==='profile').length,2);
  assert.equal(f.reads.filter(row=>row[0]==='auth').length,2);
  await assert.rejects(f.policy.requirePrivilegedActor(f.request),denied);
  await assert.rejects(f.policy.requireFreshMfa(f.request),denied);
  await assert.rejects(f.policy.requireAdminAuthority(f.request),denied);
  const base=facts();
  const office=fixture({profile:{...base.profile,role:'office',accessLevel:'office'}});
  assert.equal((await office.policy.requireInitialSmsSetup(office.request)).role,'office');
});

test('no authoritative first-ever provenance is available by default',async()=>{
  const f=fixture({provenance:null});
  await assert.rejects(f.policy.requireInitialSmsSetup(f.request),denied);
  const falseProof=fixture({provenance:async()=>false});
  await assert.rejects(falseProof.policy.requireInitialSmsSetup(falseProof.request),denied);
  const badProof=fixture({provenance:async()=>{throw Error('private provider failure');}});
  await assert.rejects(badProof.policy.requireInitialSmsSetup(badProof.request),denied);
});

test('Employee role, disabled/recovery-pending account, mismatched identity and enrolled factors deny',async()=>{
  const base=facts();
  const cases=[
    {profile:{...base.profile,role:'employee',accessLevel:'employee'}},
    {profile:{...base.profile,disabled:true}},
    {profile:{...base.profile,disabled:true,accountState:'factor-recovery-pending'}},
    {profile:{...base.profile,accountState:'factor-recovery-complete'}},
    {profile:{...base.profile,status:'pending'}},
    {profile:{...base.profile,email:'other@pal.example'}},
    {user:{...base.user,uid:'other'}},
    {user:{...base.user,disabled:true}},
    {user:{...base.user,emailVerified:false}},
    {user:{...base.user,email:'other@pal.example'}},
    {user:{...base.user,multiFactor:{enrolledFactors:[{uid:'factor',factorId:'phone'}]}}},
    {user:{...base.user,multiFactor:{enrolledFactors:[]}}},
    {user:{...base.user,multiFactor:undefined}}
  ];
  for(const item of cases){
    const f=fixture(item);
    await assert.rejects(f.policy.requireInitialSmsSetup(f.request),denied);
  }
});

test('only recent unrevoked verified password first-factor tokens without second-factor claims qualify',async()=>{
  const base=facts();
  const tokens=[
    {...base.request.auth.token,email_verified:false},
    {...base.request.auth.token,email:'other@pal.example'},
    {...base.request.auth.token,auth_time:NOW-301},
    {...base.request.auth.token,iat:NOW+31},
    {...base.request.auth.token,firebase:{sign_in_provider:'anonymous'}},
    {...base.request.auth.token,firebase:{sign_in_provider:'password',sign_in_second_factor:'phone'}},
    {...base.request.auth.token,firebase:{sign_in_provider:'password',second_factor_identifier:'factor'}},
    {...base.request.auth.token,firebase:null}
  ];
  for(const token of tokens){
    const f=fixture({request:{auth:{uid:'admin-1',token}}});
    await assert.rejects(f.policy.requireInitialSmsSetup(f.request),denied);
  }
  const revoked=fixture({user:{...base.user,tokensValidAfterTime:new Date((NOW-50)*1000).toUTCString()}});
  await assert.rejects(revoked.policy.requireInitialSmsSetup(revoked.request),denied);
});

test('provider delay cannot hide role/factor drift or age past the 300-second setup window',async()=>{
  const base=facts();
  let profileReads=0;
  const drift=fixture({profile:()=>++profileReads===1?base.profile:{...base.profile,disabled:true}});
  await assert.rejects(drift.policy.requireInitialSmsSetup(drift.request),denied);
  let authReads=0;
  const enrolled=fixture({user:()=>++authReads===1?base.user:{...base.user,
    multiFactor:{enrolledFactors:[{uid:'new-factor',factorId:'phone'}]}}});
  await assert.rejects(enrolled.policy.requireInitialSmsSetup(enrolled.request),denied);
  let current=NOW;
  const aged=fixture({clock:()=>current,provenance:async()=>{current=NOW+201;return true;}});
  await assert.rejects(aged.policy.requireInitialSmsSetup(aged.request),denied);
  current=NOW;
  let finalRead=0;
  const agedDuringRead=fixture({clock:()=>current,user:()=>{
    if(++finalRead===2)current=NOW+201;
    return base.user;
  }});
  await assert.rejects(agedDuringRead.policy.requireInitialSmsSetup(agedDuringRead.request),denied);
});
