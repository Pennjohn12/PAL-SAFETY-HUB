import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const origin=require('../functions-account-admin/new-staff-provenance-policy.js');
const invite=require('../functions-account-admin/privileged-role-setup-invitation-policy.js');
const {createNewStaffMfaCompletionPolicy}=require('../functions-account-admin/new-staff-mfa-completion-policy.js');
const NOW=1_800_000_000;
const denial={code:'permission-denied'};
const RAW='header.payload.freshMfaSignature_123456';

function fixture(){
  const issuerBase={uid:'admin-1',email:'admin@example.com',role:'admin',
    factorType:'phone',factorUid:'admin-phone',authTime:NOW-90};
  const issuer=(at)=>({...issuerBase,ageSeconds:at-issuerBase.authTime});
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reservation=origin.reserveCreation({issuer:issuer(NOW),issuerCurrent,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'new_staff_request_1234',
    now:NOW}).nextRecord;
  const marker0=origin.confirmCreation({reservation,createReceipt:{
    source:'acknowledged-createUser-result',operationId:reservation.operationId,
    uid:reservation.targetUid,email:reservation.targetEmail,authCreatedAt:(NOW+1)*1000},
    currentAuth:{uid:reservation.targetUid,email:reservation.targetEmail,
      createdAt:(NOW+1)*1000,disabled:false,emailVerified:false,enrolledFactors:[]},
    now:NOW+2}).nextRecord;
  const target={uid:marker0.targetUid,email:marker0.targetEmail,role:'employee',
    accessLevel:'employee',accountState:'active',profileDisabled:false,
    authUid:marker0.targetUid,authEmail:marker0.targetEmail,authDisabled:false,
    emailVerified:true,authCreatedAt:marker0.authCreatedAt,enrolledFactors:[]};
  const proof={uid:target.uid,authCreatedAt:target.authCreatedAt,
    markerId:marker0.operationId,neverEnrolled:true};
  const issued=invite.issueInvitation({issuer:issuer(NOW+5),issuerCurrent,target,
    provenance:proof,intendedRole:'office',idempotencyKey:'staff_invite_123456',
    now:NOW+5}).nextRecord;
  const marker1=origin.reserveInvitation({provenance:marker0,issuer:issuer(NOW+5),
    issuerCurrent,invitationId:issued.invitationId,currentEmployee:target,now:NOW+5}).nextRecord;
  const firstFactor={uid:target.uid,email:target.email,emailVerified:true,
    authTime:NOW+2,issuedAt:NOW+3,revoked:false,secondFactor:false,
    sessionFingerprint:'b'.repeat(64)};
  let invitation=invite.claimInvitation({invitation:issued,issuerCurrent,target,
    provenance:proof,targetSession:firstFactor,now:NOW+7}).nextRecord;
  let marker=origin.consumeForClaim({provenance:marker1,invitationId:issued.invitationId,
    verifiedSession:firstFactor,currentEmployee:target,now:NOW+7}).nextRecord;
  let profile={uid:target.uid,email:target.email,role:'employee',accessLevel:'employee',
    accountState:'active',disabled:false};
  let user={uid:target.uid,email:target.email,disabled:false,emailVerified:true,
    metadata:{creationTime:new Date(target.authCreatedAt).toISOString()},
    tokensValidAfterTime:undefined,
    multiFactor:{enrolledFactors:[{uid:'phone-1',factorId:'phone',
      enrollmentTime:new Date((NOW+9)*1000).toISOString()}]}};
  let claims={uid:target.uid,email:target.email,email_verified:true,
    auth_time:NOW+10,iat:NOW+10,exp:NOW+3600,
    firebase:{sign_in_provider:'password',sign_in_second_factor:'phone',
      second_factor_identifier:'phone-1'}};
  let currentIssuer=issuerCurrent,currentNow=NOW+12;
  const verified=[];
  const policy=createNewStaffMfaCompletionPolicy({
    verifyIdToken:async(raw,checkRevoked)=>{verified.push([raw,checkRevoked]);return claims;},
    getUser:async()=>user,readTargetProfile:async()=>profile,
    readIssuerCurrent:async()=>currentIssuer,readInvitation:async()=>invitation,
    readProvenance:async()=>marker,nowSeconds:()=>currentNow});
  return {policy,verified,issued,marker0,firstFactor,target,
    input:{invitationId:issued.invitationId,rawIdToken:RAW},
    getInvitation:()=>invitation,getMarker:()=>marker,
    setInvitation:v=>{invitation=v;},setMarker:v=>{marker=v;},
    setProfile:v=>{profile=v;},setUser:v=>{user=v;},setClaims:v=>{claims=v;},
    setIssuer:v=>{currentIssuer=v;},setNow:v=>{currentNow=v;},
    profile,user,claims,issuerCurrent};
}

test('fresh phone-MFA sign-in confirms exact claimed Employee without role grant',async()=>{
  const f=fixture();const result=await f.policy.complete(f.input);
  assert.equal(result.decision,'FACTOR_CONFIRM');
  assert.equal(result.expectedVersion,2);
  assert.equal(result.nextRecord.status,'factor-confirmed');
  assert.equal(result.nextRecord.intendedRole,'office');
  assert.equal(result.nextRecord.targetUid,f.target.uid);
  assert.equal(result.nextRecord.factor.uid,'phone-1');
  assert.equal(result.nextRecord.claim.sessionFingerprint,f.firstFactor.sessionFingerprint);
  assert.equal('roleGrant' in result,false);
  assert.equal('rawIdToken' in result,false);
  assert.deepEqual(f.verified,[[RAW,true]]);
});

test('completed replay observes only with same current factor and consumed marker',async()=>{
  const f=fixture();const first=await f.policy.complete(f.input);
  f.setInvitation(first.nextRecord);
  const replay=await f.policy.complete(f.input);
  assert.equal(replay.decision,'OBSERVE_ONLY');
  assert.equal(replay.nextRecord,null);
  assert.equal(replay.event,null);
  f.setUser({...f.user,multiFactor:{enrolledFactors:[{
    ...f.user.multiFactor.enrolledFactors[0],uid:'replacement-phone'}]}});
  await assert.rejects(f.policy.complete(f.input),denial);
});

test('wrong factor, first-factor-only token and account drift deny',async()=>{
  const f=fixture();
  f.setClaims({...f.claims,firebase:{...f.claims.firebase,
    second_factor_identifier:'other-phone'}});
  await assert.rejects(f.policy.complete(f.input),denial);
  f.setClaims({...f.claims,firebase:{sign_in_provider:'password'}});
  await assert.rejects(f.policy.complete(f.input),denial);
  f.setClaims(f.claims);
  f.setUser({...f.user,uid:'other-account'});
  await assert.rejects(f.policy.complete(f.input),denial);
  f.setUser({...f.user,metadata:{creationTime:new Date(
    f.target.authCreatedAt+1).toISOString()}});
  await assert.rejects(f.policy.complete(f.input),denial);
  f.setUser({...f.user,multiFactor:{enrolledFactors:[
    ...f.user.multiFactor.enrolledFactors,...f.user.multiFactor.enrolledFactors]}});
  await assert.rejects(f.policy.complete(f.input),denial);
  f.setUser(f.user);
  f.setProfile({...f.profile,role:'office'});
  await assert.rejects(f.policy.complete(f.input),denial);
});

test('wrong marker, altered original claim and issuer drift deny',async()=>{
  const f=fixture();
  f.setMarker({...f.getMarker(),invitationId:'c'.repeat(64)});
  await assert.rejects(f.policy.complete(f.input),denial);
  const clean=fixture();
  clean.setInvitation({...clean.getInvitation(),claim:{...clean.getInvitation().claim,
    sessionFingerprint:'c'.repeat(64)}});
  await assert.rejects(clean.policy.complete(clean.input),denial);
  const actor=fixture();
  actor.setIssuer({...actor.issuerCurrent,authDisabled:true});
  await assert.rejects(actor.policy.complete(actor.input),denial);
  const marker=fixture();
  assert.throws(()=>origin.requireConsumedClaimBinding({provenance:marker.getMarker(),
    invitation:{...marker.getInvitation(),issuerUid:'other-admin'}}),denial);
});

test('corrupt stored invitation and wrong token identity stop before dependent reads',async()=>{
  const f=fixture(),base=f.getInvitation();
  const corrupted=[
    {...base,targetUid:'../other'},
    {...base,issuerUid:'../other'},
    {...base,provenanceId:'not-a-hash'},
    {...base,expiresAt:base.createdAt},
    {...base,requestFingerprint:'c'.repeat(64)},
    {...base,extraField:true}
  ];
  for(const row of corrupted){
    const calls={token:0,user:0,profile:0,issuer:0,marker:0};
    const policy=createNewStaffMfaCompletionPolicy({
      readInvitation:async()=>row,
      verifyIdToken:async()=>{calls.token++;return f.claims;},
      getUser:async()=>{calls.user++;return f.user;},
      readTargetProfile:async()=>{calls.profile++;return f.profile;},
      readIssuerCurrent:async()=>{calls.issuer++;return f.issuerCurrent;},
      readProvenance:async()=>{calls.marker++;return f.getMarker();},
      nowSeconds:()=>NOW+12});
    await assert.rejects(policy.complete(f.input),denial);
    assert.deepEqual(calls,{token:0,user:0,profile:0,issuer:0,marker:0});
  }
  const calls={token:0,user:0,profile:0,issuer:0,marker:0};
  const wrongToken=createNewStaffMfaCompletionPolicy({
    readInvitation:async()=>base,
    verifyIdToken:async()=>{calls.token++;return {...f.claims,uid:'other-account'};},
    getUser:async()=>{calls.user++;return f.user;},
    readTargetProfile:async()=>{calls.profile++;return f.profile;},
    readIssuerCurrent:async()=>{calls.issuer++;return f.issuerCurrent;},
    readProvenance:async()=>{calls.marker++;return f.getMarker();},
    nowSeconds:()=>NOW+12});
  await assert.rejects(wrongToken.complete(f.input),denial);
  assert.deepEqual(calls,{token:1,user:0,profile:0,issuer:0,marker:0});
  const noMfa={token:0,user:0,profile:0,issuer:0,marker:0};
  const firstFactorOnly=createNewStaffMfaCompletionPolicy({
    readInvitation:async()=>base,
    verifyIdToken:async()=>{noMfa.token++;return {...f.claims,
      firebase:{sign_in_provider:'password'}};},
    getUser:async()=>{noMfa.user++;return f.user;},
    readTargetProfile:async()=>{noMfa.profile++;return f.profile;},
    readIssuerCurrent:async()=>{noMfa.issuer++;return f.issuerCurrent;},
    readProvenance:async()=>{noMfa.marker++;return f.getMarker();},
    nowSeconds:()=>NOW+12});
  await assert.rejects(firstFactorOnly.complete(f.input),denial);
  assert.deepEqual(noMfa,{token:1,user:0,profile:0,issuer:0,marker:0});
});

test('expired, stale, revoked and pre-enrollment MFA sessions deny',async()=>{
  const f=fixture();
  f.setNow(f.getInvitation().expiresAt);
  await assert.rejects(f.policy.complete(f.input),denial);
  f.setNow(NOW+311);
  await assert.rejects(f.policy.complete(f.input),denial);
  f.setNow(NOW+12);
  f.setUser({...f.user,tokensValidAfterTime:new Date((NOW+11)*1000).toISOString()});
  await assert.rejects(f.policy.complete(f.input),denial);
  f.setUser(f.user);
  f.setClaims({...f.claims,auth_time:NOW+8,iat:NOW+8});
  await assert.rejects(f.policy.complete(f.input),denial);
});

test('post-await clock and lookup failures deny with fixed outward error',async()=>{
  const f=fixture();
  const delayed=createNewStaffMfaCompletionPolicy({
    verifyIdToken:async()=>f.claims,getUser:async()=>{f.setNow(f.getInvitation().expiresAt);return f.user;},
    readTargetProfile:async()=>f.profile,readIssuerCurrent:async()=>f.issuerCurrent,
    readInvitation:async()=>f.getInvitation(),readProvenance:async()=>f.getMarker(),
    nowSeconds:()=>f.getInvitation().expiresAt});
  await assert.rejects(delayed.complete(f.input),denial);
  const failure=createNewStaffMfaCompletionPolicy({
    verifyIdToken:async()=>{throw Error('private-verifier-failure');},
    getUser:async()=>f.user,readTargetProfile:async()=>f.profile,
    readIssuerCurrent:async()=>f.issuerCurrent,
    readInvitation:async()=>f.getInvitation(),readProvenance:async()=>f.getMarker(),
    nowSeconds:()=>NOW+12});
  await assert.rejects(failure.complete(f.input),denial);
});
