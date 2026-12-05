import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const invitationPolicy=require('../functions-account-admin/privileged-role-setup-invitation-policy.js');
const {createNewStaffInvitationSessionPolicy}=require('../functions-account-admin/new-staff-invitation-session-policy.js');
const NOW=1_800_000_000;
const ID='a'.repeat(64);
const denial={code:'permission-denied'};
function f(){
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-90,ageSeconds:90};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  return {issuer,issuerCurrent};
}
function at(issuer,now){return {...issuer,ageSeconds:Math.max(0,now-issuer.authTime)};}
function reserve(extra={}){
  const staff=f();
  return provenance.reserveCreation({...staff,targetEmail:'new@example.com',
    intendedRole:'office',idempotencyKey:'request_123456789',now:NOW,...extra});
}
function authFor(record,createdAt=(NOW+1)*1000){return {uid:record.targetUid,email:record.targetEmail,
  createdAt,disabled:false,emailVerified:false,enrolledFactors:[]};}
function receiptFor(record,createdAt=(NOW+1)*1000){return {source:'acknowledged-createUser-result',
  operationId:record.operationId,uid:record.targetUid,email:record.targetEmail,authCreatedAt:createdAt};}
function created(record=reserve().nextRecord){return provenance.confirmCreation({reservation:record,
  createReceipt:receiptFor(record),currentAuth:authFor(record),now:NOW+2}).nextRecord;}
function employee(record){return {uid:record.targetUid,email:record.targetEmail,role:'employee',
  accessLevel:'employee',accountState:'active',profileDisabled:false,authUid:record.targetUid,
  authEmail:record.targetEmail,authCreatedAt:record.authCreatedAt,authDisabled:false,
  emailVerified:true,enrolledFactors:[]};}
function invited(record=created()){
  const staff=f();return provenance.reserveInvitation({provenance:record,issuer:at(staff.issuer,NOW+5),
    issuerCurrent:staff.issuerCurrent,invitationId:ID,currentEmployee:employee(record),now:NOW+5}).nextRecord;
}
function verifiedSession(record){return {uid:record.targetUid,email:record.targetEmail,
  emailVerified:true,authTime:NOW,issuedAt:NOW+3,revoked:false,secondFactor:false,
  sessionFingerprint:'b'.repeat(64)};}

test('create-only reservation gives unpredictable bounded Employee identity and CAS-shaped events',()=>{
  const one=reserve(),two=reserve({idempotencyKey:'request_987654321'});
  assert.equal(one.decision,'CREATE_RESERVATION');
  assert.equal(one.expectedVersion,0);
  assert.match(one.nextRecord.targetUid,/^staff_[a-f0-9]{48}$/);
  assert.notEqual(one.nextRecord.targetUid,two.nextRecord.targetUid);
  assert.equal(one.nextRecord.intendedRole,'office');
  assert.equal(one.nextRecord.status,'auth-create-reserved');
  assert.equal('roleGrant' in one.nextRecord,false);
  assert.equal(one.event.version,1);
  assert.equal(reserve({existing:one.nextRecord}).decision,'OBSERVE_ONLY');
  assert.throws(()=>reserve({existing:one.nextRecord,intendedRole:'admin'}),denial);
});

test('only exact acknowledged create result and current Auth read establish available provenance',()=>{
  const reserved=reserve().nextRecord;
  assert.throws(()=>provenance.confirmCreation({reservation:reserved,
    createReceipt:{...receiptFor(reserved),source:'getUser-observation'},
    currentAuth:authFor(reserved),now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmCreation({reservation:reserved,
    createReceipt:receiptFor(reserved),currentAuth:{...authFor(reserved),uid:'other'},now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmCreation({reservation:reserved,
    createReceipt:receiptFor(reserved),currentAuth:authFor(reserved,(NOW+1)*1000+1),now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmCreation({reservation:reserved,
    createReceipt:receiptFor(reserved),currentAuth:{...authFor(reserved),enrolledFactors:[{}]},now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmCreation({reservation:reserved,
    createReceipt:receiptFor(reserved),currentAuth:authFor(reserved),now:NOW+301}),denial);
  const value=created(reserved);
  assert.equal(value.status,'available');
  assert.equal(value.version,2);
  assert.equal(provenance.confirmCreation({reservation:value,createReceipt:receiptFor(reserved),
    currentAuth:authFor(reserved),now:NOW+8}).decision,'OBSERVE_ONLY');
  const shuffled={authCreatedAt:(NOW+1)*1000,email:reserved.targetEmail,
    uid:reserved.targetUid,operationId:reserved.operationId,source:'acknowledged-createUser-result'};
  assert.equal(provenance.confirmCreation({reservation:value,createReceipt:shuffled,
    currentAuth:authFor(reserved),now:NOW+8}).decision,'OBSERVE_ONLY');
});

test('disabled-first creation requires one fresh Admin fence and never refences a replay',()=>{
  const reserved=reserve().nextRecord,staff=f();
  const fenced=provenance.fenceCreation({reservation:reserved,...staff,
    issuer:at(staff.issuer,NOW+1),now:NOW+1});
  assert.equal(fenced.decision,'FENCE_CREATION');
  assert.equal(fenced.expectedVersion,1);
  assert.equal(fenced.nextRecord.status,'auth-create-fenced');
  assert.equal(fenced.nextRecord.version,2);
  assert.equal(fenced.event.eventId,`${reserved.operationId}_2`);
  assert.equal(provenance.fenceCreation({reservation:fenced.nextRecord,...staff,
    issuer:at(staff.issuer,NOW+2),now:NOW+2}).decision,'OBSERVE_ONLY');
  assert.throws(()=>provenance.fenceCreation({reservation:reserved,issuer:{...staff.issuer,
    uid:'different-admin'},issuerCurrent:staff.issuerCurrent,now:NOW+1}),denial);
  assert.throws(()=>provenance.fenceCreation({reservation:reserved,
    issuer:at(staff.issuer,NOW+301),issuerCurrent:staff.issuerCurrent,now:NOW+301}),denial);
  assert.throws(()=>provenance.confirmCreation({reservation:fenced.nextRecord,
    createReceipt:receiptFor(reserved),currentAuth:authFor(reserved),now:NOW+2}),denial);
});

test('disabled origin needs acknowledged exact Auth evidence and cannot issue invitation',()=>{
  const staff=f(),reserved=reserve().nextRecord;
  const fenced=provenance.fenceCreation({reservation:reserved,...staff,
    issuer:at(staff.issuer,NOW+1),now:NOW+1}).nextRecord;
  const disabled={...authFor(reserved),disabled:true};
  const receipt=receiptFor(reserved);
  assert.throws(()=>provenance.confirmDisabledCreation({fenced:reserved,
    createReceipt:receipt,currentAuth:disabled,now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmDisabledCreation({fenced,
    createReceipt:{...receipt,source:'getUser-observation'},currentAuth:disabled,now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmDisabledCreation({fenced,
    createReceipt:{...receipt,uid:'other'},currentAuth:disabled,now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmDisabledCreation({fenced,
    createReceipt:receipt,currentAuth:{...disabled,createdAt:disabled.createdAt+1},now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmDisabledCreation({fenced,
    createReceipt:receipt,currentAuth:{...disabled,disabled:false},now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmDisabledCreation({fenced,
    createReceipt:receipt,currentAuth:{...disabled,emailVerified:true},now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmDisabledCreation({fenced,
    createReceipt:receipt,currentAuth:{...disabled,enrolledFactors:[{}]},now:NOW+2}),denial);
  assert.throws(()=>provenance.confirmDisabledCreation({fenced,
    createReceipt:receipt,currentAuth:disabled,now:NOW+301}),denial);
  const confirmed=provenance.confirmDisabledCreation({fenced,createReceipt:receipt,
    currentAuth:disabled,now:NOW+2});
  assert.equal(confirmed.decision,'CONFIRM_DISABLED_ORIGIN');
  assert.equal(confirmed.nextRecord.status,'disabled-origin-confirmed');
  assert.equal(confirmed.nextRecord.version,3);
  assert.equal('profile' in confirmed,false);
  assert.equal(provenance.confirmDisabledCreation({fenced:confirmed.nextRecord,
    createReceipt:receipt,currentAuth:disabled,now:NOW+3}).decision,'OBSERVE_ONLY');
  assert.throws(()=>provenance.confirmDisabledCreation({fenced:confirmed.nextRecord,
    createReceipt:{...receipt,authCreatedAt:receipt.authCreatedAt+1},
    currentAuth:{...disabled,createdAt:disabled.createdAt+1},now:NOW+3}),denial);
  assert.throws(()=>provenance.reserveInvitation({provenance:confirmed.nextRecord,
    issuer:at(staff.issuer,NOW+4),issuerCurrent:staff.issuerCurrent,
    invitationId:ID,currentEmployee:null,now:NOW+4}),denial);
});

test('marker is reserved once for exact invitation and consumed once for exact claim',()=>{
  const available=created(),reserved=invited(available);
  assert.equal(reserved.status,'invitation-reserved');
  assert.equal(reserved.version,3);
  const other='c'.repeat(64);
  const staff=f();
  assert.throws(()=>provenance.reserveInvitation({provenance:reserved,
    issuer:at(staff.issuer,NOW+6),issuerCurrent:staff.issuerCurrent,
    invitationId:other,currentEmployee:employee(reserved),now:NOW+6}),denial);
  assert.throws(()=>provenance.consumeForClaim({provenance:reserved,invitationId:other,
    verifiedSession:verifiedSession(reserved),currentEmployee:employee(reserved),now:NOW+7}),denial);
  const consumed=provenance.consumeForClaim({provenance:reserved,invitationId:ID,
    verifiedSession:verifiedSession(reserved),currentEmployee:employee(reserved),now:NOW+7});
  assert.equal(consumed.decision,'CONSUME_CLAIM');
  assert.equal(consumed.expectedVersion,3);
  assert.equal(consumed.nextRecord.status,'consumed');
  assert.equal(consumed.nextRecord.claimFingerprint,'b'.repeat(64));
  assert.equal(provenance.consumeForClaim({provenance:consumed.nextRecord,invitationId:ID,
    verifiedSession:verifiedSession(reserved),currentEmployee:employee(reserved),now:NOW+8}).decision,'OBSERVE_ONLY');
});

test('revocation burns reserved marker; actor drift, old accounts and factor drift deny',()=>{
  const value=invited();const staff=f();
  assert.throws(()=>provenance.closeForRevocation({provenance:value,invitationId:ID,
    issuer:at(staff.issuer,NOW+6),issuerCurrent:{...staff.issuerCurrent,authDisabled:true},now:NOW+6}),denial);
  const closed=provenance.closeForRevocation({provenance:value,invitationId:ID,
    issuer:at(staff.issuer,NOW+6),issuerCurrent:staff.issuerCurrent,now:NOW+6}).nextRecord;
  assert.equal(closed.consumedReason,'revoke');
  assert.throws(()=>provenance.consumeForClaim({provenance:closed,invitationId:ID,
    verifiedSession:verifiedSession(closed),currentEmployee:employee(closed),now:NOW+7}),denial);
  const available=created();
  assert.throws(()=>provenance.reserveInvitation({provenance:available,
    issuer:at(staff.issuer,NOW+5),issuerCurrent:staff.issuerCurrent,invitationId:ID,
    currentEmployee:{...employee(available),authCreatedAt:available.authCreatedAt-1},now:NOW+5}),denial);
  assert.throws(()=>provenance.reserveInvitation({provenance:available,
    issuer:at(staff.issuer,NOW+5),issuerCurrent:staff.issuerCurrent,invitationId:ID,
    currentEmployee:{...employee(available),enrolledFactors:[{uid:'old',factorId:'phone'}]},now:NOW+5}),denial);
  assert.throws(()=>provenance.reserveInvitation({provenance:available,
    issuer:{...staff.issuer,authTime:NOW+86302,ageSeconds:100},
    issuerCurrent:staff.issuerCurrent,invitationId:ID,
    currentEmployee:employee(available),now:NOW+86402}),denial);
});

test('simulated CAS prevents parallel invitations from using the same marker',()=>{
  const available=created();const staff=f();
  const input={provenance:available,issuer:at(staff.issuer,NOW+5),
    issuerCurrent:staff.issuerCurrent,currentEmployee:employee(available),now:NOW+5};
  const a=provenance.reserveInvitation({...input,invitationId:ID});
  const b=provenance.reserveInvitation({...input,invitationId:'c'.repeat(64)});
  let stored=available;
  const cas=result=>{if(stored.version!==result.expectedVersion)return false;
    stored=result.nextRecord;return true;};
  assert.equal(cas(a),true);
  assert.equal(cas(b),false);
  assert.equal(stored.invitationId,ID);
});

test('claimed invitation can later be revoked without reopening its consumed marker',()=>{
  const available=created(),staff=f(),target=employee(available);
  const proof={uid:target.uid,authCreatedAt:target.authCreatedAt,
    markerId:available.operationId,neverEnrolled:true};
  const issued=invitationPolicy.issueInvitation({issuer:at(staff.issuer,NOW+5),
    issuerCurrent:staff.issuerCurrent,target,provenance:proof,intendedRole:'office',
    idempotencyKey:'invitation_123456',now:NOW+5}).nextRecord;
  const held=provenance.reserveInvitation({provenance:available,issuer:at(staff.issuer,NOW+5),
    issuerCurrent:staff.issuerCurrent,invitationId:issued.invitationId,
    currentEmployee:target,now:NOW+5}).nextRecord;
  const session=verifiedSession(held);
  const claimed=invitationPolicy.claimInvitation({invitation:issued,
    issuerCurrent:staff.issuerCurrent,target,provenance:proof,targetSession:session,
    now:NOW+7}).nextRecord;
  const consumed=provenance.consumeForClaim({provenance:held,
    invitationId:issued.invitationId,verifiedSession:session,
    currentEmployee:target,now:NOW+7}).nextRecord;
  const revoked=invitationPolicy.revokeInvitation({invitation:claimed,
    issuer:at(staff.issuer,NOW+8),issuerCurrent:staff.issuerCurrent,now:NOW+8});
  assert.equal(revoked.decision,'REVOKE');
  const observation=provenance.closeForRevocation({provenance:consumed,
    invitationId:issued.invitationId,issuer:at(staff.issuer,NOW+8),
    issuerCurrent:staff.issuerCurrent,now:NOW+8});
  assert.equal(observation.decision,'OBSERVE_ONLY');
  assert.equal(observation.nextRecord,null);
  assert.equal(consumed.consumedReason,'claim');
  assert.equal(consumed.claimFingerprint,session.sessionFingerprint);
  assert.throws(()=>provenance.closeForRevocation({provenance:consumed,
    invitationId:'c'.repeat(64),issuer:at(staff.issuer,NOW+8),
    issuerCurrent:staff.issuerCurrent,now:NOW+8}),denial);
  assert.throws(()=>provenance.closeForRevocation({provenance:consumed,
    invitationId:issued.invitationId,issuer:at(staff.issuer,NOW+8),
    issuerCurrent:{...staff.issuerCurrent,role:'employee'},now:NOW+8}),denial);
});

function sessionFixture(){
  const marker=created(),token='header.payload.signature_12345';
  const invitation={invitationId:ID,targetUid:marker.targetUid,targetEmail:marker.targetEmail,
    targetAuthCreatedAt:marker.authCreatedAt,createdAt:NOW+2,expiresAt:NOW+902,
    status:'issued',claimFingerprint:null};
  const claims={uid:marker.targetUid,email:marker.targetEmail,email_verified:true,
    auth_time:NOW,iat:NOW+2,exp:NOW+3600,firebase:{sign_in_provider:'password'}};
  const user={uid:marker.targetUid,email:marker.targetEmail,disabled:false,emailVerified:true,
    metadata:{creationTime:new Date(marker.authCreatedAt).toISOString()},
    tokensValidAfterTime:new Date((NOW-1)*1000).toISOString()};
  let currentClaims=claims,currentUser=user,verifiedCalls=[];
  const policy=createNewStaffInvitationSessionPolicy({
    verifyIdToken:async(raw,checkRevoked)=>{verifiedCalls.push([raw,checkRevoked]);return currentClaims;},
    getUser:async()=>currentUser,nowSeconds:()=>NOW+5});
  return {marker,token,invitation,claims,user,policy,verifiedCalls,
    setClaims:v=>{currentClaims=v;},setUser:v=>{currentUser=v;}};
}

test('claim fingerprint comes only from server-verified exact token and current Auth',async()=>{
  const x=sessionFixture();
  const result=await x.policy.verifyForClaim({rawIdToken:x.token,boundInvitation:x.invitation});
  assert.match(result.sessionFingerprint,/^[a-f0-9]{64}$/);
  assert.equal(result.uid,x.marker.targetUid);
  assert.deepEqual(x.verifiedCalls,[[x.token,true]]);
  assert.equal('rawIdToken' in result,false);
  assert.equal('role' in result,false);
  x.setClaims({...x.claims,uid:'legacy-user'});
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:x.token,boundInvitation:x.invitation}),denial);
});

test('confirmation accepts only the same still-valid token; refresh and reauth deny',async()=>{
  const x=sessionFixture();
  const claim=await x.policy.verifyForClaim({rawIdToken:x.token,boundInvitation:x.invitation});
  const bound={...x.invitation,status:'claimed',claimFingerprint:claim.sessionFingerprint};
  x.setUser({...x.user,multiFactor:{enrolledFactors:[{uid:'phone-1',factorId:'phone',
    enrollmentTime:new Date((NOW+7)*1000).toISOString()}]}});
  const confirmed=await x.policy.verifyForConfirmation({rawIdToken:x.token,boundInvitation:bound});
  assert.equal(confirmed.sessionFingerprint,claim.sessionFingerprint);
  assert.equal(confirmed.factor.uid,'phone-1');
  await assert.rejects(x.policy.verifyForConfirmation({rawIdToken:'header.payload.refreshed_12345',
    boundInvitation:bound}),denial);
  x.setClaims({...x.claims,auth_time:NOW+6,iat:NOW+7});
  await assert.rejects(x.policy.verifyForConfirmation({rawIdToken:'header.payload.reauth_12345',
    boundInvitation:bound}),denial);
});

test('revoked, expiring, MFA, disabled or mismatched tokens fail closed',async()=>{
  const x=sessionFixture();
  x.setClaims({...x.claims,exp:NOW+100});
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:x.token,boundInvitation:x.invitation}),denial);
  x.setClaims({...x.claims,firebase:{sign_in_provider:'password',sign_in_second_factor:'phone'}});
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:x.token,boundInvitation:x.invitation}),denial);
  x.setClaims(x.claims);
  x.setUser({...x.user,disabled:true});
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:x.token,boundInvitation:x.invitation}),denial);
  x.setUser({...x.user,tokensValidAfterTime:new Date((NOW+1)*1000).toISOString()});
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:x.token,boundInvitation:x.invitation}),denial);
  x.setUser({...x.user,email:'other@example.com'});
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:x.token,boundInvitation:x.invitation}),denial);
  x.setUser(x.user);
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:'caller-fingerprint',
    boundInvitation:x.invitation}),denial);
});

test('optional absent token cutoff passes only with mandatory revoked-token verification',async()=>{
  const x=sessionFixture();
  x.setUser({...x.user,tokensValidAfterTime:undefined});
  assert.match((await x.policy.verifyForClaim({rawIdToken:x.token,
    boundInvitation:x.invitation})).sessionFingerprint,/^[a-f0-9]{64}$/);
  assert.deepEqual(x.verifiedCalls,[[x.token,true]]);
  x.setUser({...x.user,tokensValidAfterTime:'not-a-date'});
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:x.token,
    boundInvitation:x.invitation}),denial);
  x.setUser({...x.user,tokensValidAfterTime:null});
  await assert.rejects(x.policy.verifyForClaim({rawIdToken:x.token,
    boundInvitation:x.invitation}),denial);
});

test('clock is checked after final async evidence for both claim and confirmation',async()=>{
  const x=sessionFixture();
  let now=NOW+5;
  const make=(afterRead)=>createNewStaffInvitationSessionPolicy({
    verifyIdToken:async()=>x.claims,
    getUser:async()=>{now=afterRead;return x.user;},
    nowSeconds:()=>now});
  await assert.rejects(make(NOW+301).verifyForClaim({rawIdToken:x.token,
    boundInvitation:x.invitation}),denial);
  const original=await x.policy.verifyForClaim({rawIdToken:x.token,
    boundInvitation:x.invitation});
  const bound={...x.invitation,status:'claimed',claimFingerprint:original.sessionFingerprint};
  x.setUser({...x.user,multiFactor:{enrolledFactors:[{uid:'phone-1',factorId:'phone',
    enrollmentTime:new Date((NOW+7)*1000).toISOString()}]}});
  const confirmUser={...x.user,multiFactor:{enrolledFactors:[{uid:'phone-1',factorId:'phone',
    enrollmentTime:new Date((NOW+7)*1000).toISOString()}]}};
  const confirm=createNewStaffInvitationSessionPolicy({verifyIdToken:async()=>x.claims,
    getUser:async()=>{now=NOW+902;return confirmUser;},nowSeconds:()=>now});
  await assert.rejects(confirm.verifyForConfirmation({rawIdToken:x.token,
    boundInvitation:bound}),denial);
  const tokenExpiresDuringRead=createNewStaffInvitationSessionPolicy({
    verifyIdToken:async()=>({...x.claims,exp:NOW+6}),
    getUser:async()=>{now=NOW+6;return confirmUser;},nowSeconds:()=>now});
  await assert.rejects(tokenExpiresDuringRead.verifyForConfirmation({rawIdToken:x.token,
    boundInvitation:bound}),denial);
  const brokenClock=createNewStaffInvitationSessionPolicy({verifyIdToken:async()=>x.claims,
    getUser:async()=>confirmUser,nowSeconds:()=>{throw Error('clock-secret');}});
  await assert.rejects(brokenClock.verifyForConfirmation({rawIdToken:x.token,
    boundInvitation:bound}),denial);
});
