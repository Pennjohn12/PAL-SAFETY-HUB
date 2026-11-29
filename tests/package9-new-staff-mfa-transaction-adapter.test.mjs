import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const origin=require('../functions-account-admin/new-staff-provenance-policy.js');
const invite=require('../functions-account-admin/privileged-role-setup-invitation-policy.js');
const {createNewStaffMfaCompletionTransactionAdapter}=require(
  '../functions-account-admin/new-staff-mfa-completion-transaction-adapter.js');
const NOW=1_800_000_000,RAW='header.payload.freshMfaSignature_123456';
const denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

class FakeDb{
  constructor(){this.docs=new Map();this.revisions=new Map();this.callbacks=0;
    this.beforeCommit=null;this.afterGet=null;this.failCreate=false;this.responseLoss=false;}
  put(path,value){this.docs.set(path,clone(value));this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  remove(path){this.docs.delete(path);this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  async runTransaction(callback){
    for(let attempt=0;attempt<4;attempt++){
      this.callbacks++;
      const reads=new Map(),writes=[];
      const tx={
        get:async path=>{
          if(!reads.has(path))reads.set(path,this.revisions.get(path)||0);
          const value=this.value(path);
          if(this.afterGet)await this.afterGet(path);
          return value;
        },
        update:(path,value)=>{writes.push(['update',path,clone(value)]);},
        create:(path,value)=>{
          if(this.failCreate)throw Error('synthetic atomic create failure');
          writes.push(['create',path,clone(value)]);
        }
      };
      const result=await callback(tx);
      if(this.beforeCommit){const hook=this.beforeCommit;this.beforeCommit=null;await hook(this);}
      if([...reads].some(([path,version])=>(this.revisions.get(path)||0)!==version))continue;
      if(writes.some(([kind,path])=>kind==='create'?this.docs.has(path):!this.docs.has(path)))
        throw Error('synthetic write precondition');
      for(const [,path,value] of writes)this.put(path,value);
      if(this.responseLoss){this.responseLoss=false;throw Error('synthetic postcommit response loss');}
      return result;
    }
    throw Error('synthetic transaction conflict');
  }
}

function fixture(){
  const db=new FakeDb();
  const issuerBase={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-90};
  const issuer=at=>({...issuerBase,ageSeconds:at-issuerBase.authTime});
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=origin.reserveCreation({issuer:issuer(NOW),issuerCurrent,
    targetEmail:'new@example.com',intendedRole:'office',idempotencyKey:'new_staff_request_1234',
    now:NOW}).nextRecord;
  const available=origin.confirmCreation({reservation:reserved,createReceipt:{
    source:'acknowledged-createUser-result',operationId:reserved.operationId,
    uid:reserved.targetUid,email:reserved.targetEmail,authCreatedAt:(NOW+1)*1000},
    currentAuth:{uid:reserved.targetUid,email:reserved.targetEmail,createdAt:(NOW+1)*1000,
      disabled:false,emailVerified:false,enrolledFactors:[]},now:NOW+2}).nextRecord;
  const target={uid:available.targetUid,email:available.targetEmail,role:'employee',
    accessLevel:'employee',accountState:'active',profileDisabled:false,
    authUid:available.targetUid,authEmail:available.targetEmail,authDisabled:false,
    emailVerified:true,authCreatedAt:available.authCreatedAt,enrolledFactors:[]};
  const proof={uid:target.uid,authCreatedAt:target.authCreatedAt,
    markerId:available.operationId,neverEnrolled:true};
  const issued=invite.issueInvitation({issuer:issuer(NOW+5),issuerCurrent,target,
    provenance:proof,intendedRole:'office',idempotencyKey:'staff_invite_123456',
    now:NOW+5}).nextRecord;
  const held=origin.reserveInvitation({provenance:available,issuer:issuer(NOW+5),
    issuerCurrent,invitationId:issued.invitationId,currentEmployee:target,now:NOW+5}).nextRecord;
  const firstFactor={uid:target.uid,email:target.email,emailVerified:true,authTime:NOW+2,
    issuedAt:NOW+3,revoked:false,secondFactor:false,sessionFingerprint:'b'.repeat(64)};
  const claimed=invite.claimInvitation({invitation:issued,issuerCurrent,target,
    provenance:proof,targetSession:firstFactor,now:NOW+7}).nextRecord;
  const consumed=origin.consumeForClaim({provenance:held,invitationId:issued.invitationId,
    verifiedSession:firstFactor,currentEmployee:target,now:NOW+7}).nextRecord;
  const profile={uid:target.uid,email:target.email,role:'employee',accessLevel:'employee',
    accountState:'active',disabled:false};
  const issuerProfile={uid:'admin-1',email:'admin@example.com',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false};
  const user={uid:target.uid,email:target.email,disabled:false,emailVerified:true,
    metadata:{creationTime:new Date(target.authCreatedAt).toISOString()},
    tokensValidAfterTime:undefined,multiFactor:{enrolledFactors:[{
      uid:'phone-1',factorId:'phone',enrollmentTime:new Date((NOW+9)*1000).toISOString()}]}};
  const issuerUser={uid:'admin-1',email:'admin@example.com',disabled:false,emailVerified:true};
  const claims={uid:target.uid,email:target.email,email_verified:true,
    auth_time:NOW+10,iat:NOW+10,exp:NOW+3600,
    firebase:{sign_in_provider:'password',sign_in_second_factor:'phone',
      second_factor_identifier:'phone-1'}};
  const paths={invitation:`staffSetupInvitations/${issued.invitationId}`,
    marker:`staffSetupProvenance/${available.operationId}`,
    profile:`users/${target.uid}`,issuer:`users/admin-1`,
    audit:`staffSetupAudit/${issued.invitationId}_3`};
  db.put(paths.invitation,claimed);db.put(paths.marker,consumed);
  db.put(paths.profile,profile);db.put(paths.issuer,issuerProfile);
  let now=NOW+12,authUser=user,tokenClaims=claims;
  const adapter=createNewStaffMfaCompletionTransactionAdapter({db,
    verifyIdToken:async()=>tokenClaims,
    getUser:async uid=>uid===target.uid?authUser:issuerUser,
    nowSeconds:()=>now});
  return {db,adapter,paths,claimed,consumed,profile,issuerProfile,user,claims,
    input:{invitationId:issued.invitationId,rawIdToken:RAW},
    setNow:value=>{now=value;},setUser:value=>{authUser=value;},
    setClaims:value=>{tokenClaims=value;}};
}

test('transaction creates one exact confirmation and immutable audit; replay only observes',async()=>{
  const f=fixture();
  const first=await f.adapter.complete(f.input);
  assert.equal(first.decision,'FACTOR_CONFIRM');
  assert.equal(f.db.value(f.paths.invitation).status,'factor-confirmed');
  assert.equal(f.db.value(f.paths.audit).transition,'FACTOR_CONFIRM');
  assert.deepEqual(f.db.value(f.paths.marker),f.consumed);
  const again=await f.adapter.complete(f.input);
  assert.equal(again.decision,'OBSERVE_ONLY');
  assert.equal(f.db.value(f.paths.audit).eventId,`${f.input.invitationId}_3`);
});

test('parallel completion has one creator and one observation under fake CAS retry',async()=>{
  const f=fixture();
  const result=await Promise.all([f.adapter.complete(f.input),f.adapter.complete(f.input)]);
  assert.deepEqual(result.map(x=>x.decision).sort(),['FACTOR_CONFIRM','OBSERVE_ONLY']);
  assert.ok(f.db.callbacks>=2);
  assert.equal(f.db.value(f.paths.audit).version,3);
});

test('synthetic callback retry rereads policy after exact read-version conflict',async()=>{
  const f=fixture();
  f.db.beforeCommit=async db=>db.put(f.paths.marker,f.consumed);
  const result=await f.adapter.complete(f.input);
  assert.equal(result.decision,'FACTOR_CONFIRM');
  assert.equal(f.db.callbacks,2);
});

test('audit collision or atomic create failure leaves claimed invitation unchanged',async()=>{
  const collision=fixture();
  collision.db.put(collision.paths.audit,{unexpected:true});
  await assert.rejects(collision.adapter.complete(collision.input),denial);
  assert.equal(collision.db.value(collision.paths.invitation).status,'claimed');
  const failure=fixture();failure.db.failCreate=true;
  await assert.rejects(failure.adapter.complete(failure.input),denial);
  assert.equal(failure.db.value(failure.paths.invitation).status,'claimed');
  assert.equal(failure.db.value(failure.paths.audit),null);
});

test('invitation, consumed marker and Employee profile drift deny without writes',async()=>{
  for(const [pathName,mutate] of [
    ['invitation',value=>({...value,targetUid:'wrong-user'})],
    ['marker',value=>({...value,invitationId:'c'.repeat(64)})],
    ['profile',value=>({...value,role:'office'})]
  ]){
    const f=fixture();f.db.put(f.paths[pathName],mutate(f.db.value(f.paths[pathName])));
    await assert.rejects(f.adapter.complete(f.input),denial);
    assert.equal(f.db.value(f.paths.audit),null);
  }
});

test('deadline crossing after audit read denies before staging writes',async()=>{
  const f=fixture();
  f.db.afterGet=async path=>{if(path===f.paths.audit)f.setNow(f.claimed.expiresAt);};
  await assert.rejects(f.adapter.complete(f.input),denial);
  assert.equal(f.db.value(f.paths.invitation).status,'claimed');
  assert.equal(f.db.value(f.paths.audit),null);
});

test('future enrollment and MFA times cannot create an unreplayable audit',async()=>{
  const f=fixture();
  f.setUser({...f.user,multiFactor:{enrolledFactors:[{
    ...f.user.multiFactor.enrolledFactors[0],
    enrollmentTime:new Date((NOW+13)*1000).toISOString()}]}});
  f.setClaims({...f.claims,auth_time:NOW+13,iat:NOW+13});
  await assert.rejects(f.adapter.complete(f.input),denial);
  assert.equal(f.db.value(f.paths.invitation).status,'claimed');
  assert.equal(f.db.value(f.paths.audit),null);
  f.setNow(NOW+13);
  assert.equal((await f.adapter.complete(f.input)).decision,'FACTOR_CONFIRM');
  assert.equal(f.db.value(f.paths.audit).occurredAt,NOW+13);
  assert.equal((await f.adapter.complete(f.input)).decision,'OBSERVE_ONLY');
});

test('Auth factor drift after audit read is caught by final read-only recheck',async()=>{
  const f=fixture();
  f.db.afterGet=async path=>{if(path===f.paths.audit)
    f.setUser({...f.user,multiFactor:{enrolledFactors:[]}});};
  await assert.rejects(f.adapter.complete(f.input),denial);
  assert.equal(f.db.value(f.paths.invitation).status,'claimed');
  assert.equal(f.db.value(f.paths.audit),null);
});

test('profile drift between callback read and commit triggers retry and denial',async()=>{
  const f=fixture();
  f.db.beforeCommit=async db=>db.put(f.paths.profile,{...f.profile,role:'office'});
  await assert.rejects(f.adapter.complete(f.input),denial);
  assert.equal(f.db.callbacks,2);
  assert.equal(f.db.value(f.paths.invitation).status,'claimed');
  assert.equal(f.db.value(f.paths.audit),null);
});

test('concurrent revocation wins before commit and completion does not revive it',async()=>{
  const f=fixture();
  f.db.beforeCommit=async db=>db.put(f.paths.invitation,
    invite.revokeInvitation({invitation:f.claimed,issuer:{uid:'admin-1',
      email:'admin@example.com',role:'admin',factorType:'phone',factorUid:'admin-phone',
      authTime:NOW-90,ageSeconds:102},issuerCurrent:{uid:'admin-1',role:'admin',
      accessLevel:'admin',accountState:'active',profileDisabled:false,authDisabled:false,
      emailVerified:true},now:NOW+12}).nextRecord);
  await assert.rejects(f.adapter.complete(f.input),denial);
  assert.equal(f.db.value(f.paths.invitation).status,'revoked');
  assert.equal(f.db.value(f.paths.audit),null);
});

test('completed replay requires exact audit; response loss retries as observation',async()=>{
  const f=fixture();f.db.responseLoss=true;
  await assert.rejects(f.adapter.complete(f.input),denial);
  assert.equal(f.db.value(f.paths.invitation).status,'factor-confirmed');
  assert.equal((await f.adapter.complete(f.input)).decision,'OBSERVE_ONLY');
  f.db.remove(f.paths.audit);
  await assert.rejects(f.adapter.complete(f.input),denial);
  f.db.put(f.paths.audit,{unexpected:true});
  await assert.rejects(f.adapter.complete(f.input),denial);
});
