import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {createFixtureSafety,createTransactionBoundary} from './package9-recovery-delivery-fixture-safety.mjs';
import {bounded,settleStarted,observeStarted,createPreReadGate}
  from './package9-new-staff-mfa-preparation-guards.mjs';

// Prepared, unrun local demo matrix. These exact reviewed implementation bytes
// must match before any Admin SDK or Firestore emulator initialization.
const pinned=Object.freeze({
  'new-staff-mfa-completion-firestore-store.js':'552f2f4fb36b1aa027cbc8d9e3da7946e99222f54dd05b246a98c6273fd6fa14',
  'new-staff-mfa-completion-transaction-adapter.js':'ec557e1b1b7b2a6a24afbfebeafe41b6e3e574bb4193546b4f607c2f7cc66232',
  'new-staff-mfa-completion-policy.js':'53c81b9a17a2f51b847d0449650356f2f3399a80feceb4b419126d840ad0bebf',
  'privileged-role-setup-invitation-policy.js':'4f2e2b999454b8aa556fb0d7ad59f8351544220b8ad447efa3d4d1b74843a78a',
  'new-staff-provenance-policy.js':'5d75d0f4d97af83119cafe681d5702a6210a461cf2e9820bf8c0f2f02fdaac76'
});
const helperHash='33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7';
const host='127.0.0.1:8093',projectId='demo-pal-package9-new-staff-mfa';
const inheritedHost=process.env.FIRESTORE_EMULATOR_HOST||'';
if(inheritedHost&&inheritedHost!==host)throw Error('New-staff demo refuses unreviewed host.');
for(const name of ['GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID'])
  if(process.env[name]&&process.env[name]!==projectId)
    throw Error(`New-staff demo refuses ${name}.`);
if(process.env.FIREBASE_CONFIG){
  let config;try{config=JSON.parse(process.env.FIREBASE_CONFIG);}catch{throw Error('Bad demo Firebase config.');}
  if(config.projectId&&config.projectId!==projectId)throw Error('Wrong demo Firebase project.');
}
const digest=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
for(const [name,hash] of Object.entries(pinned))
  assert.equal(digest(fs.readFileSync(new URL(`../../functions-account-admin/${name}`,import.meta.url))),hash,name);
assert.equal(digest(fs.readFileSync(new URL('./package9-recovery-delivery-fixture-safety.mjs',import.meta.url))),helperHash);
const require=createRequire(import.meta.url);
const origin=require('../../functions-account-admin/new-staff-provenance-policy');
const invite=require('../../functions-account-admin/privileged-role-setup-invitation-policy');
const {createNewStaffMfaCompletionTransactionAdapter}=require(
  '../../functions-account-admin/new-staff-mfa-completion-transaction-adapter');
const {createNewStaffMfaCompletionFirestoreStore}=require(
  '../../functions-account-admin/new-staff-mfa-completion-firestore-store');
const T=3_700_000_100,RAW='synthetic.header.phoneMfaSignature_123456';
const denied=error=>error?.code==='permission-denied';

function loadAdmin(){
  const root=process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if(!root||!path.isAbsolute(root))throw Error('Reviewed absolute dependency root required.');
  return require(path.join(root,'node_modules','firebase-admin'));
}
function plan(label){
  const issuerBase={uid:'admin-demo',email:'admin-demo@example.test',role:'admin',
    factorType:'phone',factorUid:'admin-phone',authTime:T-90};
  const issuer=at=>({...issuerBase,ageSeconds:at-issuerBase.authTime});
  const issuerCurrent={uid:issuerBase.uid,role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=origin.reserveCreation({issuer:issuer(T),issuerCurrent,
    targetEmail:`${label}@example.test`,intendedRole:'office',
    idempotencyKey:`newstaff_${label}_123456`,now:T}).nextRecord;
  const available=origin.confirmCreation({reservation:reserved,createReceipt:{
    source:'acknowledged-createUser-result',operationId:reserved.operationId,
    uid:reserved.targetUid,email:reserved.targetEmail,authCreatedAt:(T+1)*1000},
    currentAuth:{uid:reserved.targetUid,email:reserved.targetEmail,createdAt:(T+1)*1000,
      disabled:false,emailVerified:false,enrolledFactors:[]},now:T+2}).nextRecord;
  const target={uid:available.targetUid,email:available.targetEmail,role:'employee',
    accessLevel:'employee',accountState:'active',profileDisabled:false,
    authUid:available.targetUid,authEmail:available.targetEmail,authDisabled:false,
    emailVerified:true,authCreatedAt:available.authCreatedAt,enrolledFactors:[]};
  const proof={uid:target.uid,authCreatedAt:target.authCreatedAt,
    markerId:available.operationId,neverEnrolled:true};
  const issued=invite.issueInvitation({issuer:issuer(T+5),issuerCurrent,target,
    provenance:proof,intendedRole:'office',idempotencyKey:`invitation_${label}_123456`,
    now:T+5}).nextRecord;
  const held=origin.reserveInvitation({provenance:available,issuer:issuer(T+5),
    issuerCurrent,invitationId:issued.invitationId,currentEmployee:target,now:T+5}).nextRecord;
  const firstFactor={uid:target.uid,email:target.email,emailVerified:true,authTime:T+2,
    issuedAt:T+3,revoked:false,secondFactor:false,sessionFingerprint:'b'.repeat(64)};
  const claimed=invite.claimInvitation({invitation:issued,issuerCurrent,target,
    provenance:proof,targetSession:firstFactor,now:T+7}).nextRecord;
  const consumed=origin.consumeForClaim({provenance:held,invitationId:issued.invitationId,
    verifiedSession:firstFactor,currentEmployee:target,now:T+7}).nextRecord;
  const profile={uid:target.uid,email:target.email,role:'employee',accessLevel:'employee',
    accountState:'active',disabled:false};
  const issuerProfile={uid:issuerBase.uid,email:issuerBase.email,role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false};
  const authUser={uid:target.uid,email:target.email,disabled:false,emailVerified:true,
    metadata:{creationTime:new Date(target.authCreatedAt).toISOString()},
    tokensValidAfterTime:undefined,multiFactor:{enrolledFactors:[{
      uid:'phone-demo',factorId:'phone',enrollmentTime:new Date((T+9)*1000).toISOString()}]}};
  const issuerAuth={uid:issuerBase.uid,email:issuerBase.email,disabled:false,emailVerified:true};
  const claims={uid:target.uid,email:target.email,email_verified:true,
    auth_time:T+10,iat:T+10,exp:T+3600,
    firebase:{sign_in_provider:'password',sign_in_second_factor:'phone',
      second_factor_identifier:'phone-demo'}};
  return {claimed,consumed,profile,issuerProfile,authUser,issuerAuth,claims,
    issuer,issuerCurrent,raw:{invitationId:issued.invitationId,rawIdToken:RAW},
    ids:{invitation:issued.invitationId,marker:available.operationId,target:target.uid,
      issuer:issuerBase.uid,audit:`${issued.invitationId}_3`}};
}
async function withFixture(db,label,exercise){
  const f=plan(label);
  const ref=(collection,id)=>db.collection(collection).doc(id);
  const refs={invitation:ref('staffSetupInvitations',f.ids.invitation),
    marker:ref('staffSetupProvenance',f.ids.marker),profile:ref('users',f.ids.target),
    issuer:ref('users',f.ids.issuer),audit:ref('staffSetupAudit',f.ids.audit)};
  const entries=[
    {doc:refs.invitation,owns:v=>v.invitationId===f.ids.invitation&&v.targetUid===f.ids.target},
    {doc:refs.marker,owns:v=>v.operationId===f.ids.marker&&v.targetUid===f.ids.target},
    {doc:refs.profile,owns:v=>v.uid===f.ids.target},
    {doc:refs.issuer,owns:v=>v.uid===f.ids.issuer&&v.email===f.issuerProfile.email},
    {doc:refs.audit,owns:v=>v.eventId===f.ids.audit&&v.invitationId===f.ids.invitation}
  ];
  const committed=new Map();
  const safety=createFixtureSafety(db,entries,committed);
  await safety.preflight();
  let now=T+12,authUser=f.authUser,claims=f.claims,beforeInvitationRead=null;
  const {wrapped,fault}=createTransactionBoundary(db,committed);
  const allowed=new Set(entries.map(row=>row.doc.path));
  const demoFirestore={
    collection:name=>({doc:id=>{
      const documentRef=ref(name,id);
      if(!allowed.has(documentRef.path))throw Error('Unreviewed demo path.');
      return documentRef;
    }}),
    runTransaction:callback=>wrapped.runTransaction(nativeTx=>callback({
      get:async documentRef=>{
        if(documentRef.path===refs.invitation.path&&beforeInvitationRead)
          await beforeInvitationRead();
        return nativeTx.get(documentRef);
      },
      update:(documentRef,value)=>nativeTx.update(documentRef,value),
      create:(documentRef,value)=>nativeTx.create(documentRef,value)
    }))
  };
  const store=createNewStaffMfaCompletionFirestoreStore({firestore:demoFirestore});
  const adapter=createNewStaffMfaCompletionTransactionAdapter({db:store,
    verifyIdToken:async(raw,checkRevoked)=>{
      if(raw!==RAW||checkRevoked!==true)throw Error('Unreviewed token verification.');
      return claims;
    },
    getUser:async uid=>uid===f.ids.target?authUser:uid===f.ids.issuer?f.issuerAuth:null,
    nowSeconds:()=>now});
  const read=async doc=>{const snap=await doc.get();return snap.exists?snap.data():null;};
  let uncertain=false;
  try{
    await safety.seedCreate(refs.invitation,f.claimed);
    await safety.createOwned(refs.marker,f.consumed);
    await safety.createOwned(refs.profile,f.profile);
    await safety.createOwned(refs.issuer,f.issuerProfile);
    await exercise({f,refs,adapter,read,fault,safety,committed,
      setNow:v=>{now=v;},setAuthUser:v=>{authUser=v;},setClaims:v=>{claims=v;},
      setBeforeInvitationRead:v=>{beforeInvitationRead=v;}});
  }catch(error){
    uncertain=error?.uncertain===true;
    throw error;
  }finally{if(safety.seedCommitted&&!uncertain)await safety.cleanup();}
}

test('new-staff completion real Firestore transaction matrix (prepared, unrun)',
  {skip:!inheritedHost},async()=>{
    const admin=loadAdmin();
    const app=admin.initializeApp({projectId},`pal-new-staff-${Date.now()}`);
    const db=app.firestore();
    try{
      await withFixture(db,'simultaneous',async x=>{
        const first=x.adapter.complete(x.f.raw),second=x.adapter.complete(x.f.raw);
        const results=await settleStarted([first,second],20000);
        assert.deepEqual(results.map(v=>v.decision).sort(),['FACTOR_CONFIRM','OBSERVE_ONLY']);
        assert.equal((await x.read(x.refs.invitation)).status,'factor-confirmed');
        assert.equal((await x.read(x.refs.audit)).transition,'FACTOR_CONFIRM');
      });
      await withFixture(db,'revocation',async x=>{
        const gate=createPreReadGate();
        x.setBeforeInvitationRead(gate.beforeRead);
        // Pause before the first Firestore read, so completion holds no
        // document lock while the independent revocation commits.
        const pending=observeStarted(x.adapter.complete(x.f.raw));
        let revokeError=null;
        try{
          await bounded(gate.entered);
          // Independently commit revocation before completion's first read.
          // This proves staged revocation precedence, not an SDK retry.
          const revoked=invite.revokeInvitation({invitation:x.f.claimed,
            issuer:x.f.issuer(T+12),issuerCurrent:x.f.issuerCurrent,now:T+12}).nextRecord;
          await bounded(x.safety.replaceOwned(x.refs.invitation,x.f.claimed,revoked),10000);
        }catch(error){revokeError=error;}
        finally{gate.release();}
        const outcome=await bounded(pending,10000);
        if(revokeError)throw revokeError;
        assert.equal(outcome.status,'rejected');
        assert.ok(denied(outcome.reason));
        assert.equal((await x.read(x.refs.invitation)).status,'revoked');
        assert.equal(await x.read(x.refs.audit),null);
      });
      await withFixture(db,'audit-collision',async x=>{
        await x.safety.createOwned(x.refs.audit,{eventId:x.f.ids.audit,
          invitationId:x.f.ids.invitation,unexpected:true});
        await assert.rejects(x.adapter.complete(x.f.raw),denied);
        assert.equal((await x.read(x.refs.invitation)).status,'claimed');
      });
      await withFixture(db,'audit-replay',async x=>{
        assert.equal((await x.adapter.complete(x.f.raw)).decision,'FACTOR_CONFIRM');
        const audit=await x.read(x.refs.audit);
        await x.safety.replaceOwned(x.refs.audit,audit,{...audit,transition:'BROKEN'});
        await assert.rejects(x.adapter.complete(x.f.raw),denied);
        await x.safety.replaceOwned(x.refs.audit,{...audit,transition:'BROKEN'},audit);
        await x.safety.deleteOwned(x.refs.audit,audit);
        await assert.rejects(x.adapter.complete(x.f.raw),denied);
      });
      await withFixture(db,'response-loss',async x=>{
        x.fault.loseResponseOnce=true;
        await assert.rejects(x.adapter.complete(x.f.raw),denied);
        assert.equal((await x.adapter.complete(x.f.raw)).decision,'OBSERVE_ONLY');
        assert.equal((await x.read(x.refs.audit)).transition,'FACTOR_CONFIRM');
      });
    }finally{await app.delete();}
    process.stdout.write('PAL_PACKAGE9_NEW_STAFF_MFA_MATRIX_COMPLETE\n');
  });
