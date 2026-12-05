import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {isDeepStrictEqual} from 'node:util';
import {bounded,observeStarted} from './package9-new-staff-mfa-preparation-guards.mjs';
import {createTransactionBoundary,createFixtureSafety}
  from './package9-recovery-delivery-fixture-safety.mjs';
import {runOwnedFinalizationFixture}
  from './package9-disabled-origin-finalization-fixture-lifecycle.mjs';

const host='127.0.0.1:8096',projectId='demo-pal-package9-disabled-origin-finalization';
const inheritedHost=process.env.FIRESTORE_EMULATOR_HOST||'';
if(inheritedHost&&inheritedHost!==host)throw Error('P9 finalization environment denied.');
for(const name of ['GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID'])
  if(process.env[name]&&process.env[name]!==projectId)throw Error('P9 finalization project denied.');
const digestBytes=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const pins=Object.freeze({
  '../../functions-account-admin/new-staff-provenance-policy.js':'291ebde03edb6c2891a948a1f01c0e8a10b6be0eb7f1ec859a20ba8e9ba53a8e',
  '../../functions-account-admin/new-staff-disabled-origin-finalization-transaction-adapter.js':'1581b1cd40fd542a1005d7882a4df968ada9584d0e417c003f7ddda9566271ee',
  '../../functions-account-admin/new-staff-disabled-origin-finalization-firestore-store.js':'3c989b1569bed52717774754fde9aea107d5090a257ffde07800d3c6eebd313a',
  './package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
  './package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7'});
for(const [name,hash] of Object.entries(pins))assert.equal(digestBytes(
  fs.readFileSync(new URL(name,import.meta.url))),hash,name);
const require=createRequire(import.meta.url);
const policy=require('../../functions-account-admin/new-staff-provenance-policy');
const {createNewStaffDisabledOriginFinalizationTransactionAdapter}=require(
  '../../functions-account-admin/new-staff-disabled-origin-finalization-transaction-adapter');
const {createNewStaffDisabledOriginFinalizationFirestoreStore}=require(
  '../../functions-account-admin/new-staff-disabled-origin-finalization-firestore-store');
const NOW=1_800_000_000,HMAC_KEY=Buffer.alloc(32,0x37),HEX=/^[a-f0-9]{64}$/;
const UID=/^staff_[a-f0-9]{48}$/;
const digest=email=>crypto.createHmac('sha256',HMAC_KEY).update(email).digest('hex');
const fingerprint=()=>crypto.createHash('sha256')
  .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0').update(HMAC_KEY).digest('hex');
function loadAdmin(){const root=process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if(!root||!path.isAbsolute(root)||!fs.statSync(root).isDirectory())
    throw Error('P9 finalization dependencies denied.');
  return require(path.join(root,'node_modules','firebase-admin'));
}

function owned(path,value){
  if(!value||typeof value!=='object'||Array.isArray(value))return false;
  const [collection,id,...extra]=path.split('/');if(extra.length)return false;
  if(collection==='staffSetupConfig')return id==='emailClaimHmacV1'
    &&value.schemaVersion==='P9_EMAIL_CLAIM_KEY_CONFIG_V1';
  if(collection==='staffSetupProvenance')return id===value.operationId&&HEX.test(id)
    &&UID.test(value.targetUid);
  if(collection==='staffSetupEmailClaims')return id===`hmacv1_${value.digest}`
    &&HEX.test(value.operationId)&&UID.test(value.targetUid);
  if(collection==='staffSetupUidClaims')return id===value.targetUid
    &&UID.test(id)&&HEX.test(value.operationId);
  if(collection==='staffSetupAudit')return id===value.eventId
    &&id.startsWith(`${value.operationId}_`)&&/^[a-f0-9]{64}_[123]$/.test(id);
  if(collection==='users')return id===value.uid&&UID.test(id)
    &&value.staffSetupOperationId&&HEX.test(value.staffSetupOperationId);
  return false;
}
function refsFor(db,fenced){
  const mail=digest(fenced.targetEmail),operationId=fenced.operationId;
  return Object.freeze({
    operation:db.collection('staffSetupProvenance').doc(operationId),
    config:db.collection('staffSetupConfig').doc('emailClaimHmacV1'),
    email:db.collection('staffSetupEmailClaims').doc(`hmacv1_${mail}`),
    uid:db.collection('staffSetupUidClaims').doc(fenced.targetUid),
    audit1:db.collection('staffSetupAudit').doc(`${operationId}_1`),
    audit2:db.collection('staffSetupAudit').doc(`${operationId}_2`),
    audit3:db.collection('staffSetupAudit').doc(`${operationId}_3`),
    profile:db.collection('users').doc(fenced.targetUid)});
}
async function fixture(db,{clock=()=>NOW,register=()=>{}}={}){
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reservedDecision=policy.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:`p9-${crypto.randomBytes(8).toString('hex')}@example.com`,intendedRole:'office',
    idempotencyKey:`request_${crypto.randomBytes(8).toString('hex')}`,now:NOW});
  const fencedDecision=policy.fenceCreation({reservation:reservedDecision.nextRecord,
    issuer:{...issuer,ageSeconds:60},issuerCurrent,now:NOW});
  const fenced=fencedDecision.nextRecord,refs=refsFor(db,fenced),committed=new Map();
  const entries=Object.values(refs).map(doc=>({doc,owns:value=>owned(doc.path,value)}));
  const safety=createFixtureSafety(db,entries,committed);
  const context={refs,safety,fenced,committed};
  register(context);
  await safety.preflight();
  const mail=digest(fenced.targetEmail);
  const seed={operation:fenced,
    config:{schemaVersion:'P9_EMAIL_CLAIM_KEY_CONFIG_V1',scheme:'hmac-sha256-v1',
      keyId:'p9-staff-email-v1',keyFingerprint:fingerprint(),status:'active'},
    email:{schemaVersion:policy.VERSION,scheme:'hmac-sha256-v1',keyId:'p9-staff-email-v1',
      digest:mail,operationId:fenced.operationId,targetUid:fenced.targetUid,
      intentFingerprint:fenced.intentFingerprint,createdAt:fenced.reservedAt},
    uid:{schemaVersion:policy.VERSION,targetUid:fenced.targetUid,
      operationId:fenced.operationId,intentFingerprint:fenced.intentFingerprint,
      createdAt:fenced.reservedAt},audit1:reservedDecision.event,audit2:fencedDecision.event};
  await safety.seedCreate(refs.operation,seed.operation);
  for(const name of ['config','email','uid','audit1','audit2'])
    await safety.createOwned(refs[name],seed[name]);
  const {wrapped,fault}=createTransactionBoundary(db,committed);
  const store=createNewStaffDisabledOriginFinalizationFirestoreStore({firestore:wrapped});
  const adapter=createNewStaffDisabledOriginFinalizationTransactionAdapter({db:store,
    emailHmacKey:HMAC_KEY,nowSeconds:clock});
  const input={operationId:fenced.operationId,
    createReceipt:{source:'acknowledged-createUser-result',operationId:fenced.operationId,
      uid:fenced.targetUid,email:fenced.targetEmail,authCreatedAt:NOW*1000},
    currentAuth:{uid:fenced.targetUid,email:fenced.targetEmail,createdAt:NOW*1000,
      disabled:true,emailVerified:false,enrolledFactors:[]}};
  return Object.assign(context,{adapter,fault,input,seed});
}
async function settle(operations){
  const results=await bounded(Promise.all(operations.map(observeStarted)),20000);
  return results;
}

test('new-staff disabled-origin finalization real Firestore matrix (prepared, unrun)',
  {timeout:120000,skip:!inheritedHost},async()=>{
    const admin=loadAdmin();
    const app=admin.initializeApp({projectId},`pal-p9-finalization-${Date.now()}`);
    const db=app.firestore();
    async function run(body,options){
      return runOwnedFinalizationFixture({
        setup:register=>fixture(db,{...options,register}),body});
    }
    try{
      await run(async(f,track)=>{
        const expected=policy.confirmDisabledCreation({fenced:f.fenced,
          createReceipt:f.input.createReceipt,currentAuth:f.input.currentAuth,now:NOW});
        const first=await bounded(track(f.adapter.finalize(f.input)));
        assert.equal(first.decision,'CONFIRM_DISABLED_ORIGIN');
        const replay=await bounded(track(f.adapter.finalize(f.input)));
        assert.equal(replay.decision,'OBSERVE_ONLY');
        assert.deepEqual((await f.refs.operation.get()).data(),expected.nextRecord);
        assert.deepEqual((await f.refs.audit3.get()).data(),expected.event);
        assert.deepEqual((await f.refs.profile.get()).data(),{
          schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:f.fenced.targetUid,
          email:f.fenced.targetEmail,role:'employee',accessLevel:'employee',
          accountState:'new-staff-setup-pending',disabled:true,
          registrationProvenance:'admin-controlled-disabled-v1',
          staffSetupOperationId:f.fenced.operationId,authCreatedAt:NOW*1000,createdAt:NOW});
      });
      await run(async(f,track)=>{
        const results=await settle([track(f.adapter.finalize(f.input)),
          track(f.adapter.finalize(f.input))]);
        assert.deepEqual(results.map(x=>x.status),['fulfilled','fulfilled']);
        assert.deepEqual(results.map(x=>x.value.decision).sort(),
          ['CONFIRM_DISABLED_ORIGIN','OBSERVE_ONLY']);
      });
      await run(async(f,track)=>{
        f.fault.loseResponseOnce=true;
        assert.equal((await settle([track(f.adapter.finalize(f.input))]))[0].status,'rejected');
        assert.equal((await bounded(track(f.adapter.finalize(f.input)))).decision,'OBSERVE_ONLY');
      });
      for(const collision of ['profile','audit3'])await run(async(f,track)=>{
        const value=collision==='profile'?{uid:f.fenced.targetUid,email:f.fenced.targetEmail,
          staffSetupOperationId:f.fenced.operationId,fixtureCollision:true}
          :{schemaVersion:policy.VERSION,eventId:`${f.fenced.operationId}_3`,
            operationId:f.fenced.operationId,actorUid:f.fenced.issuerUid,
            transition:'FIXTURE_COLLISION',occurredAt:NOW,version:3};
        await f.safety.createOwned(f.refs[collision],value);
        await assert.rejects(bounded(track(f.adapter.finalize(f.input))),
          {code:'permission-denied'});
        assert.equal((await f.refs.operation.get()).data().version,2);
      });
      for(const mutation of ['config','email','uid'])await run(async(f,track)=>{
        const original=f.seed[mutation],changed={...original,
          ...(mutation==='config'?{status:'disabled'}:{operationId:'a'.repeat(64)})};
        await f.safety.replaceOwned(f.refs[mutation],original,changed);
        await assert.rejects(bounded(track(f.adapter.finalize(f.input))),
          {code:'permission-denied'});
      });
      let clockCalls=0;await run(async(f,track)=>{
        await assert.rejects(bounded(track(f.adapter.finalize(f.input))),
          {code:'permission-denied'});
        assert.equal((await f.refs.operation.get()).data().version,2);
      },{clock:()=>++clockCalls===1?NOW:NOW+301});
      await run(async(f,track)=>{
        f.fault.retryCallbackOnce=true;
        assert.equal((await bounded(track(f.adapter.finalize(f.input)))).decision,
          'CONFIRM_DISABLED_ORIGIN');
        // The helper deliberately aborts and restarts one real transaction;
        // this is not a claim about automatic SDK callback retry behavior.
        assert.equal(f.fault.callbackRuns,2);
      });
      console.log('PAL_PACKAGE9_DISABLED_ORIGIN_FINALIZATION_MATRIX_COMPLETE');
    }finally{await app.delete();}
  });
