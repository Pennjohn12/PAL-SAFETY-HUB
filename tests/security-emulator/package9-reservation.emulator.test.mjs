import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {bounded} from './package9-new-staff-mfa-preparation-guards.mjs';
import {createOwnedReservationConfig,createReservationFixtureBoundary,finalizeReservationSuite}
  from './package9-reservation-fixture-safety.mjs';

const pinned=Object.freeze({
  'new-staff-provenance-policy.js':'291ebde03edb6c2891a948a1f01c0e8a10b6be0eb7f1ec859a20ba8e9ba53a8e',
  'new-staff-reservation-firestore-adapter.js':'645f2c5660c8a06f74dea1471d773bfc62e1f76a91c0a43ec288261f25b41b2a'
});
const fixtureHash='6690c68e2014e7d54a2585dcd0b1815a521b003efd68e17e73ce76a3d32773da';
const drainHash='ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d';
const transactionHelperHash='33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7';
const host='127.0.0.1:8095',projectId='demo-pal-package9-reservation';
const inheritedHost=process.env.FIRESTORE_EMULATOR_HOST||'';
if(inheritedHost&&inheritedHost!==host)throw Error('Reservation demo refuses unreviewed host.');
for(const name of ['GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID'])
  if(process.env[name]&&process.env[name]!==projectId)throw Error('Wrong demo project.');
const digest=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
for(const [name,hash] of Object.entries(pinned))assert.equal(digest(fs.readFileSync(
  new URL(`../../functions-account-admin/${name}`,import.meta.url))),hash,name);
assert.equal(digest(fs.readFileSync(new URL('./package9-reservation-fixture-safety.mjs',
  import.meta.url))),fixtureHash);
assert.equal(digest(fs.readFileSync(new URL('./package9-new-staff-mfa-preparation-guards.mjs',
  import.meta.url))),drainHash);
assert.equal(digest(fs.readFileSync(new URL('./package9-recovery-delivery-fixture-safety.mjs',
  import.meta.url))),transactionHelperHash);
const require=createRequire(import.meta.url);
const provenance=require('../../functions-account-admin/new-staff-provenance-policy');
const {createNewStaffReservationFirestoreAdapter}=require(
  '../../functions-account-admin/new-staff-reservation-firestore-adapter');
const T=3_700_200_000,KEY=Buffer.alloc(32,0x47),WRONG_KEY=Buffer.alloc(32,0x63);
const denied=error=>error?.code==='permission-denied';
const keyFingerprint=key=>crypto.createHash('sha256')
  .update('PAL_P9_STAFF_EMAIL_KEY_IDENTITY_V1\0','utf8').update(key).digest('hex');
const config=Object.freeze({schemaVersion:'P9_EMAIL_CLAIM_KEY_CONFIG_V1',
  scheme:'hmac-sha256-v1',keyId:'p9-staff-email-v1',
  keyFingerprint:keyFingerprint(KEY),status:'active'});
function loadAdmin(){const root=process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if(!root||!path.isAbsolute(root))throw Error('Reviewed dependency root required.');
  return require(path.join(root,'node_modules','firebase-admin'));}
function request(label,key=`request_${label}_123456`){return {
  issuer:{uid:`admin-${label}`,email:`admin-${label}@example.test`,role:'admin',
    factorType:'phone',factorUid:`phone-${label}`,authTime:T-90},
  issuerCurrent:{uid:`admin-${label}`,role:'admin',accessLevel:'admin',
    accountState:'active',profileDisabled:false,authDisabled:false,emailVerified:true},
  targetEmail:`staff-${label}@example.test`,intendedRole:'office',idempotencyKey:key};}
async function withFixture(db,label,options,exercise){
  let now=T;const boundary=createReservationFixtureBoundary(db,{...options,
    afterRead:async path=>{if(options?.afterRead)await options.afterRead(path,()=>now,value=>{now=value;});}});
  const make=(key=KEY)=>createNewStaffReservationFirestoreAdapter({
    firestore:boundary.firestore,emailHmacKey:key,nowSeconds:()=>now});
  let uncertain=false;try{await exercise({boundary,make,request:request(label),
    setNow:value=>{now=value;}});}catch(error){uncertain=error?.uncertain===true;throw error;}
  finally{if(uncertain&&options?.suiteState)options.suiteState.uncertain=true;
    if(!uncertain)await boundary.cleanup();}
}

test('new-staff reservation real Firestore matrix (prepared, unrun)',
  {skip:!inheritedHost},async()=>{
    const admin=loadAdmin(),app=admin.initializeApp({projectId},`pal-reservation-${Date.now()}`);
    const db=app.firestore(),configRef=db.collection('staffSetupConfig').doc('emailClaimHmacV1');
    let cleanupConfig;const suiteState={uncertain:false};
    try{
      cleanupConfig=await createOwnedReservationConfig(db,configRef,config);
      await withFixture(db,'replay',{suiteState},async x=>{
        const first=await x.make().reserve(x.request);
        assert.equal(first.decision,'CREATE_RESERVATION');
        const replay=await x.make().reserve(x.request);
        assert.deepEqual(replay,{decision:'OBSERVE_ONLY',operationId:first.operationId,
          targetUid:first.targetUid});
        assert.ok(x.boundary.allPreflighted());
        assert.match(x.boundary.pathFor('uid'),/^staffSetupUidClaims\/staff_[a-f0-9]{48}$/);
      });
      await withFixture(db,'race',{firstWave:2,suiteState},async x=>{
        const second={...x.request,idempotencyKey:'request_race_987654'};
        const results=await bounded(Promise.allSettled([
          x.make().reserve(x.request),x.make().reserve(second)]),20000);
        assert.equal(results.filter(v=>v.status==='fulfilled'
          &&v.value.decision==='CREATE_RESERVATION').length,1);
        assert.equal(results.filter(v=>v.status==='rejected'&&denied(v.reason)).length,1);
        assert.ok(x.boundary.allPreflighted());
      });
      await withFixture(db,'wrong-key',{firstWave:2,suiteState},async x=>{
        const results=await bounded(Promise.allSettled([x.make().reserve(x.request),
          x.make(WRONG_KEY).reserve({...x.request,idempotencyKey:'request_wrong_987654'})]),
        20000);
        assert.equal(results.filter(v=>v.status==='fulfilled').length,1);
        assert.equal(results.filter(v=>v.status==='rejected'&&denied(v.reason)).length,1);
      });
      for(const collisionKind of ['audit','uid'])await withFixture(db,`collision-${collisionKind}`,{
        suiteState,
        beforeNative:async boundary=>{
          const collisionPath=boundary.pathFor(collisionKind);
          const operation=boundary.pathFor('operation').split('/')[1];
          const value=collisionKind==='audit'?{schemaVersion:provenance.VERSION,
            eventId:`${operation}_1`,operationId:operation,actorUid:'admin-collision',
            transition:'BROKEN',occurredAt:T,version:1}:{schemaVersion:provenance.VERSION,
            targetUid:collisionPath.split('/')[1],operationId:'a'.repeat(64),
            intentFingerprint:'b'.repeat(64),createdAt:T};
          await boundary.seedOwned(collisionPath,value);
        }},async x=>{await assert.rejects(x.make().reserve(x.request),denied);});
      await withFixture(db,'partial',{suiteState},async x=>{
        await x.make().reserve(x.request);await x.boundary.deleteOwned(x.boundary.pathFor('audit'));
        await assert.rejects(x.make().reserve(x.request),denied);
      });
      await withFixture(db,'response',{suiteState},async x=>{
        x.boundary.fault.loseResponseOnce=true;
        await assert.rejects(x.make().reserve(x.request),denied);
        assert.equal((await x.make().reserve(x.request)).decision,'OBSERVE_ONLY');
      });
      await withFixture(db,'late',{suiteState,afterRead:async(path,_get,set)=>{
        if(path.startsWith('staffSetupAudit/'))set(T+301);}},async x=>{
        await assert.rejects(x.make().reserve(x.request),denied);
      });
    }finally{await finalizeReservationSuite({uncertain:suiteState.uncertain,
      cleanupConfig,closeApp:()=>app.delete()});}
    process.stdout.write('PAL_PACKAGE9_RESERVATION_MATRIX_COMPLETE\n');
  });
