import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {createFixtureSafety,createTransactionBoundary}
  from './package9-recovery-delivery-fixture-safety.mjs';
import {settleStarted} from './package9-new-staff-mfa-preparation-guards.mjs';

const pinned=Object.freeze({
  'new-staff-provenance-policy.js':'291ebde03edb6c2891a948a1f01c0e8a10b6be0eb7f1ec859a20ba8e9ba53a8e',
  'new-staff-creation-fence-transaction-adapter.js':'0fcd76c85e99177ee5c27caf83647e5059ed8099bd261edaefb62aabc1802264',
  'new-staff-creation-fence-firestore-store.js':'506b5bb57483bd2dc7ed82da09f8de3dacaead23fe93e7f64e800bd612c5ed69'
});
const helperHash='33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7';
const drainHelperHash='ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d';
const host='127.0.0.1:8094',projectId='demo-pal-package9-creation-fence';
const inheritedHost=process.env.FIRESTORE_EMULATOR_HOST||'';
if(inheritedHost&&inheritedHost!==host)throw Error('Creation-fence demo refuses unreviewed host.');
for(const name of ['GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID'])
  if(process.env[name]&&process.env[name]!==projectId)throw Error('Wrong demo project.');
const digest=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
for(const [name,hash] of Object.entries(pinned))assert.equal(digest(fs.readFileSync(
  new URL(`../../functions-account-admin/${name}`,import.meta.url))),hash,name);
assert.equal(digest(fs.readFileSync(new URL('./package9-recovery-delivery-fixture-safety.mjs',
  import.meta.url))),helperHash);
assert.equal(digest(fs.readFileSync(new URL('./package9-new-staff-mfa-preparation-guards.mjs',
  import.meta.url))),drainHelperHash);
const require=createRequire(import.meta.url);
const provenance=require('../../functions-account-admin/new-staff-provenance-policy');
const {createNewStaffCreationFenceTransactionAdapter}=require(
  '../../functions-account-admin/new-staff-creation-fence-transaction-adapter');
const {createNewStaffCreationFenceFirestoreStore}=require(
  '../../functions-account-admin/new-staff-creation-fence-firestore-store');
const T=3_700_100_000,denied=error=>error?.code==='permission-denied';
function loadAdmin(){const root=process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if(!root||!path.isAbsolute(root))throw Error('Reviewed dependency root required.');
  return require(path.join(root,'node_modules','firebase-admin'));}
function plan(label){
  const issuer={uid:`admin-${label}`,email:`admin-${label}@example.test`,role:'admin',
    factorType:'phone',factorUid:`phone-${label}`,authTime:T-90};
  const current={uid:issuer.uid,role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...issuer,ageSeconds:90},
    issuerCurrent:current,targetEmail:`staff-${label}@example.test`,intendedRole:'office',
    idempotencyKey:`fence_${label}_123456`,now:T}).nextRecord;
  const profile={uid:issuer.uid,email:issuer.email,role:'admin',accessLevel:'admin',
    accountState:'active',disabled:false};
  const auth={uid:issuer.uid,email:issuer.email,disabled:false,emailVerified:true};
  return {issuer,reserved,profile,auth,ids:{operation:reserved.operationId,
    issuer:issuer.uid,audit:`${reserved.operationId}_2`}};
}
async function withFixture(db,label,exercise){
  const f=plan(label),ref=(name,id)=>db.collection(name).doc(id);
  const refs={record:ref('staffSetupProvenance',f.ids.operation),
    issuer:ref('users',f.ids.issuer),audit:ref('staffSetupAudit',f.ids.audit)};
  const entries=[
    {doc:refs.record,owns:v=>v.operationId===f.ids.operation&&v.targetUid===f.reserved.targetUid},
    {doc:refs.issuer,owns:v=>v.uid===f.ids.issuer&&v.email===f.issuer.email},
    {doc:refs.audit,owns:v=>v.operationId===f.ids.operation&&v.eventId===f.ids.audit}
  ];
  const committed=new Map(),safety=createFixtureSafety(db,entries,committed);
  await safety.preflight();let auth=f.auth,now=T;
  const {wrapped,fault}=createTransactionBoundary(db,committed);
  const allowed=new Set(entries.map(row=>row.doc.path));
  const demo={collection:name=>({doc:id=>{const value=ref(name,id);
    if(!allowed.has(value.path))throw Error('Unreviewed demo path.');return value;}}),
    runTransaction:callback=>wrapped.runTransaction(callback)};
  const make=()=>createNewStaffCreationFenceTransactionAdapter({
    db:createNewStaffCreationFenceFirestoreStore({firestore:demo}),
    getIssuerAuth:async uid=>uid===f.ids.issuer?auth:null,nowSeconds:()=>now});
  let uncertain=false;
  try{
    await safety.seedCreate(refs.record,f.reserved);await safety.createOwned(refs.issuer,f.profile);
    await exercise({f,refs,safety,fault,make,committed,
      setAuth:value=>{auth=value;},setNow:value=>{now=value;}});
  }catch(error){uncertain=error?.uncertain===true;throw error;}
  finally{if(safety.seedCommitted&&!uncertain)await safety.cleanup();}
}

test('new-staff creation fence real Firestore matrix (prepared, unrun)',
  {skip:!inheritedHost},async()=>{
    const admin=loadAdmin(),app=admin.initializeApp({projectId},`pal-fence-${Date.now()}`);
    const db=app.firestore();
    try{
      await withFixture(db,'race',async x=>{
        const a=x.make(),b=x.make();
        // Drain both already-started native transactions before fixture cleanup,
        // even if either one rejects or the bounded wait becomes uncertain.
        const adapters=[a,b];
        const results=await settleStarted(adapters.map(adapter=>adapter.acquire({
          operationId:x.f.ids.operation,issuer:x.f.issuer})),20000);
        assert.deepEqual(results.map(v=>v.decision).sort(),['FENCE_CREATION','OBSERVE_ONLY']);
        assert.equal(results.filter(v=>'ticket' in v).length,1);
        const winner=results.findIndex(v=>v.decision==='FENCE_CREATION');
        const authorized=await adapters[winner].authorizeCreateOnce({ticket:results[winner].ticket,
          operationId:x.f.ids.operation,issuer:x.f.issuer});
        assert.equal(authorized.decision,'AUTHORIZE_CREATE_ONCE');
        await assert.rejects(adapters[winner].authorizeCreateOnce({ticket:results[winner].ticket,
          operationId:x.f.ids.operation,issuer:x.f.issuer}),denied);
        await assert.rejects(adapters[1-winner].authorizeCreateOnce({ticket:results[winner].ticket,
          operationId:x.f.ids.operation,issuer:x.f.issuer}),denied);
      });
      await withFixture(db,'response',async x=>{
        const adapter=x.make();x.fault.loseResponseOnce=true;
        await assert.rejects(adapter.acquire({operationId:x.f.ids.operation,issuer:x.f.issuer}),denied);
        const replay=await x.make().acquire({operationId:x.f.ids.operation,issuer:x.f.issuer});
        assert.equal(replay.decision,'OBSERVE_ONLY');assert.equal('ticket' in replay,false);
      });
      await withFixture(db,'retry',async x=>{
        // This is an intentional aborted real transaction followed by a fresh
        // transaction, not evidence of an automatic SDK conflict retry.
        x.fault.retryCallbackOnce=true;const result=await x.make().acquire({
          operationId:x.f.ids.operation,issuer:x.f.issuer});
        assert.equal(result.decision,'FENCE_CREATION');assert.ok(x.fault.callbackRuns>=2);
      });
      await withFixture(db,'collision',async x=>{
        await x.safety.createOwned(x.refs.audit,{schemaVersion:provenance.VERSION,
          eventId:x.f.ids.audit,operationId:x.f.ids.operation,actorUid:x.f.ids.issuer,
          transition:'BROKEN',occurredAt:T,version:2});
        await assert.rejects(x.make().acquire({operationId:x.f.ids.operation,
          issuer:x.f.issuer}),denied);
        const snapshot=await x.refs.record.get();assert.equal(snapshot.data().status,'auth-create-reserved');
      });
      await withFixture(db,'drift',async x=>{
        const adapter=x.make(),acquired=await adapter.acquire({operationId:x.f.ids.operation,
          issuer:x.f.issuer});
        const before=(await x.refs.audit.get()).data(),changed={...before,occurredAt:before.occurredAt+1};
        await x.safety.replaceOwned(x.refs.audit,before,changed);
        await assert.rejects(adapter.authorizeCreateOnce({ticket:acquired.ticket,
          operationId:x.f.ids.operation,issuer:x.f.issuer}),denied);
        await x.safety.replaceOwned(x.refs.audit,changed,before);
      });
    }finally{await app.delete();}
    process.stdout.write('PAL_PACKAGE9_CREATION_FENCE_MATRIX_COMPLETE\n');
  });
