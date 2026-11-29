import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {bounded,settleStarted} from './package9-new-staff-mfa-preparation-guards.mjs';
import {createTransactionBoundary,createFixtureSafety}
  from './package9-recovery-delivery-fixture-safety.mjs';
import {runOwnedFinalizationFixture}
  from './package9-disabled-origin-finalization-fixture-lifecycle.mjs';

const host='127.0.0.1:8098',projectId='demo-pal-package9-email-setup-outcome';
const inheritedHost=process.env.FIRESTORE_EMULATOR_HOST||'';
if(inheritedHost&&inheritedHost!==host)throw Error('P9 email setup environment denied.');
for(const name of ['GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID'])
  if(process.env[name]&&process.env[name]!==projectId)throw Error('P9 email setup project denied.');
const digestBytes=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const pins=Object.freeze({
  '../../functions-account-admin/new-staff-provenance-policy.js':'5d75d0f4d97af83119cafe681d5702a6210a461cf2e9820bf8c0f2f02fdaac76',
  '../../functions-account-admin/new-staff-email-setup-activation-policy.js':'53a21675dc5140ad5f00622b4ead038cf485edd3b08959a4c5dd7d82653c6ed8',
  '../../functions-account-admin/new-staff-email-setup-transaction-adapter.js':'874ba57e15ecdaf4fc198ac081b99d1ffe10326ad0f1ef6521212899e6fe5105',
  '../../functions-account-admin/new-staff-email-setup-firestore-store.js':'59bee45a271b1dddd8dd5cd1936b26cf11bea1e85a5254012c5f78a339a07a75',
  '../../functions-account-admin/new-staff-email-setup-activation-outcome-policy.js':'e142f2802095cff0dfe590c64c9b545f91a927490cdbf12dba5287e8906a2d1e',
  '../../functions-account-admin/new-staff-email-setup-activation-outcome-transaction-adapter.js':'6ca574cd5a0516bf2022ad3d90038fd2eee0dda6ce6ae163fbdd96308d629521',
  '../../functions-account-admin/new-staff-email-setup-activation-outcome-firestore-store.js':'0709b6dd688de35e7d94f0cffc8df544d466a532ddd9d04ffbb29849516db641',
  '../../functions-account-admin/new-staff-create-receipt-transaction-adapter.js':'d80ad8e98ad89ed75956cd0a63265834517c61987121f7b6d9f5ed79bae72bfc',
  '../../functions-account-admin/new-staff-create-receipt-firestore-store.js':'467ef89cec0d291062cc6338cb5a4fa0cd22ce9a2ff90265036077330d69c05e',
  '../../functions-account-admin/new-staff-email-setup-invitation-issue-coordinator.js':'38d252836a69fb2020a8b42fbbe3464fd67da5314d6ab30a0098e66c8b0ae718',
  '../../functions-account-admin/new-staff-email-setup-invitation-possession-policy.js':'01fcee52583a9542d269be4aef8c5f1412e43afa6fac99f6cd0918b12606880b',
  '../../functions-account-admin/new-staff-email-setup-invitation-possession-adapter.js':'c5383e35e5ed0720047cebf2881e1c434c43cb4874a69f788f221f7b52a4e0a0',
  '../../functions-account-admin/new-staff-email-setup-invitation-possession-firestore-store.js':'9b81f8e296baf3a3f89cf9da7fced2137e05865b6875eb639a5a6413b3f58085',
  './package9-new-staff-mfa-preparation-guards.mjs':'ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d',
  './package9-recovery-delivery-fixture-safety.mjs':'33e7d07bcc07763b98c1800a766edcc54ce9c0d2ee69bd95c1459900d5f195e7',
  './package9-disabled-origin-finalization-fixture-lifecycle.mjs':'60661de59dc83b353d1b67a4043cb69f41bd5ae63c91a3420dcf0784c061a53f'});
for(const [name,hash] of Object.entries(pins))assert.equal(digestBytes(
  fs.readFileSync(new URL(name,import.meta.url))),hash,name);
const require=createRequire(import.meta.url);
const provenance=require('../../functions-account-admin/new-staff-provenance-policy');
const emailPolicy=require('../../functions-account-admin/new-staff-email-setup-activation-policy');
const outcomePolicy=require(
  '../../functions-account-admin/new-staff-email-setup-activation-outcome-policy');
const {createNewStaffEmailSetupTransactionAdapter}=require(
  '../../functions-account-admin/new-staff-email-setup-transaction-adapter');
const {createNewStaffEmailSetupFirestoreStore}=require(
  '../../functions-account-admin/new-staff-email-setup-firestore-store');
const {createNewStaffEmailSetupActivationOutcomeTransactionAdapter}=require(
  '../../functions-account-admin/new-staff-email-setup-activation-outcome-transaction-adapter');
const {createNewStaffEmailSetupActivationOutcomeFirestoreStore}=require(
  '../../functions-account-admin/new-staff-email-setup-activation-outcome-firestore-store');
const {VERSION:RECEIPT_VERSION,createNewStaffCreateReceiptTransactionAdapter}=require(
  '../../functions-account-admin/new-staff-create-receipt-transaction-adapter');
const {createNewStaffCreateReceiptFirestoreStore}=require(
  '../../functions-account-admin/new-staff-create-receipt-firestore-store');
const {createNewStaffEmailSetupInvitationIssueCoordinator}=require(
  '../../functions-account-admin/new-staff-email-setup-invitation-issue-coordinator');
const {createNewStaffEmailSetupInvitationPossessionAdapter}=require(
  '../../functions-account-admin/new-staff-email-setup-invitation-possession-adapter');
const {createNewStaffEmailSetupInvitationPossessionFirestoreStore}=require(
  '../../functions-account-admin/new-staff-email-setup-invitation-possession-firestore-store');
const NOW=1_800_000_000,HEX=/^[a-f0-9]{64}$/,UID=/^staff_[a-f0-9]{48}$/;
const SECRET_A='A'.repeat(43),SECRET_B='B'.repeat(43),ATTEMPT='b'.repeat(64);
function loadAdmin(){const root=process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
  if(!root||!path.isAbsolute(root)||!fs.statSync(root).isDirectory())
    throw Error('P9 email setup dependencies denied.');
  return require(path.join(root,'node_modules','firebase-admin'));
}
function owned(docPath,value){
  if(!value||typeof value!=='object'||Array.isArray(value))return false;
  const [collection,id,...extra]=docPath.split('/');if(extra.length)return false;
  if(collection==='staffSetupProvenance')return id===value.operationId&&HEX.test(id)
    &&UID.test(value.targetUid)&&value.status==='disabled-origin-confirmed';
  if(collection==='staffSetupAudit')return id===value.eventId
    &&(id===`${value.operationId}_2`&&value.transition==='FENCE_CREATION'
      ||id===`${value.operationId}_3`&&value.transition==='CONFIRM_DISABLED_ORIGIN');
  if(collection==='users'&&UID.test(id))return id===value.uid
    &&value.staffSetupOperationId&&HEX.test(value.staffSetupOperationId);
  if(collection==='users')return id==='admin-1'&&value.uid===id&&value.role==='admin';
  if(collection==='staffSetupEmailSetupClaims')return id===value.operationId
    &&HEX.test(id)&&HEX.test(value.setupId);
  if(collection==='staffSetupEmailSetups')return id===value.setupId
    &&HEX.test(id)&&HEX.test(value.operationId);
  if(collection==='staffSetupEmailSetupAudit')return id===value.eventId
    &&id.startsWith(`${value.setupId}_`)&&/^[a-f0-9]{64}_[12]$/.test(id);
  if(collection==='staffSetupEmailSetupOutcomes')return id===value.outcomeId
    &&HEX.test(id)&&HEX.test(value.setupId)&&HEX.test(value.operationId);
  if(collection==='staffSetupEmailSetupOutcomeAudit')return id===value.eventId
    &&id===`${value.outcomeId}_1`&&/^[a-f0-9]{64}_1$/.test(id);
  if(collection==='staffSetupCreateReceipts')return id===value.receiptId
    &&id===value.operationId&&HEX.test(id)&&HEX.test(value.receiptHash);
  if(collection==='staffSetupEmailSetupPossessions')return id===value.possessionId
    &&HEX.test(id)&&HEX.test(value.setupId)&&HEX.test(value.operationId);
  if(collection==='staffSetupEmailSetupPossessionAudit')return id===value.eventId
    &&id===`${value.possessionId}_1`&&/^[a-f0-9]{64}_1$/.test(id);
  return false;
}
function makeRefs(db,operationId,setupIds){
  const refs={origin:db.collection('staffSetupProvenance').doc(operationId),
    audit2:db.collection('staffSetupAudit').doc(`${operationId}_2`),
    audit3:db.collection('staffSetupAudit').doc(`${operationId}_3`),
    receipt:db.collection('staffSetupCreateReceipts').doc(operationId),
    issuer:db.collection('users').doc('admin-1'),claim:db.collection(
      'staffSetupEmailSetupClaims').doc(operationId)};
  for(const [label,setupId] of Object.entries(setupIds)){
    refs[`setup${label}`]=db.collection('staffSetupEmailSetups').doc(setupId);
    refs[`audit${label}1`]=db.collection('staffSetupEmailSetupAudit').doc(`${setupId}_1`);
    refs[`audit${label}2`]=db.collection('staffSetupEmailSetupAudit').doc(`${setupId}_2`);
    const possessionId=crypto.createHash('sha256').update(JSON.stringify([
      'P9_EMAIL_SETUP_INVITATION_POSSESSION_V1','possession',setupId])).digest('hex');
    refs[`possession${label}`]=db.collection(
      'staffSetupEmailSetupPossessions').doc(possessionId);
    refs[`possession${label}Audit`]=db.collection(
      'staffSetupEmailSetupPossessionAudit').doc(`${possessionId}_1`);
    const outcomeId=outcomePolicy.outcomeIdFor(setupId,ATTEMPT);
    refs[`outcome${label}`]=db.collection('staffSetupEmailSetupOutcomes').doc(outcomeId);
    refs[`outcome${label}Audit`]=db.collection(
      'staffSetupEmailSetupOutcomeAudit').doc(`${outcomeId}_1`);
  }
  return refs;
}
async function fixture(db,{clock=()=>NOW,register=()=>{}}={}){
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:`p9-${crypto.randomBytes(8).toString('hex')}@example.com`,
    intendedRole:'office',idempotencyKey:`request_${crypto.randomBytes(8).toString('hex')}`,
    now:NOW}).nextRecord;
  const fencedTransition=provenance.fenceCreation({reservation:reserved,
    issuer:{...issuer,ageSeconds:60},issuerCurrent,now:NOW}),
    fenced=fencedTransition.nextRecord,audit2=fencedTransition.event;
  const createReceipt={source:'acknowledged-createUser-result',operationId:fenced.operationId,
    uid:fenced.targetUid,email:fenced.targetEmail,authCreatedAt:NOW*1000};
  const targetAuth={uid:fenced.targetUid,email:fenced.targetEmail,createdAt:NOW*1000,
    disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced,createReceipt,
    currentAuth:targetAuth,now:NOW});const origin=confirmed.nextRecord,audit3=confirmed.event;
  const receiptHash=crypto.createHash('sha256').update(JSON.stringify([RECEIPT_VERSION,
    'receipt',origin.operationId,origin.targetUid,origin.targetEmail,origin.authCreatedAt,
    audit2.eventId])).digest('hex');
  const receiptRecord={schemaVersion:RECEIPT_VERSION,receiptId:origin.operationId,
    operationId:origin.operationId,targetUid:origin.targetUid,targetEmail:origin.targetEmail,
    authCreatedAt:origin.authCreatedAt,source:'acknowledged-createUser-result',
    fenceEventId:audit2.eventId,receiptHash,recordedAt:NOW};
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  const issuerProfile={uid:'admin-1',email:'admin@example.com',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false};
  const setupIds={};for(const [label,secret] of Object.entries({A:SECRET_A,B:SECRET_B})){
    setupIds[label]=emailPolicy.reserveEmailSetup({origin,createReceipt,
      currentAuth:targetAuth,audit3,profile,issuer,issuerCurrent,
      invitationSecret:secret,now:NOW}).setupId;
  }
  const refs=makeRefs(db,origin.operationId,setupIds);
  refs.target=db.collection('users').doc(origin.targetUid);
  const committed=new Map(),entries=Object.values(refs).map(doc=>({doc,
    owns:value=>owned(doc.path,value)}));
  const safety=createFixtureSafety(db,entries,committed),context={refs,safety,committed,
    origin,audit2,audit3,receiptRecord,profile,issuerProfile,issuer,issuerCurrent,targetAuth,
    createReceipt,setupIds};
  register(context);await safety.preflight();
  await safety.seedCreate(refs.origin,origin);
  await safety.createOwned(refs.audit2,audit2);await safety.createOwned(refs.receipt,receiptRecord);
  await safety.createOwned(refs.audit3,audit3);await safety.createOwned(refs.target,profile);
  await safety.createOwned(refs.issuer,issuerProfile);
  const {wrapped,fault}=createTransactionBoundary(db,committed);
  const store=createNewStaffEmailSetupFirestoreStore({firestore:wrapped});
  const adapter=createNewStaffEmailSetupTransactionAdapter({db:store,
    getIssuerAuth:async()=>({uid:'admin-1',email:'admin@example.com',disabled:false,
      emailVerified:true,createdAt:(NOW-10_000)*1000,
      enrolledFactors:[{uid:'admin-phone',factorId:'phone'}]}),
    getTargetAuth:async()=>structuredClone(targetAuth),nowSeconds:clock});
  const enabledAuth={...targetAuth,disabled:false};
  const outcomeStore=createNewStaffEmailSetupActivationOutcomeFirestoreStore({firestore:wrapped});
  const outcomeAdapter=createNewStaffEmailSetupActivationOutcomeTransactionAdapter({
    db:outcomeStore,getTargetAuth:async()=>structuredClone(enabledAuth),nowSeconds:clock});
  const receiptStore=createNewStaffCreateReceiptFirestoreStore({firestore:wrapped});
  const receiptAuthority=createNewStaffCreateReceiptTransactionAdapter({db:receiptStore,
    nowSeconds:clock});
  const possessionStore=createNewStaffEmailSetupInvitationPossessionFirestoreStore({
    firestore:wrapped});
  const possessionAdapter=createNewStaffEmailSetupInvitationPossessionAdapter({
    db:possessionStore,receiptAuthority,getTargetAuth:async()=>structuredClone(targetAuth),
    nowSeconds:clock});
  const input=secret=>({operationId:origin.operationId,issuer,createReceipt,
    invitationSecret:secret});
  const outcomeInput=providerEnableResult=>({operationId:origin.operationId,
    issuerUid:origin.issuerUid,createReceipt,providerEnableResult});
  return Object.assign(context,{adapter,outcomeAdapter,receiptAuthority,possessionAdapter,fault,
    input,outcomeInput,enabledAuth});
}
async function prepareOutcome(f,track,secret=SECRET_A){
  const label=secret===SECRET_A?'A':'B';
  const reserved=await bounded(track(f.adapter.reserve(f.input(secret))));
  assert.equal(reserved.decision,'RESERVE_EMAIL_SETUP');
  const fenced=await bounded(track(f.adapter.fenceActivation({...f.input(secret),
    activationAttemptId:ATTEMPT})));
  assert.equal(fenced.decision,'FENCE_ACTIVATION_ATTEMPT');
  const setup=(await f.refs[`setup${label}`].get()).data();
  const activationAudit=(await f.refs[`audit${label}2`].get()).data();
  assert.equal(setup.status,'activation-outcome-unknown');
  return {label,setup,activationAudit};
}
function acknowledged(f,setup){return {
  source:'acknowledged-updateUser-disabled-false-result',operationId:f.origin.operationId,
  setupId:setup.setupId,activationAttemptId:setup.activationAttemptId,
  uid:setup.targetUid,email:setup.targetEmail,authCreatedAt:setup.targetAuthCreatedAt,
  disabled:false};}
function expectedOutcome(f,setup,activationAudit,providerEnableResult){
  return outcomePolicy.decideActivationOutcome({setup,activationAudit,origin:f.origin,
    originAudit:f.audit3,profile:f.profile,createReceipt:f.createReceipt,
    providerEnableResult,currentAuth:f.enabledAuth,now:NOW});
}
async function assertDeniedInputsUnchanged(f,setup,label){
  assert.deepEqual((await f.refs.target.get()).data(),f.profile);
  assert.deepEqual((await f.refs[`setup${label}`].get()).data(),setup);
}

test('new-staff email setup and invitation real Firestore matrix (prepared, unrun)',
  {timeout:120000,skip:!inheritedHost},async()=>{
    const admin=loadAdmin(),app=admin.initializeApp({projectId},`pal-p9-email-${Date.now()}`);
    const db=app.firestore();
    async function run(body,options){return runOwnedFinalizationFixture({
      setup:register=>fixture(db,{...options,register}),body});}
    try{
      await run(async(f,track)=>{
        const {label,setup,activationAudit}=await prepareOutcome(f,track);
        const provider=acknowledged(f,setup),expected=expectedOutcome(f,setup,
          activationAudit,provider);
        const raced=await settleStarted([track(f.outcomeAdapter.decide(f.outcomeInput(provider))),
          track(f.outcomeAdapter.decide(f.outcomeInput(provider)))]);
        assert.deepEqual(raced.map(value=>value.decision).sort(),
          ['CONFIRM_LIMITED_SETUP_WINDOW','OBSERVE_ONLY']);
        assert.deepEqual((await f.refs[`outcome${label}`].get()).data(),expected.nextRecord);
        assert.deepEqual((await f.refs[`outcome${label}Audit`].get()).data(),expected.event);
        assert.equal(raced.find(value=>value.decision==='OBSERVE_ONLY').setupWindowConfirmed,
          false);
        await assertDeniedInputsUnchanged(f,setup,label);
      });
      await run(async(f,track)=>{
        const {label,setup,activationAudit}=await prepareOutcome(f,track);
        const expected=expectedOutcome(f,setup,activationAudit,null);
        const result=await bounded(track(f.outcomeAdapter.decide(f.outcomeInput(null))));
        assert.equal(result.decision,'QUARANTINE_ACTIVATION');
        assert.equal(result.setupWindowConfirmed,false);
        assert.deepEqual((await f.refs[`outcome${label}`].get()).data(),expected.nextRecord);
        assert.deepEqual((await f.refs[`outcome${label}Audit`].get()).data(),expected.event);
        await assertDeniedInputsUnchanged(f,setup,label);
      });
      await run(async(f,track)=>{
        const {label,setup}=await prepareOutcome(f,track),provider=acknowledged(f,setup);
        const raced=await Promise.allSettled([
          track(f.outcomeAdapter.decide(f.outcomeInput(provider))),
          track(f.outcomeAdapter.decide(f.outcomeInput(null)))]);
        assert.equal(raced.filter(value=>value.status==='fulfilled').length,1);
        assert.equal(raced.filter(value=>value.status==='rejected').length,1);
        assert.equal(raced.find(value=>value.status==='rejected').reason.code,
          'permission-denied');
        const outcome=(await f.refs[`outcome${label}`].get()).data();
        const audit=(await f.refs[`outcome${label}Audit`].get()).data();
        assert.ok(['enable-acknowledged-setup-window','activation-quarantined']
          .includes(outcome.status));
        assert.equal(audit.reason,outcome.reason);
        await assertDeniedInputsUnchanged(f,setup,label);
      });
      await run(async(f,track)=>{
        const {label,setup,activationAudit}=await prepareOutcome(f,track);
        const provider=acknowledged(f,setup),expected=expectedOutcome(f,setup,
          activationAudit,provider);
        await f.safety.createOwned(f.refs[`outcome${label}Audit`],expected.event);
        await assert.rejects(bounded(track(f.outcomeAdapter.decide(
          f.outcomeInput(provider)))),{code:'permission-denied'});
        assert.equal((await f.refs[`outcome${label}`].get()).exists,false);
        assert.deepEqual((await f.refs[`outcome${label}Audit`].get()).data(),expected.event);
        await assertDeniedInputsUnchanged(f,setup,label);
      });
      await run(async(f,track)=>{
        const {label,setup}=await prepareOutcome(f,track),provider=acknowledged(f,setup);
        f.fault.loseResponseOnce=true;
        await assert.rejects(bounded(track(f.outcomeAdapter.decide(f.outcomeInput(provider)))),
          {code:'permission-denied'});
        assert.equal((await bounded(track(f.outcomeAdapter.decide(
          f.outcomeInput(provider))))).decision,'OBSERVE_ONLY');
        assert.equal((await f.refs[`outcome${label}`].get()).exists,true);
        assert.equal((await f.refs[`outcome${label}Audit`].get()).exists,true);
        await assertDeniedInputsUnchanged(f,setup,label);
      });
      await run(async(f,track)=>{
        const {label,setup}=await prepareOutcome(f,track),provider=acknowledged(f,setup);
        await bounded(track(f.outcomeAdapter.decide(f.outcomeInput(provider))));
        const auditRef=f.refs[`outcome${label}Audit`],audit=(await auditRef.get()).data();
        await f.safety.deleteOwned(auditRef,audit);
        await assert.rejects(bounded(track(f.outcomeAdapter.decide(
          f.outcomeInput(provider)))),{code:'permission-denied'});
        assert.equal((await auditRef.get()).exists,false);
        assert.equal((await f.refs[`outcome${label}`].get()).exists,true);
        await assertDeniedInputsUnchanged(f,setup,label);
      });
      await run(async(f,track)=>{
        const {label,setup}=await prepareOutcome(f,track),provider=acknowledged(f,setup);
        const auditRef=f.refs[`audit${label}2`],original=(await auditRef.get()).data();
        const altered={...original,occurredAt:original.occurredAt+1};
        await f.safety.replaceOwned(auditRef,original,altered);
        await assert.rejects(bounded(track(f.outcomeAdapter.decide(
          f.outcomeInput(provider)))),{code:'permission-denied'});
        assert.equal((await f.refs[`outcome${label}`].get()).exists,false);
        assert.equal((await f.refs[`outcome${label}Audit`].get()).exists,false);
        assert.deepEqual((await f.refs.target.get()).data(),f.profile);
        assert.deepEqual((await f.refs[`setup${label}`].get()).data(),setup);
        assert.deepEqual((await auditRef.get()).data(),altered);
      });
      await run(async(f,track)=>{
        const {label,setup}=await prepareOutcome(f,track),provider=acknowledged(f,setup);
        const original=f.profile,changed={...original,accountState:'active'};
        await f.safety.replaceOwned(f.refs.target,original,changed);
        await assert.rejects(bounded(track(f.outcomeAdapter.decide(
          f.outcomeInput(provider)))),{code:'permission-denied'});
        assert.equal((await f.refs[`outcome${label}`].get()).exists,false);
        assert.equal((await f.refs[`outcome${label}Audit`].get()).exists,false);
        assert.deepEqual((await f.refs.target.get()).data(),changed);
        assert.deepEqual((await f.refs[`setup${label}`].get()).data(),setup);
      });
      await run(async(f,track)=>{
        const {label,setup}=await prepareOutcome(f,track),provider=acknowledged(f,setup);
        await f.safety.deleteOwned(f.refs[`audit${label}2`],
          (await f.refs[`audit${label}2`].get()).data());
        await assert.rejects(bounded(track(f.outcomeAdapter.decide(
          f.outcomeInput(provider)))),{code:'permission-denied'});
        assert.equal((await f.refs[`outcome${label}`].get()).exists,false);
        assert.equal((await f.refs[`outcome${label}Audit`].get()).exists,false);
        assert.deepEqual((await f.refs.target.get()).data(),f.profile);
        assert.deepEqual((await f.refs[`setup${label}`].get()).data(),setup);
      });
      await run(async(f,track)=>{
        const {label,setup}=await prepareOutcome(f,track),provider=acknowledged(f,setup);
        const result=await bounded(track(f.outcomeAdapter.decide(f.outcomeInput(provider))));
        assert.equal(result.setupWindowConfirmed,true);
        assert.equal(result.decision,'CONFIRM_LIMITED_SETUP_WINDOW');
        assert.equal(JSON.stringify((await f.refs[`outcome${label}`].get()).data())
          .includes(SECRET_A),false);
        assert.equal(result.enableAuthorized,undefined);
        assert.equal(result.profileActivationAuthorized,undefined);
        await assertDeniedInputsUnchanged(f,setup,label);
      });
      await run(async(f,track)=>{
        const deliveries=[];
        const mailer={deliver:async value=>{deliveries.push(structuredClone(value));
          return {deliveryId:'fixture-delivery',acceptedAt:NOW};}};
        const issueA=createNewStaffEmailSetupInvitationIssueCoordinator({
          receiptAuthority:f.receiptAuthority,reservation:f.adapter,mailer,
          generateSecret:()=>SECRET_A});
        const issueB=createNewStaffEmailSetupInvitationIssueCoordinator({
          receiptAuthority:f.receiptAuthority,reservation:f.adapter,mailer,
          generateSecret:()=>SECRET_B});
        const issued=await Promise.allSettled([track(issueA.issue({operationId:f.origin.operationId,
          issuer:f.issuer})),track(issueB.issue({operationId:f.origin.operationId,
          issuer:f.issuer}))]);
        assert.equal(issued.filter(value=>value.status==='fulfilled').length,1);
        assert.equal(issued.filter(value=>value.status==='rejected').length,1);
        assert.equal(deliveries.length,1);
        const invitationSecret=deliveries[0].invitationSecret;
        const consumed=await settleStarted([
          track(f.possessionAdapter.consume({operationId:f.origin.operationId,invitationSecret})),
          track(f.possessionAdapter.consume({operationId:f.origin.operationId,invitationSecret}))]);
        assert.deepEqual(consumed.map(value=>value.decision).sort(),
          ['CONFIRM_INVITATION_POSSESSION','OBSERVE_ONLY']);
        const label=invitationSecret===SECRET_A?'A':'B';
        const record=(await f.refs[`possession${label}`].get()).data();
        const audit=(await f.refs[`possession${label}Audit`].get()).data();
        assert.equal((await bounded(track(f.possessionAdapter.consume({
          operationId:f.origin.operationId,invitationSecret})))).decision,'OBSERVE_ONLY');
        assert.deepEqual((await f.refs[`possession${label}`].get()).data(),record);
        assert.deepEqual((await f.refs[`possession${label}Audit`].get()).data(),audit);
        assert.equal(JSON.stringify([record,audit]).includes(invitationSecret),false);
      });
      await run(async(f,track)=>{
        const coordinator=createNewStaffEmailSetupInvitationIssueCoordinator({
          receiptAuthority:f.receiptAuthority,reservation:f.adapter,
          mailer:{deliver:async()=>({deliveryId:'wrong-secret',acceptedAt:NOW})},
          generateSecret:()=>SECRET_A});
        await bounded(track(coordinator.issue({operationId:f.origin.operationId,
          issuer:f.issuer})));
        await assert.rejects(bounded(track(f.possessionAdapter.consume({
          operationId:f.origin.operationId,invitationSecret:SECRET_B}))),
        {code:'permission-denied'});
        assert.equal((await f.refs.possessionA.get()).exists,false);
        assert.equal((await f.refs.possessionAAudit.get()).exists,false);
      });
      let expiryNow=NOW;
      await run(async(f,track)=>{
        const coordinator=createNewStaffEmailSetupInvitationIssueCoordinator({
          receiptAuthority:f.receiptAuthority,reservation:f.adapter,
          mailer:{deliver:async()=>({deliveryId:'expired',acceptedAt:NOW})},
          generateSecret:()=>SECRET_A});
        await bounded(track(coordinator.issue({operationId:f.origin.operationId,
          issuer:f.issuer})));expiryNow=NOW+900;
        await assert.rejects(bounded(track(f.possessionAdapter.consume({
          operationId:f.origin.operationId,invitationSecret:SECRET_A}))),
        {code:'permission-denied'});
      },{clock:()=>expiryNow});
      await run(async(f,track)=>{
        const coordinator=createNewStaffEmailSetupInvitationIssueCoordinator({
          receiptAuthority:f.receiptAuthority,reservation:f.adapter,
          mailer:{deliver:async()=>({deliveryId:'missing-audit',acceptedAt:NOW})},
          generateSecret:()=>SECRET_A});
        await bounded(track(coordinator.issue({operationId:f.origin.operationId,
          issuer:f.issuer})));
        const audit=(await f.refs.auditA1.get()).data();
        await f.safety.deleteOwned(f.refs.auditA1,audit);
        await assert.rejects(bounded(track(f.possessionAdapter.consume({
          operationId:f.origin.operationId,invitationSecret:SECRET_A}))),
        {code:'permission-denied'});
        assert.equal((await f.refs.possessionA.get()).exists,false);
        assert.equal((await f.refs.possessionAAudit.get()).exists,false);
      });
      console.log('PAL_PACKAGE9_EMAIL_SETUP_INVITATION_MATRIX_COMPLETE');
    }finally{await app.delete();}
  });
