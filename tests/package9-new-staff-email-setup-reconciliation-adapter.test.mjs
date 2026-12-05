import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const setupPolicy=require('../functions-account-admin/new-staff-email-setup-activation-policy.js');
const outcomePolicy=require(
  '../functions-account-admin/new-staff-email-setup-activation-outcome-policy.js');
const {createNewStaffEmailSetupReconciliationAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-reconciliation-adapter.js');
const {createNewStaffEmailSetupReconciliationComposition}=require(
  '../functions-account-admin/new-staff-email-setup-reconciliation-composition.js');
const {createNewStaffCreateReceiptTransactionAdapter}=require(
  '../functions-account-admin/new-staff-create-receipt-transaction-adapter.js');

const NOW=1_800_000_000,denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

function evidence({version=2,outcomeKind=null}={}){
  const operator={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const operatorCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...operator,ageSeconds:60},
    issuerCurrent:operatorCurrent,targetEmail:'new@example.com',intendedRole:'office',
    idempotencyKey:'request_123456789',now:NOW}).nextRecord;
  const fenceTransition=provenance.fenceCreation({reservation:reserved,
    issuer:{...operator,ageSeconds:60},issuerCurrent:operatorCurrent,now:NOW});
  const fenced=fenceTransition.nextRecord;
  const receipt={source:'acknowledged-createUser-result',operationId:fenced.operationId,
    uid:fenced.targetUid,email:fenced.targetEmail,authCreatedAt:NOW*1000};
  const targetAuth={uid:fenced.targetUid,email:fenced.targetEmail,createdAt:NOW*1000,
    disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced,createReceipt:receipt,
    currentAuth:targetAuth,now:NOW});
  const origin=confirmed.nextRecord,originAudit=confirmed.event;
  const targetProfile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  const operatorProfile={uid:operator.uid,email:operator.email,role:'admin',accessLevel:'admin',
    accountState:'active',disabled:false};
  const reservation=setupPolicy.reserveEmailSetup({origin,createReceipt:receipt,
    currentAuth:targetAuth,audit3:originAudit,profile:targetProfile,issuer:operator,
    issuerCurrent:operatorCurrent,invitationSecret:'S'.repeat(43),now:NOW});
  let setup=reservation.nextRecord,activationAudit=null;
  if(version===2){const activation=setupPolicy.fenceActivationAttempt({origin,
      createReceipt:receipt,currentAuth:targetAuth,audit3:originAudit,profile:targetProfile,
      issuer:operator,issuerCurrent:operatorCurrent,invitationSecret:'S'.repeat(43),setup,
      activationAttemptId:'b'.repeat(64),now:NOW+1});
    setup=activation.nextRecord;activationAudit=activation.event;}
  const claim={schemaVersion:'P9_EMAIL_SETUP_ORIGIN_CLAIM_V1',operationId:origin.operationId,
    setupId:setup.setupId,createdAt:setup.createdAt};
  const records=new Map([
    [`staffSetupProvenance/${origin.operationId}`,origin],
    [`staffSetupAudit/${origin.operationId}_3`,originAudit],
    [`users/${origin.targetUid}`,targetProfile],[`users/${operator.uid}`,operatorProfile],
    [`staffSetupEmailSetupClaims/${origin.operationId}`,claim],
    [`staffSetupEmailSetups/${setup.setupId}`,setup],
    [`staffSetupEmailSetupAudit/${setup.setupId}_1`,reservation.event],
  ]);
  if(version===2)records.set(`staffSetupEmailSetupAudit/${setup.setupId}_2`,activationAudit);
  let currentTargetAuth=targetAuth;
  if(outcomeKind){currentTargetAuth={...targetAuth,disabled:false};
    const providerEnableResult=outcomeKind==='confirmed'
      ?{source:'acknowledged-updateUser-disabled-false-result',operationId:setup.operationId,
        setupId:setup.setupId,activationAttemptId:setup.activationAttemptId,uid:setup.targetUid,
        email:setup.targetEmail,authCreatedAt:setup.targetAuthCreatedAt,disabled:false}:null;
    const decided=outcomePolicy.decideActivationOutcome({setup,activationAudit,origin,
      originAudit,profile:targetProfile,createReceipt:receipt,providerEnableResult,
      currentAuth:currentTargetAuth,now:NOW+2});
    records.set(`staffSetupEmailSetupOutcomes/${decided.outcomeId}`,decided.nextRecord);
    records.set(`staffSetupEmailSetupOutcomeAudit/${decided.outcomeId}_1`,decided.event);
  }
  return {operationId:origin.operationId,operator,operatorProfile,receipt,targetAuth:currentTargetAuth,
    fenced,fenceAudit:fenceTransition.event,origin,setup,records};
}

function harness(options={}){
  const e=evidence(options),reads=[],authReads=[];let beforeTransaction=null;
  const get=async(path,phase)=>{reads.push(`${phase}:${path}`);
    return clone(e.records.has(path)?e.records.get(path):null);};
  const db={get:path=>get(path,'initial'),runTransaction:async callback=>{
      if(beforeTransaction)beforeTransaction(e.records);
      return callback({get:path=>get(path,'transaction')});}};
  const dependencies={db,readCreateReceipt:async operationId=>{
      authReads.push(`receipt:${operationId}`);return clone(e.receipt);},
    getOperatorAuth:async uid=>{authReads.push(`operator:${uid}`);
      return {uid:e.operator.uid,email:e.operator.email,createdAt:(NOW-1000)*1000,
        disabled:false,emailVerified:true,
        enrolledFactors:[{uid:e.operator.factorUid,factorId:'phone'}]};},
    getTargetAuth:async uid=>{authReads.push(`target:${uid}`);return clone(e.targetAuth);},
    nowSeconds:()=>NOW+2};
  const adapter=createNewStaffEmailSetupReconciliationAdapter(dependencies);
  return {e,reads,authReads,adapter,dependencies,
    beforeTransaction:value=>{beforeTransaction=value;}};
}

test('version one reads only its exact named reservation closure',async()=>{
  const h=harness({version:1});
  const value=await h.adapter.inspect({operationId:h.e.operationId},h.e.operator);
  assert.equal(value.decision,'OBSERVE_ACTIVE_RESERVATION');
  assert.equal(h.reads.filter(path=>path.includes(`${h.e.setup.setupId}_2`)).length,2);
  assert.equal(h.reads.some(path=>path.includes('staffSetupEmailSetupOutcomes/')),false);
  assert.equal(h.reads.some(path=>path.includes('staffSetupEmailSetupOutcomeAudit/')),false);
  assert.deepEqual(h.authReads,['operator:admin-1',`receipt:${h.e.operationId}`,
    `target:${h.e.origin.targetUid}`]);
});

test('version one requires fence-audit absence initially and transaction-fresh',async()=>{
  const existing=harness({version:1});
  existing.e.records.set(`staffSetupEmailSetupAudit/${existing.e.setup.setupId}_2`,{});
  await assert.rejects(existing.adapter.inspect({operationId:existing.e.operationId},
    existing.e.operator),denial);
  const inserted=harness({version:1});inserted.beforeTransaction(records=>records.set(
    `staffSetupEmailSetupAudit/${inserted.e.setup.setupId}_2`,{}));
  await assert.rejects(inserted.adapter.inspect({operationId:inserted.e.operationId},
    inserted.e.operator),denial);
});

test('version two reads the exact fence and deterministic outcome slots',async()=>{
  const h=harness(),value=await h.adapter.inspect({operationId:h.e.operationId},h.e.operator);
  assert.equal(value.decision,'OBSERVE_ACTIVE_FENCE_DISABLED');
  assert.equal(h.reads.filter(path=>path.includes(`${h.e.setup.setupId}_2`)).length,2);
  assert.equal(h.reads.filter(path=>path.includes('staffSetupEmailSetupOutcomes/')).length,2);
  assert.equal(h.reads.filter(path=>path.includes('staffSetupEmailSetupOutcomeAudit/')).length,2);
});

test('new composition instances reuse the same exact injected receipt reader',async()=>{
  const h=harness();let receiptReads=0;
  const receiptAuthority={readExact:async({operationId})=>{receiptReads++;
    assert.equal(operationId,h.e.operationId);return {decision:'OBSERVE_ONLY',operationId,
      targetUid:h.e.receipt.uid,receiptHash:'f'.repeat(64),createReceipt:clone(h.e.receipt)};}};
  const authProvider={getCurrent:async uid=>uid===h.e.operator.uid
      ?{uid,email:h.e.operator.email,createdAt:NOW*1000,disabled:false,emailVerified:true,
        enrolledFactors:[{uid:'admin-phone',factorId:'phone'}]}
      :clone(h.e.targetAuth)};
  const dependencies={db:h.dependencies.db,receiptAuthority,authProvider,nowSeconds:()=>NOW+2};
  const first=createNewStaffEmailSetupReconciliationComposition(dependencies);
  assert.equal((await first.inspect({operationId:h.e.operationId},h.e.operator)).decision,
    'OBSERVE_ACTIVE_FENCE_DISABLED');
  const restarted=createNewStaffEmailSetupReconciliationComposition(dependencies);
  assert.equal((await restarted.inspect({operationId:h.e.operationId},h.e.operator)).decision,
    'OBSERVE_ACTIVE_FENCE_DISABLED');
  assert.equal(receiptReads,2);
  assert.deepEqual(h.authReads,[]);
});

test('actual durable receipt authority feeds a restarted reconciliation composition',async()=>{
  const h=harness(),docs=new Map([
    [`staffSetupProvenance/${h.e.operationId}`,clone(h.e.fenced)],
    [`staffSetupAudit/${h.e.operationId}_2`,clone(h.e.fenceAudit)],
  ]);
  const db={runTransaction:async callback=>callback({get:async path=>clone(
      docs.has(path)?docs.get(path):null),create:(path,value)=>{
        if(docs.has(path))throw Error('collision');docs.set(path,clone(value));}})};
  const receiptAuthority=createNewStaffCreateReceiptTransactionAdapter({db,nowSeconds:()=>NOW});
  await receiptAuthority.persistDirectAcknowledgement({operationId:h.e.operationId,
    providerAcknowledgement:{uid:h.e.receipt.uid,email:h.e.receipt.email,
      createdAt:h.e.receipt.authCreatedAt,disabled:true}});
  docs.set(`staffSetupProvenance/${h.e.operationId}`,clone(h.e.origin));
  const authProvider={getCurrent:async uid=>uid===h.e.operator.uid
      ?{uid,email:h.e.operator.email,createdAt:(NOW-1000)*1000,disabled:false,
        emailVerified:true,enrolledFactors:[{uid:h.e.operator.factorUid,factorId:'phone'}]}
      :clone(h.e.targetAuth)};
  const dependencies={db:h.dependencies.db,receiptAuthority,authProvider,nowSeconds:()=>NOW+2};
  const first=createNewStaffEmailSetupReconciliationComposition(dependencies);
  assert.equal((await first.inspect({operationId:h.e.operationId},h.e.operator)).decision,
    'OBSERVE_ACTIVE_FENCE_DISABLED');
  const restarted=createNewStaffEmailSetupReconciliationComposition(dependencies);
  assert.equal((await restarted.inspect({operationId:h.e.operationId},h.e.operator)).decision,
    'OBSERVE_ACTIVE_FENCE_DISABLED');
  const stored=docs.get(`staffSetupCreateReceipts/${h.e.operationId}`);
  assert.equal(stored.receiptHash,crypto.createHash('sha256').update(JSON.stringify([
    'P9_NEW_STAFF_CREATE_RECEIPT_V1','receipt',h.e.operationId,h.e.receipt.uid,
    h.e.receipt.email,h.e.receipt.authCreatedAt,h.e.fenceAudit.eventId])).digest('hex'));
});

test('composition denies malformed durable receipt without alternate receipt reader',async()=>{
  const h=harness();let reads=0;
  const composed=createNewStaffEmailSetupReconciliationComposition({db:h.dependencies.db,
    receiptAuthority:{readExact:async()=>{reads++;return {bad:true};}},
    authProvider:{getCurrent:async uid=>uid===h.e.operator.uid
      ?{uid,email:h.e.operator.email,createdAt:NOW*1000,disabled:false,emailVerified:true,
        enrolledFactors:[{uid:h.e.operator.factorUid,factorId:'phone'}]}
      :clone(h.e.targetAuth)},nowSeconds:()=>NOW+2});
  await assert.rejects(composed.inspect({operationId:h.e.operationId},h.e.operator),denial);
  assert.equal(reads,1);
});

test('actual confirmed and quarantined outcomes feed the pure policy',async()=>{
  const confirmed=harness({outcomeKind:'confirmed'});
  assert.equal((await confirmed.adapter.inspect({operationId:confirmed.e.operationId},
    confirmed.e.operator)).decision,'OBSERVE_CONFIRMED_WINDOW');
  const quarantined=harness({outcomeKind:'quarantine'});
  assert.equal((await quarantined.adapter.inspect({operationId:quarantined.e.operationId},
    quarantined.e.operator)).decision,'REQUIRE_QUARANTINED_ENABLED_REVIEW');
});

test('request cannot supply actor profile Auth outcome or evidence',async()=>{
  const h=harness();
  for(const request of [
    {operationId:h.e.operationId,operator:h.e.operator},
    {operationId:h.e.operationId,currentAuth:h.e.targetAuth},
    {operationId:h.e.operationId,outcome:null},
  ])await assert.rejects(h.adapter.inspect(request,h.e.operator),denial);
  assert.equal(h.reads.length,0);
});

test('durable closure drift across Auth awaits denies transaction-fresh',async()=>{
  const h=harness();h.beforeTransaction(records=>{
    const path=`staffSetupEmailSetups/${h.e.setup.setupId}`;
    records.set(path,{...records.get(path),expiresAt:h.e.setup.expiresAt-1});
  });
  await assert.rejects(h.adapter.inspect({operationId:h.e.operationId},h.e.operator),denial);
});

test('fresh operator or target Auth identity and authority drift deny',async()=>{
  const operator=harness();operator.dependencies.getOperatorAuth=async()=>({uid:'other-admin',
    email:operator.e.operator.email,createdAt:(NOW-1000)*1000,disabled:false,emailVerified:true,
    enrolledFactors:[{uid:operator.e.operator.factorUid,factorId:'phone'}]});
  const adapter1=createNewStaffEmailSetupReconciliationAdapter(operator.dependencies);
  await assert.rejects(adapter1.inspect({operationId:operator.e.operationId},operator.e.operator),
    denial);
  const target=harness();target.dependencies.getTargetAuth=async()=>({...target.e.targetAuth,
    email:'other@example.com'});
  const adapter2=createNewStaffEmailSetupReconciliationAdapter(target.dependencies);
  await assert.rejects(adapter2.inspect({operationId:target.e.operationId},target.e.operator),
    denial);
  const profile=harness();profile.beforeTransaction(records=>records.set('users/admin-1',
    {...profile.e.operatorProfile,accountState:'disabled'}));
  await assert.rejects(profile.adapter.inspect({operationId:profile.e.operationId},
    profile.e.operator),denial);
});

test('invalid operator is denied before receipt operation or target reads',async()=>{
  const cases=[
    h=>{h.dependencies.getOperatorAuth=async()=>({uid:h.e.operator.uid,
      email:h.e.operator.email,createdAt:(NOW-1000)*1000,disabled:true,emailVerified:true,
      enrolledFactors:[{uid:h.e.operator.factorUid,factorId:'phone'}]});},
    h=>{h.dependencies.getOperatorAuth=async()=>({uid:h.e.operator.uid,
      email:h.e.operator.email,createdAt:(NOW-1000)*1000,disabled:false,emailVerified:false,
      enrolledFactors:[{uid:h.e.operator.factorUid,factorId:'phone'}]});},
    h=>{h.dependencies.getOperatorAuth=async()=>({uid:h.e.operator.uid,
      email:h.e.operator.email,createdAt:(NOW-1000)*1000,disabled:false,emailVerified:true,
      enrolledFactors:[]});},
    h=>{h.dependencies.getOperatorAuth=async()=>({uid:h.e.operator.uid,
      email:h.e.operator.email,createdAt:(NOW-1000)*1000,disabled:false,emailVerified:true,
      enrolledFactors:[{uid:'replacement-phone',factorId:'phone'}]});},
    h=>{h.dependencies.getOperatorAuth=async()=>({uid:h.e.operator.uid,
      email:h.e.operator.email,createdAt:(NOW-1000)*1000,disabled:false,emailVerified:true,
      enrolledFactors:[{uid:h.e.operator.factorUid,factorId:'phone'},
        {uid:'second-phone',factorId:'phone'}]});},
    h=>{h.dependencies.getOperatorAuth=async()=>({uid:h.e.operator.uid,
      email:h.e.operator.email,createdAt:(NOW-1000)*1000,disabled:false,emailVerified:true,
      enrolledFactors:[{uid:h.e.operator.factorUid,factorId:'totp'}]});},
    h=>{h.e.operator={...h.e.operator,authTime:NOW-301};},
    h=>{h.e.operator={...h.e.operator,role:'office'};},
    h=>{h.e.records.set('users/admin-1',{...h.e.operatorProfile,
      email:'other-admin@example.com'});},
  ];
  for(const mutate of cases){const h=harness();mutate(h);
    const adapter=createNewStaffEmailSetupReconciliationAdapter(h.dependencies);
    await assert.rejects(adapter.inspect({operationId:h.e.operationId},h.e.operator),denial);
    assert.equal(h.authReads.some(value=>value.startsWith('receipt:')),false);
    assert.equal(h.authReads.some(value=>value.startsWith('target:')),false);
    assert.equal(h.reads.some(value=>value.includes('staffSetupProvenance/')),false);
    assert.equal(h.reads.some(value=>value.includes(`users/${h.e.origin.targetUid}`)),false);
  }
});

test('missing or partial durable evidence denies without alternate reads',async()=>{
  for(const missing of ['claim','reservation','outcome-audit']){
    const h=harness({outcomeKind:missing==='outcome-audit'?'confirmed':null});
    const path=missing==='claim'?`staffSetupEmailSetupClaims/${h.e.operationId}`
      :missing==='reservation'?`staffSetupEmailSetupAudit/${h.e.setup.setupId}_1`
      :[...h.e.records.keys()].find(value=>value.includes('OutcomeAudit/'));
    h.e.records.delete(path);
    await assert.rejects(h.adapter.inspect({operationId:h.e.operationId},h.e.operator),denial,
      missing);
  }
});

test('result is bounded and contains no email receipt profile or evidence payload',async()=>{
  const h=harness(),value=await h.adapter.inspect({operationId:h.e.operationId},h.e.operator);
  assert.deepEqual(Object.keys(value).sort(),[
    'adoptionAuthorized','automaticRetry','currentAuthDisabled','deadline','decision',
    'enableAuthorized','operationId','operatorModel','operatorReviewRequired',
    'profileActivationAuthorized','providerQuiescenceEstablished','reDisableAuthorized',
    'repairAuthorized','roleActivationAuthorized','schemaVersion','setupId','setupVersion',
    'targetUid'].sort());
  assert.equal(JSON.stringify(value).includes('@'),false);
  assert.equal(value.reDisableAuthorized,false);
  assert.equal(value.providerQuiescenceEstablished,false);
});

test('adapter is unwired read-only and exposes no SDK list search write or endpoint surface',()=>{
  const source=fs.readFileSync(new URL(
    '../functions-account-admin/new-staff-email-setup-reconciliation-adapter.js',import.meta.url),
  'utf8');
  for(const forbidden of ['firebase-admin','updateUser(','createUser(','deleteUser(',
    'setCustomUserClaims','collection(','query(','where(','listUsers','getUserByEmail',
    'tx.create','tx.set','tx.update','tx.delete','onCall(','onRequest(','setInterval'])
    assert.equal(source.includes(forbidden),false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('new-staff-email-setup-reconciliation-adapter'),false);
});

const fixedInputDenial=error=>{
  assert.equal(error.code,'permission-denied');
  assert.equal(error.message,'New staff email setup reconciliation read denied.');
  return true;
};

test('reconciliation input accessors deny without executing getters or reads',async()=>{
  for(const target of ['request','context']){
    const example=harness();
    const keys=target==='request'?['operationId']:Object.keys(example.e.operator);
    for(const key of keys){
      const h=harness(),request={operationId:h.e.operationId},context={...h.e.operator};
      let getters=0;
      Object.defineProperty(target==='request'?request:context,key,{enumerable:true,
        get(){getters++;throw Error('PRIVATE_INPUT_GETTER_VALUE');}});
      await assert.rejects(h.adapter.inspect(request,context),fixedInputDenial);
      assert.equal(getters,0,`${target}.${key}`);
      assert.deepEqual(h.reads,[]);assert.deepEqual(h.authReads,[]);
    }
  }
});

test('reconciliation input rejects hidden symbol inherited and extra fields before reads',async()=>{
  const changes=[
    value=>Object.defineProperty(value,'hidden',{value:'PRIVATE_HIDDEN_VALUE'}),
    value=>Object.defineProperty(value,Symbol('extra'),{value:true}),
    value=>Object.setPrototypeOf(value,{inherited:true}),
    value=>Object.defineProperty(value,Object.keys(value)[0],{enumerable:false}),
    value=>Object.assign(value,{extra:true}),
    value=>{delete value[Object.keys(value)[0]];return value;},
  ];
  for(const target of ['request','context'])for(const change of changes){
    const h=harness(),request={operationId:h.e.operationId},context={...h.e.operator};
    change(target==='request'?request:context);
    await assert.rejects(h.adapter.inspect(request,context),fixedInputDenial);
    assert.deepEqual(h.reads,[]);assert.deepEqual(h.authReads,[]);
  }
});

test('reconciliation input reflection failures become fixed denial before reads',async()=>{
  for(const target of ['request','context'])for(const trap of [
    'getPrototypeOf','ownKeys','getOwnPropertyDescriptor',
  ]){
    const h=harness(),request={operationId:h.e.operationId},context={...h.e.operator};
    const proxy=new Proxy(target==='request'?request:context,
      {[trap](){throw Error('PRIVATE_REFLECTION_FAILURE');}});
    await assert.rejects(h.adapter.inspect(target==='request'?proxy:request,
      target==='context'?proxy:context),fixedInputDenial);
    assert.deepEqual(h.reads,[]);assert.deepEqual(h.authReads,[]);
  }
});

test('reconciliation snapshots plain and null-prototype inputs before the first await',async()=>{
  for(const nullPrototype of [false,true]){
    const h=harness(),request=Object.assign(nullPrototype?Object.create(null):{},
      {operationId:h.e.operationId});
    const context=Object.assign(nullPrototype?Object.create(null):{},{...h.e.operator});
    const originalGet=h.dependencies.db.get;let release,entered;
    const held=new Promise(resolve=>{release=resolve;});
    const started=new Promise(resolve=>{entered=resolve;});
    h.dependencies.db.get=async path=>{if(path==='users/admin-1'){entered();await held;}
      return originalGet(path);};
    const adapter=createNewStaffEmailSetupReconciliationAdapter(h.dependencies);
    const pending=adapter.inspect(request,context);await started;
    request.operationId='a'.repeat(64);context.uid='other-admin';context.email='other@example.com';
    context.role='office';context.factorUid='other-phone';context.authTime=0;
    release();
    assert.equal((await pending).decision,'OBSERVE_ACTIVE_FENCE_DISABLED');
    assert.equal(h.reads.some(path=>path.includes('other-admin')),false);
    assert.deepEqual(h.authReads,['operator:admin-1',`receipt:${h.e.operationId}`,
      `target:${h.e.origin.targetUid}`]);
  }
});
