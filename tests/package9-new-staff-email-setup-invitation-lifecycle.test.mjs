import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const provenance=require('../functions-account-admin/new-staff-provenance-policy.js');
const setupPolicy=require('../functions-account-admin/new-staff-email-setup-activation-policy.js');
const possessionPolicy=require(
  '../functions-account-admin/new-staff-email-setup-invitation-possession-policy.js');
const {createNewStaffEmailSetupInvitationPossessionAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-invitation-possession-adapter.js');
const {createNewStaffEmailSetupInvitationIssueCoordinator}=require(
  '../functions-account-admin/new-staff-email-setup-invitation-issue-coordinator.js');
const {createNewStaffEmailSetupTransactionAdapter}=require(
  '../functions-account-admin/new-staff-email-setup-transaction-adapter.js');

const NOW=1_800_000_000,SECRET='S'.repeat(43),denial={code:'permission-denied'};
const clone=value=>value===undefined?undefined:structuredClone(value);

class AtomicDb{
  constructor(entries=[]){this.docs=new Map(entries.map(([path,value])=>[path,clone(value)]));
    this.tail=Promise.resolve();this.responseLoss=false;}
  async get(path){return clone(this.docs.has(path)?this.docs.get(path):null);}
  runTransaction(callback){const work=this.tail.then(async()=>{const creates=[];
      const tx={get:async path=>clone(this.docs.has(path)?this.docs.get(path):null),
        create:(path,value)=>creates.push([path,clone(value)])};
      const result=await callback(tx);
      for(const [path] of creates)if(this.docs.has(path))throw Error('collision');
      for(const [path,value] of creates)this.docs.set(path,value);
      if(this.responseLoss){this.responseLoss=false;throw Error('commit response lost');}
      return result;});
    this.tail=work.catch(()=>{});return work;}
}

function actualIssueFixture({issuerAuthOverride,issuerOverride}={}){
  const f=fixture();
  f.db.docs.delete(`staffSetupEmailSetupClaims/${f.origin.operationId}`);
  f.db.docs.delete(`staffSetupEmailSetups/${f.setup.setupId}`);
  f.db.docs.delete(`staffSetupEmailSetupAudit/${f.setup.setupId}_1`);
  f.db.docs.set('users/admin-1',{uid:'admin-1',email:'admin@example.com',role:'admin',
    accessLevel:'admin',accountState:'active',disabled:false});
  const issuerAuth=issuerAuthOverride||{uid:'admin-1',email:'admin@example.com',
    createdAt:(NOW-10_000)*1000,disabled:false,emailVerified:true,
    enrolledFactors:[{uid:'admin-phone',factorId:'phone'}]};
  const reservation=createNewStaffEmailSetupTransactionAdapter({db:f.db,
    getIssuerAuth:async()=>clone(issuerAuth),getTargetAuth:async()=>clone(f.targetAuth),
    nowSeconds:()=>NOW});
  const deliveries=[];
  const mailer={deliver:async value=>{deliveries.push(clone(value));
      return {deliveryId:`delivery-${deliveries.length}`,acceptedAt:NOW};}};
  const issuer=issuerOverride||f.issuer;
  return {...f,reservation,mailer,deliveries,issuer,
    coordinator:options=>createNewStaffEmailSetupInvitationIssueCoordinator({
      receiptAuthority:f.receiptAuthority,reservation,mailer,...options})};
}

function fixture(){
  const issuer={uid:'admin-1',email:'admin@example.com',role:'admin',factorType:'phone',
    factorUid:'admin-phone',authTime:NOW-60};
  const issuerCurrent={uid:'admin-1',role:'admin',accessLevel:'admin',accountState:'active',
    profileDisabled:false,authDisabled:false,emailVerified:true};
  const reserved=provenance.reserveCreation({issuer:{...issuer,ageSeconds:60},issuerCurrent,
    targetEmail:'new@example.com',
    intendedRole:'office',idempotencyKey:'request_123456789',now:NOW}).nextRecord;
  const fenced=provenance.fenceCreation({reservation:reserved,issuer:{...issuer,ageSeconds:60},
    issuerCurrent,now:NOW});
  const receipt={source:'acknowledged-createUser-result',operationId:fenced.operationId,
    uid:fenced.nextRecord.targetUid,email:fenced.nextRecord.targetEmail,authCreatedAt:NOW*1000};
  const targetAuth={uid:receipt.uid,email:receipt.email,createdAt:receipt.authCreatedAt,
    disabled:true,emailVerified:false,enrolledFactors:[]};
  const confirmed=provenance.confirmDisabledCreation({fenced:fenced.nextRecord,
    createReceipt:receipt,currentAuth:targetAuth,now:NOW});
  const origin=confirmed.nextRecord,originAudit=confirmed.event;
  const profile={schemaVersion:'P9_DISABLED_ORIGIN_PROFILE_V1',uid:origin.targetUid,
    email:origin.targetEmail,role:'employee',accessLevel:'employee',
    accountState:'new-staff-setup-pending',disabled:true,
    registrationProvenance:'admin-controlled-disabled-v1',
    staffSetupOperationId:origin.operationId,authCreatedAt:origin.authCreatedAt,createdAt:NOW};
  const reservation=setupPolicy.reserveEmailSetup({origin,createReceipt:receipt,
    currentAuth:targetAuth,audit3:originAudit,profile,issuer,issuerCurrent,
    invitationSecret:SECRET,now:NOW});
  const setup=reservation.nextRecord,claim={schemaVersion:'P9_EMAIL_SETUP_ORIGIN_CLAIM_V1',
    operationId:origin.operationId,setupId:setup.setupId,createdAt:setup.createdAt};
  const db=new AtomicDb([
    [`staffSetupProvenance/${origin.operationId}`,origin],
    [`staffSetupAudit/${origin.operationId}_3`,originAudit],
    [`users/${origin.targetUid}`,profile],
    [`staffSetupEmailSetupClaims/${origin.operationId}`,claim],
    [`staffSetupEmailSetups/${setup.setupId}`,setup],
    [`staffSetupEmailSetupAudit/${setup.setupId}_1`,reservation.event],
  ]);
  const durable={decision:'OBSERVE_ONLY',operationId:origin.operationId,targetUid:origin.targetUid,
    receiptHash:'f'.repeat(64),createReceipt:receipt};
  const receiptAuthority={readExact:async()=>clone(durable)};
  const target={value:targetAuth};
  const adapter=createNewStaffEmailSetupInvitationPossessionAdapter({db,receiptAuthority,
    getTargetAuth:async()=>clone(target.value),nowSeconds:()=>NOW+10});
  return {issuer,origin,originAudit,profile,receipt,targetAuth,setup,claim,db,durable,
    receiptAuthority,target,adapter};
}

test('one bearer secret atomically creates possession and immutable audit',async()=>{
  const f=fixture();const result=await f.adapter.consume({operationId:f.origin.operationId,
    invitationSecret:SECRET});
  assert.equal(result.decision,'CONFIRM_INVITATION_POSSESSION');
  assert.equal(result.invitationPossessionConfirmed,true);
  for(const key of ['emailVerified','passwordEstablished','mfaSatisfied','enableAuthorized',
    'profileActivationAuthorized','roleAuthorized'])assert.equal(result[key],false,key);
  const paths=[...f.db.docs.keys()].filter(path=>path.includes('Possession'));
  assert.equal(paths.length,2);assert.equal(JSON.stringify([...f.db.docs.values()]).includes(SECRET),
    false);assert.equal(JSON.stringify(result).includes(f.receipt.email),false);
});

test('exact replay observes while concurrent consumption has one creator',async()=>{
  const replay=fixture();await replay.adapter.consume({operationId:replay.origin.operationId,
    invitationSecret:SECRET});
  assert.equal((await replay.adapter.consume({operationId:replay.origin.operationId,
    invitationSecret:SECRET})).decision,'OBSERVE_ONLY');
  const concurrent=fixture();const values=await Promise.all([
    concurrent.adapter.consume({operationId:concurrent.origin.operationId,
      invitationSecret:SECRET}),
    concurrent.adapter.consume({operationId:concurrent.origin.operationId,
      invitationSecret:SECRET})]);
  assert.deepEqual(values.map(value=>value.decision).sort(),
    ['CONFIRM_INVITATION_POSSESSION','OBSERVE_ONLY']);
});

test('wrong secret expiry and current Auth drift deny with no possession write',async()=>{
  const cases=[
    f=>({request:{operationId:f.origin.operationId,invitationSecret:'X'.repeat(43)}}),
    f=>{const adapter=createNewStaffEmailSetupInvitationPossessionAdapter({db:f.db,
      receiptAuthority:f.receiptAuthority,getTargetAuth:async()=>clone(f.targetAuth),
      nowSeconds:()=>f.setup.expiresAt});return {adapter};},
    f=>{f.target.value={...f.targetAuth,disabled:false};return {};},
    f=>{f.target.value={...f.targetAuth,emailVerified:true};return {};},
    f=>{f.target.value={...f.targetAuth,enrolledFactors:[{uid:'factor'}]};return {};},
  ];
  for(const mutate of cases){const f=fixture(),changed=mutate(f)||{};
    await assert.rejects((changed.adapter||f.adapter).consume(changed.request||{
      operationId:f.origin.operationId,invitationSecret:SECRET}),denial);
    assert.equal([...f.db.docs.keys()].some(path=>path.includes('Possession')),false);}
});

test('profile claim setup audit or partial possession drift denies without repair',async()=>{
  for(const kind of ['profile','claim','setup','audit1-missing','audit1-corrupt','audit2',
    'record-only','audit-only']){const f=fixture();
    if(kind==='profile')f.db.docs.set(`users/${f.origin.targetUid}`,{...f.profile,disabled:false});
    if(kind==='claim')f.db.docs.set(`staffSetupEmailSetupClaims/${f.origin.operationId}`,
      {...f.claim,createdAt:f.claim.createdAt+1});
    if(kind==='setup')f.db.docs.set(`staffSetupEmailSetups/${f.setup.setupId}`,
      {...f.setup,expiresAt:f.setup.expiresAt+1});
    const audit1=`staffSetupEmailSetupAudit/${f.setup.setupId}_1`;
    if(kind==='audit1-missing')f.db.docs.delete(audit1);
    if(kind==='audit1-corrupt')f.db.docs.set(audit1,
      {...f.db.docs.get(audit1),transition:'ALTERED'});
    if(kind==='audit2')f.db.docs.set(`staffSetupEmailSetupAudit/${f.setup.setupId}_2`,{});
    const id=possessionPolicy.possessionIdFor(f.setup.setupId);
    if(kind==='record-only')f.db.docs.set(`staffSetupEmailSetupPossessions/${id}`,{});
    if(kind==='audit-only')f.db.docs.set(`staffSetupEmailSetupPossessionAudit/${id}_1`,{});
    await assert.rejects(f.adapter.consume({operationId:f.origin.operationId,
      invitationSecret:SECRET}),denial,kind);}
});

test('actual reservation adapter permits one delivery and rejects competing secret',async()=>{
  const f=actualIssueFixture();
  const secrets=['A'.repeat(43),'B'.repeat(43)];
  const coordinator=f.coordinator({generateSecret:()=>secrets.shift()});
  const input={operationId:f.origin.operationId,issuer:f.issuer};
  const results=await Promise.allSettled([coordinator.issue(input),coordinator.issue(input)]);
  assert.equal(results.filter(value=>value.status==='fulfilled').length,1);
  assert.equal(results.filter(value=>value.status==='rejected').length,1);
  assert.equal(f.deliveries.length,1);
  assert.equal([...f.db.docs.keys()].filter(path=>
    path.startsWith('staffSetupEmailSetupClaims/')).length,1);
});

test('committed reservation response loss sends no mail and cannot mint replacement',async()=>{
  const f=actualIssueFixture();f.db.responseLoss=true;
  const secrets=['A'.repeat(43),'B'.repeat(43)];
  const coordinator=f.coordinator({generateSecret:()=>secrets.shift()});
  const input={operationId:f.origin.operationId,issuer:f.issuer};
  await assert.rejects(coordinator.issue(input),denial);
  await assert.rejects(coordinator.issue(input),denial);
  assert.equal(f.deliveries.length,0);
  assert.equal([...f.db.docs.keys()].filter(path=>
    path.startsWith('staffSetupEmailSetupClaims/')).length,1);
});

test('actual issue requires fresh current matching phone factor before mail authority',async()=>{
  const base={uid:'admin-1',email:'admin@example.com',createdAt:(NOW-10_000)*1000,
    disabled:false,emailVerified:true};
  const cases=[
    {auth:{...base,enrolledFactors:[]}},
    {auth:{...base,enrolledFactors:[{uid:'replaced',factorId:'phone'}]}},
    {auth:{...base,enrolledFactors:[{uid:'admin-phone',factorId:'totp'}]}},
    {issuer:{...fixture().issuer,authTime:NOW-901}},
  ];
  for(const item of cases){const f=actualIssueFixture({issuerAuthOverride:item.auth,
      issuerOverride:item.issuer});
    const coordinator=f.coordinator({generateSecret:()=>SECRET});
    await assert.rejects(coordinator.issue({operationId:f.origin.operationId,
      issuer:f.issuer}),denial);
    assert.equal(f.deliveries.length,0);
    assert.equal([...f.db.docs.keys()].some(path=>
      path.startsWith('staffSetupEmailSetupClaims/')),false);}
});

test('issue uses 256-bit secret and only committed winner calls fake mailer',async()=>{
  const f=fixture(),deliveries=[];let reservationCalls=0;
  const reservation={reserve:async input=>{reservationCalls++;
      assert.equal(input.createReceipt.operationId,f.origin.operationId);
      setupPolicy.invitationHashFor(input.operationId,input.invitationSecret);
      return {decision:reservationCalls===1?'RESERVE_EMAIL_SETUP':'OBSERVE_ONLY',
        operationId:f.origin.operationId,setupId:f.setup.setupId};}};
  const mailer={deliver:async value=>{deliveries.push(clone(value));
      return {deliveryId:'delivery-1',acceptedAt:NOW};}};
  const coordinator=createNewStaffEmailSetupInvitationIssueCoordinator({
    receiptAuthority:f.receiptAuthority,reservation,mailer});
  const input={operationId:f.origin.operationId,issuer:{uid:'admin-1'}};
  const issued=await coordinator.issue(input),observed=await coordinator.issue(input);
  assert.equal(issued.decision,'INVITATION_DELIVERY_ACKNOWLEDGED');
  assert.equal(observed.decision,'OBSERVE_ONLY');assert.equal(deliveries.length,1);
  assert.equal(Buffer.from(deliveries[0].invitationSecret,'base64url').length,32);
  assert.equal(JSON.stringify(issued).includes(deliveries[0].invitationSecret),false);
});

test('ambiguous delivery never invokes mailer again or mints a recovery authority',async()=>{
  const f=fixture();let reserveCalls=0,deliveryCalls=0;
  const reservation={reserve:async()=>{reserveCalls++;
      if(reserveCalls>1)throw Error('existing different secret');
      return {decision:'RESERVE_EMAIL_SETUP',operationId:f.origin.operationId,
        setupId:f.setup.setupId};}};
  const mailer={deliver:async()=>{deliveryCalls++;throw Error('ambiguous');}};
  const coordinator=createNewStaffEmailSetupInvitationIssueCoordinator({
    receiptAuthority:f.receiptAuthority,reservation,mailer,generateSecret:()=>SECRET});
  const input={operationId:f.origin.operationId,issuer:{uid:'admin-1'}};
  await assert.rejects(coordinator.issue(input),denial);
  await assert.rejects(coordinator.issue(input),denial);
  assert.equal(deliveryCalls,1);
});

test('invitation lifecycle is unwired and contains no provider reset role or logging surface',()=>{
  const sources=['../functions-account-admin/new-staff-email-setup-invitation-possession-policy.js',
    '../functions-account-admin/new-staff-email-setup-invitation-possession-adapter.js',
    '../functions-account-admin/new-staff-email-setup-invitation-issue-coordinator.js'].map(path=>
    fs.readFileSync(new URL(path,import.meta.url),'utf8')).join('\n');
  for(const required of ['randomBytes(32)','timingSafeEqual','receiptAuthority.readExact',
    'bearer-invitation'])assert.ok(sources.includes(required),required);
  for(const forbidden of ['firebase-admin','updateUser(','generatePasswordResetLink',
    'sendPasswordResetEmail','setCustomUserClaims','console.','onCall(','onRequest('])
    assert.equal(sources.includes(forbidden),false,forbidden);
  const entry=fs.readFileSync(new URL('../functions-account-admin/index.js',import.meta.url),'utf8');
  assert.equal(entry.includes('invitation-possession'),false);
  assert.equal(entry.includes('invitation-issue-coordinator'),false);
});
