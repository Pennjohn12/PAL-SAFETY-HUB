import test, {after, before} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {assertFails, assertSucceeds, initializeTestEnvironment} from '@firebase/rules-unit-testing';
import {Timestamp, deleteDoc, doc, getDoc, increment, runTransaction, updateDoc} from 'firebase/firestore';

const projectId='demo-pal-package9-public-bearer';
const host='127.0.0.1:8101';
if(process.env.GCLOUD_PROJECT!==projectId||process.env.FIRESTORE_EMULATOR_HOST!==host)
  throw Error('Package 9 public-bearer matrix refuses an unexpected project or host.');
const digest=value=>crypto.createHash('sha256').update(value).digest('hex');
const pinned=Object.freeze({
  rules:'1894f9a97b43f2c1d01e65dc8f1e884adb394d8e0d567264068978b4fd5ac6c7',
  policy:'9d689830f9cb76a13a7f8078e0df431af8d8cfe88e34a6f5338ae0767e6529e0',
  projections:'96a4b3e435ccd786982aaf53c0035aa4febd6265f032c303ed110ed2cf5f8034'
});
assert.equal(digest(fs.readFileSync(new URL('../../firestore.rules',import.meta.url))),pinned.rules);
assert.equal(digest(fs.readFileSync(new URL('../../functions/public-capability-policy.js',import.meta.url))),pinned.policy);
assert.equal(digest(fs.readFileSync(new URL('../../assets/js/security/public-links.js',import.meta.url))),pinned.projections);

const require=createRequire(import.meta.url);
const {evaluateDailyAccessTransaction,normalizeDailyAccessSubmission}=require('../../functions/public-capability-policy');
const now=Date.now();
const future=Timestamp.fromMillis(now+3600000),past=Timestamp.fromMillis(now-1000);
const profiles=Object.freeze([
  {uid:'p9-legacy',allow:true,row:{uid:'p9-legacy',email:'p9-legacy@example.invalid',role:'employee',accessLevel:'employee'}},
  {uid:'p9-active',allow:true,row:{uid:'p9-active',email:'p9-active@example.invalid',role:'employee',accessLevel:'employee',disabled:false,status:'active',accountState:'active'}},
  {uid:'p9-pending',allow:false,row:{uid:'p9-pending',email:'p9-pending@example.invalid',role:'employee',accessLevel:'employee',disabled:false,status:'pending',accountState:'active'}},
  {uid:'p9-disabled',allow:false,row:{uid:'p9-disabled',email:'p9-disabled@example.invalid',role:'employee',accessLevel:'employee',disabled:true,status:'active',accountState:'active'}},
  {uid:'p9-malformed',allow:false,row:{uid:'p9-malformed',email:'p9-malformed@example.invalid',role:'employee',accessLevel:'employee',disabled:'false',status:'active',accountState:'active'}}
]);
const ids=Object.freeze({
  ticketValid:'PAL-P9-TICKET-VALID',ticketForbidden:'PAL-P9-TICKET-FORBIDDEN',
  ticketExpired:'PAL-P9-TICKET-EXPIRED',ticketRevoked:'PAL-P9-TICKET-REVOKED',ticketSigned:'PAL-P9-TICKET-SIGNED',
  safetyValid:'PAL-P9-SAFETY-VALID',safetyForbidden:'PAL-P9-SAFETY-FORBIDDEN',
  safetyExpired:'PAL-P9-SAFETY-EXPIRED',safetyRevoked:'PAL-P9-SAFETY-REVOKED',safetySigned:'PAL-P9-SAFETY-SIGNED',
  daily:'PAL-P9-DAILY'
});
const ticketPath=id=>`publicTicketSignatures/${id}`;
const safetyPath=id=>`publicSafetySignatures/${id}`;
const submissionPath=id=>`dailyAccessSessions/${ids.daily}/submissions/${id}`;
const ticketRow=(id,status='Pending',expiresAt=future)=>({token:id,projectId:'PAL-P9-PROJECT',ticketId:'PAL-P9-TICKET',status,
  expiresAt,ticket:{ticketNo:'EW-9',description:'Immutable ticket'},createdBy:'fixture'});
const safetyRow=(id,status='Pending',expiresAt=future)=>({token:id,projectId:'PAL-P9-PROJECT',formId:'PAL-P9-SAFETY',status,
  expiresAt,safetyData:{topic:'Immutable safety topic',signIns:[]},createdBy:'fixture'});
const seededManifest=[...profiles.map(row=>`users/${row.uid}`),...Object.keys(ids).filter(key=>key.startsWith('ticket')).map(key=>ticketPath(ids[key])),
  ...Object.keys(ids).filter(key=>key.startsWith('safety')).map(key=>safetyPath(ids[key]))];
const manifest=[...seededManifest,`dailyAccessSessions/${ids.daily}`,submissionPath('A'),submissionPath('B')];
const ownedPaths=new Set();
let environment,preflightComplete=false;

before(async()=>{
  environment=await initializeTestEnvironment({projectId,firestore:{host:'127.0.0.1',port:8101}});
  await environment.withSecurityRulesDisabled(async context=>{
    const db=context.firestore();
    for(const target of manifest)assert.equal((await getDoc(doc(db,target))).exists(),false,target);
    preflightComplete=true;
    await runTransaction(db,async transaction=>{
      for(const target of manifest)assert.equal((await transaction.get(doc(db,target))).exists(),false,target);
      for(const profile of profiles)transaction.set(doc(db,`users/${profile.uid}`),profile.row);
      for(const key of Object.keys(ids).filter(key=>key.startsWith('ticket'))){
        const status=key==='ticketRevoked'?'Revoked':key==='ticketSigned'?'Signed':'Pending';
        transaction.set(doc(db,ticketPath(ids[key])),ticketRow(ids[key],status,key==='ticketExpired'?past:future));
      }
      for(const key of Object.keys(ids).filter(key=>key.startsWith('safety'))){
        const status=key==='safetyRevoked'?'Revoked':key==='safetySigned'?'Signed':'Pending';
        transaction.set(doc(db,safetyPath(ids[key])),safetyRow(ids[key],status,key==='safetyExpired'?past:future));
      }
    });
    for(const target of seededManifest)ownedPaths.add(target);
  });
  process.stdout.write('P9_PUBLIC_BEARER GUARD\n');
});

after(async()=>{
  if(environment){
    await environment.withSecurityRulesDisabled(async context=>{
      const db=context.firestore();
      for(const target of ownedPaths)if((await getDoc(doc(db,target))).exists())await deleteDoc(doc(db,target));
      if(preflightComplete)for(const target of manifest)assert.equal((await getDoc(doc(db,target))).exists(),false,target);
    });
    await environment.cleanup();
  }
  process.stdout.write('P9_PUBLIC_BEARER CLEANUP\n');
});

test('active and missing-legacy profiles allow while malformed disabled and pending profiles deny',async()=>{
  for(const profile of profiles){
    const context=environment.authenticatedContext(profile.uid,{email:profile.row.email,email_verified:true});
    const operation=getDoc(doc(context.firestore(),`users/${profile.uid}`));
    await (profile.allow?assertSucceeds(operation):assertFails(operation));
  }
  process.stdout.write('P9_PUBLIC_BEARER ACTIVE_STATE\n');
});

test('ticket bearer permits only one bounded signature transition',async()=>{
  const db=environment.unauthenticatedContext().firestore();
  const target=doc(db,ticketPath(ids.ticketValid));
  await assertSucceeds(getDoc(target));
  await assertSucceeds(updateDoc(target,{status:'Signed',contractorSignature:'data:image/png;base64,PAL',contractorSignatureType:'drawn',
    contractorTypedSignature:'',contractorSignedBy:'Jane Worker',contractorCompany:'GC',
    contractorSignedAt:'2026-09-30T12:00:00.000Z',updatedAt:'2026-09-30T12:00:00.000Z'}));
  await assertFails(updateDoc(target,{contractorSignedBy:'Replay'}));
  process.stdout.write('P9_PUBLIC_BEARER TICKET_ALLOWED\n');
});

test('ticket bearer denies snapshot identity expiry extra malformed oversize expired and revoked mutations',async()=>{
  const db=environment.unauthenticatedContext().firestore();
  const target=doc(db,ticketPath(ids.ticketForbidden));
  const valid={status:'Signed',contractorSignature:'image',contractorSignatureType:'typed',contractorTypedSignature:'Jane',
    contractorSignedBy:'Jane',contractorCompany:'GC',contractorSignedAt:'2026-09-30T12:00:00.000Z',updatedAt:'2026-09-30T12:00:00.000Z'};
  for(const mutation of [{ticket:{description:'Changed'}},{projectId:'OTHER'},{ticketId:'OTHER'},{token:'OTHER'},{expiresAt:past},
    {extra:'field'},{contractorSignedBy:['Jane']},{contractorSignedBy:'x'.repeat(121)},{contractorSignature:'x'.repeat(200001)}])
    await assertFails(updateDoc(target,{...valid,...mutation}));
  await assertFails(updateDoc(doc(db,ticketPath(ids.ticketExpired)),valid));
  await assertFails(updateDoc(doc(db,ticketPath(ids.ticketRevoked)),valid));
  await assertFails(getDoc(doc(db,ticketPath(ids.ticketRevoked))));
  process.stdout.write('P9_PUBLIC_BEARER TICKET_DENIED\n');
});

test('safety bearer permits only one bounded signature transition',async()=>{
  const db=environment.unauthenticatedContext().firestore();
  const target=doc(db,safetyPath(ids.safetyValid));
  await assertSucceeds(getDoc(target));
  await assertSucceeds(updateDoc(target,{status:'Signed',signedBy:'Jane Worker',typedSignature:'Jane Worker',
    signedAt:'2026-09-30T12:00:00.000Z',updatedAt:'2026-09-30T12:00:00.000Z'}));
  await assertFails(updateDoc(target,{signedBy:'Replay'}));
  process.stdout.write('P9_PUBLIC_BEARER SAFETY_ALLOWED\n');
});

test('safety bearer denies snapshot identity expiry extra malformed oversize expired and revoked mutations',async()=>{
  const db=environment.unauthenticatedContext().firestore();
  const target=doc(db,safetyPath(ids.safetyForbidden));
  const valid={status:'Signed',signedBy:'Jane',typedSignature:'Jane',signedAt:'2026-09-30T12:00:00.000Z',updatedAt:'2026-09-30T12:00:00.000Z'};
  for(const mutation of [{safetyData:{topic:'Changed'}},{projectId:'OTHER'},{formId:'OTHER'},{token:'OTHER'},
    {expiresAt:past},{extra:'field'},{signedBy:{name:'Jane'}},{signedBy:'x'.repeat(121)},{typedSignature:'x'.repeat(121)}])
    await assertFails(updateDoc(target,{...valid,...mutation}));
  await assertFails(updateDoc(doc(db,safetyPath(ids.safetyExpired)),valid));
  await assertFails(updateDoc(doc(db,safetyPath(ids.safetyRevoked)),valid));
  await assertFails(getDoc(doc(db,safetyPath(ids.safetyRevoked))));
  process.stdout.write('P9_PUBLIC_BEARER SAFETY_DENIED\n');
});

test('daily gate atomically permits one cap-boundary create exact replay and changed-payload denial',async()=>{
  await environment.withSecurityRulesDisabled(async context=>{
    const db=context.firestore();
    const sessionPath=`dailyAccessSessions/${ids.daily}`;
    const sessionRef=doc(db,sessionPath);
    await runTransaction(db,async transaction=>{
      assert.equal((await transaction.get(sessionRef)).exists(),false,sessionPath);
      transaction.set(sessionRef,{status:'Active',expiresAt:Timestamp.fromMillis(now+3600000),
        forms:[{key:'payroll'}],submissionCount:149});
    });
    ownedPaths.add(sessionPath);
    const submissions=[
      normalizeDailyAccessSubmission({token:'ab'.repeat(24),requestSecret:'01'.repeat(32),employeeName:'Jane Worker',timeIn:'07:30',
        unionLocal:'Local 12',last4Ssn:'1234',signature:'Jane Worker',confirmedFormKeys:['payroll']}),
      normalizeDailyAccessSubmission({token:'ab'.repeat(24),requestSecret:'02'.repeat(32),employeeName:'Jane Worker',timeIn:'07:30',
        unionLocal:'Local 12',last4Ssn:'5678',signature:'Jane Worker',confirmedFormKeys:['payroll']})
    ];
    const attempt=(index,value)=>runTransaction(db,async transaction=>{
      const submissionRef=doc(db,submissionPath(index===0?'A':'B'));
      const gate=await evaluateDailyAccessTransaction({transaction,sessionRef,submissionRef,submission:value,nowMs:now});
      if(gate.outcome==='create'){
        transaction.set(submissionRef,value);
        transaction.update(sessionRef,{submissionCount:increment(1)});
      }
      return gate.outcome;
    });
    const settled=await Promise.allSettled(submissions.map((value,index)=>attempt(index,value)));
    settled.forEach((row,index)=>{
      if(row.status==='fulfilled'&&row.value==='create')ownedPaths.add(submissionPath(index===0?'A':'B'));
    });
    assert.equal(settled.every(row=>row.status==='fulfilled'),true);
    const outcomes=settled.map(row=>row.value);
    assert.deepEqual([...outcomes].sort(),['create','full']);
    const winnerIndex=outcomes.indexOf('create'),loserIndex=outcomes.indexOf('full');
    assert.notEqual(winnerIndex,-1);assert.notEqual(loserIndex,-1);
    const winnerId=winnerIndex===0?'A':'B',loserId=loserIndex===0?'A':'B';
    assert.equal((await getDoc(doc(db,submissionPath(winnerId)))).exists(),true);
    assert.equal((await getDoc(doc(db,submissionPath(loserId)))).exists(),false);
    assert.equal((await attempt(winnerIndex,submissions[winnerIndex])),'replay');
    assert.equal((await attempt(winnerIndex,{...submissions[winnerIndex],signature:'Changed'})),'conflict');
    assert.equal((await getDoc(sessionRef)).data().submissionCount,150);
  });
  process.stdout.write('P9_PUBLIC_BEARER DAILY_TRANSACTION\n');
});

test('exact synthetic manifest is fixed',()=>{
  assert.equal(new Set(manifest).size,manifest.length);
  assert.equal(manifest.length,18);
  process.stdout.write('P9_PUBLIC_BEARER MANIFEST\n');
  process.stdout.write('PAL_PACKAGE9_PUBLIC_BEARER_MATRIX_COMPLETE\n');
});
