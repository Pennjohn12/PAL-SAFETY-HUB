import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createSmsPreparedReservationStore}=require('../functions/sms-prepared-reservation.js');
const {decideProviderInvocation}=require('../functions/sms-send-callback-reconciliation.js');
const {createSmsSendCallbackReconciler}=require('../functions/sms-send-callback-reconciliation.js');
const {createSmsSendCallbackComposition}=require('../functions/sms-send-callback-composition.js');
const clone=value=>value===undefined?undefined:structuredClone(value);
const PEPPER=Buffer.alloc(32,0x51),NOW=1_800_000_000,denial={code:'permission-denied'};
const KEY_ID='p9-sms-callback-v1';

class FakeFirestore{
  constructor(){this.docs=new Map();this.revisions=new Map();this.queue=Promise.resolve();this.responseLoss=false;}
  collection(name){return {doc:id=>({path:`${name}/${id}`})};}
  put(path,value){this.docs.set(path,clone(value));this.revisions.set(path,(this.revisions.get(path)||0)+1);}
  value(path){return clone(this.docs.get(path)??null);}
  runTransaction(callback){
    const run=this.queue.then(async()=>{const working=new Map([...this.docs].map(([k,v])=>[k,clone(v)]));
      const creates=[],updates=[];const snap=path=>{const value=working.get(path);
        return {exists:value!==undefined,data:()=>clone(value)};};
      const tx={get:async ref=>snap(ref.path),create:(ref,value)=>{if(working.has(ref.path))throw Error('collision');
        creates.push(ref.path);working.set(ref.path,clone(value));},update:(ref,patch)=>{if(!working.has(ref.path))throw Error('missing');
        updates.push(ref.path);working.set(ref.path,{...working.get(ref.path),...clone(patch)});}};
      const result=await callback(tx);this.docs=working;
      for(const path of [...creates,...updates])this.revisions.set(path,(this.revisions.get(path)||0)+1);
      if(this.responseLoss){this.responseLoss=false;throw Error('lost response');}return result;});
    this.queue=run.catch(()=>{});return run;
  }
}
const base={actorUid:'office-user-1',requestId:'0123456789abcdef0123456789abcdef',
  feature:'new-hire-intake',intakeId:'intake_123',to:'+12125550123',
  intakeUrl:'https://staging.example.com/intake/abc?intake=abc&access=synthetic-bearer-token',employeeName:'New Employee',
  projectName:'PAL Project',messageBody:'Complete your PAL intake. https://staging.example.com/intake/abc?intake=abc&access=synthetic-bearer-token',templateVersion:'sms-v1',
  providerAccountSid:'AC'+'1'.repeat(32),callbackBaseUrl:'https://api.example.com/twilio/status',
  usageId:'pal-2026-09'};
function fixture({mode='enabled',db=new FakeFirestore(),pepper=PEPPER}={}){
  db.put('integrationSettings/pal',{smsMonthlyLimit:2});
  return {db,store:createSmsPreparedReservationStore({db,callbackPepper:pepper,
    callbackTokenKeyId:KEY_ID,nowSeconds:()=>NOW,activationMode:mode})};
}
function logRows(db){return [...db.docs].filter(([path])=>path.startsWith('integrationSmsLogs/'));}

test('creates one deterministic prepared row, request claim and quota reservation atomically',async()=>{
  const f=fixture();const result=await f.store.reserve(base);
  assert.equal(result.decision,'CREATE_PREPARED');assert.match(result.logId,/^smsv2_[0-9a-f]{64}$/);
  const row=f.db.value(`integrationSmsLogs/${result.logId}`);
  assert.equal(row.dispatchState,'prepared');assert.equal(row.reservationActive,true);
  assert.equal(row.providerId,'');assert.equal(row.pendingProviderCallback,null);
  assert.equal(row.usageId,'pal-2026-09');
  assert.deepEqual(decideProviderInvocation({row,providerAccountSid:row.providerAccountSid,
    sendAttemptId:row.sendAttemptId}),{kind:'invoke'});
  assert.equal(f.db.value('usage/pal-2026-09').smsSent,1);
  assert.equal([...f.db.docs.keys()].filter(x=>x.startsWith('integrationSmsRequestClaims/')).length,1);
  const canonical=JSON.stringify({feature:base.feature,intakeId:base.intakeId,to:base.to,intakeUrl:base.intakeUrl,
    employeeName:base.employeeName,projectName:base.projectName,messageBody:base.messageBody,
    templateVersion:base.templateVersion,providerAccountSid:base.providerAccountSid,callbackBaseUrl:base.callbackBaseUrl});
  const expectedPayloadHash=crypto.createHmac('sha256',PEPPER).update('PAL_SMS_PAYLOAD_V2').update('\0')
    .update(canonical).digest('hex');
  assert.equal(row.payloadHash,expectedPayloadHash);
  assert.notEqual(row.payloadHash,crypto.createHash('sha256').update('PAL_SMS_PAYLOAD_V2').update('\0')
    .update(canonical).digest('hex'));
  assert.equal(JSON.stringify([...f.db.docs.values()]).includes(PEPPER.toString('hex')),false);
  assert.equal(JSON.stringify(row).includes(base.requestId),false);
});

test('exact replay observes without a second charge and month rollover retains original bucket',async()=>{
  const f=fixture();const first=await f.store.reserve(base);const before=clone([...f.db.docs]);
  const replay=await f.store.reserve({...base,usageId:'pal-2026-10'});
  assert.deepEqual(replay,{decision:'OBSERVE_ONLY',logId:first.logId,lifecycle:'prepared',
    usageId:'pal-2026-09',sendAttemptId:first.sendAttemptId});
  assert.deepEqual([...f.db.docs],before);assert.equal(f.db.value('usage/pal-2026-10'),null);
});

test('payload mismatch, partial state and collision deny while UID namespaces stay independent',async()=>{
  const changed=fixture();await changed.store.reserve(base);
  await assert.rejects(changed.store.reserve({...base,messageBody:'Changed'}),denial);
  const namespaced=fixture();await namespaced.store.reserve(base);
  await namespaced.store.reserve({...base,actorUid:'other-office-user'});
  assert.equal(logRows(namespaced.db).length,2);
  const partial=fixture();const made=await partial.store.reserve(base);
  partial.db.docs.delete(`integrationSmsLogs/${made.logId}`);
  await assert.rejects(partial.store.reserve(base),denial);
  assert.equal(logRows(partial.db).length,0);
  const corrupt=fixture();const created=await corrupt.store.reserve(base);
  const path=`integrationSmsLogs/${created.logId}`;
  corrupt.db.put(path,{...corrupt.db.value(path),actorUidHash:'0'.repeat(64)});
  await assert.rejects(corrupt.store.reserve(base),denial);
});

test('same-key concurrency charges once and different keys safely contend at quota',async()=>{
  const same=fixture();const [a,b]=await Promise.all([same.store.reserve(base),same.store.reserve(base)]);
  assert.deepEqual(new Set([a.decision,b.decision]),new Set(['CREATE_PREPARED','OBSERVE_ONLY']));
  assert.equal(same.db.value('usage/pal-2026-09').smsSent,1);
  const limited=fixture();const inputs=[base,{...base,requestId:'1'.repeat(32)},{...base,requestId:'2'.repeat(32)}];
  const results=await Promise.allSettled(inputs.map(x=>limited.store.reserve(x)));
  assert.equal(results.filter(x=>x.status==='fulfilled').length,2);
  assert.equal(results.filter(x=>x.status==='rejected').length,1);
  assert.equal(limited.db.value('usage/pal-2026-09').smsSent,2);assert.equal(logRows(limited.db).length,2);
});

test('missing usage starts at zero; malformed counters and zero or exhausted limits deny',async()=>{
  const fresh=fixture();await fresh.store.reserve(base);assert.equal(fresh.db.value('usage/pal-2026-09').smsSent,1);
  for(const setup of [db=>db.put('usage/pal-2026-09',{}),db=>db.put('usage/pal-2026-09',{smsSent:'1'}),
    db=>db.put('integrationSettings/pal',{smsMonthlyLimit:0}),
    db=>{db.put('integrationSettings/pal',{smsMonthlyLimit:1});db.put('usage/pal-2026-09',{smsSent:1});}]){
    const f=fixture();setup(f.db);await assert.rejects(f.store.reserve(base),denial);assert.equal(logRows(f.db).length,0);
  }
});

test('lost commit response recovers only the exact committed row',async()=>{
  const f=fixture();f.db.responseLoss=true;const result=await f.store.reserve(base);
  assert.equal(result.decision,'OBSERVE_ONLY');assert.equal(f.db.value('usage/pal-2026-09').smsSent,1);
});

test('callback token is deterministically recovered from server pepper without storage or rotation',async()=>{
  const f=fixture();const made=await f.store.reserve(base);const row=f.db.value(`integrationSmsLogs/${made.logId}`);
  const one=f.store.recoverCallbackToken(base,row),two=f.store.recoverCallbackToken(base,row);
  assert.match(one,/^[0-9a-f]{64}$/);assert.equal(one,two);assert.notEqual(one,row.callbackTokenHash);
  assert.equal(row.callbackTokenHash,crypto.createHash('sha256').update(one).digest('hex'));
  assert.equal(JSON.stringify(row).includes(one),false);
  const other=createSmsPreparedReservationStore({db:f.db,callbackPepper:Buffer.alloc(32,0x52),
    callbackTokenKeyId:KEY_ID,nowSeconds:()=>NOW,activationMode:'disabled'});
  assert.throws(()=>other.recoverCallbackToken(base,row),denial);
  assert.throws(()=>f.store.recoverCallbackToken({...base,messageBody:'changed'},row),denial);
});

test('refund is one-time only before dispatch and never allowed in-flight',async()=>{
  const f=fixture();const made=await f.store.reserve(base);
  assert.equal((await f.store.releaseBeforeDispatch(base)).decision,'RELEASED');
  assert.equal(f.db.value('usage/pal-2026-09').smsSent,0);
  assert.equal((await f.store.reserve({...base,usageId:'pal-2026-10'})).lifecycle,'cancelled');
  assert.throws(()=>f.store.recoverCallbackToken(base,f.db.value(`integrationSmsLogs/${made.logId}`)),denial);
  assert.equal((await f.store.releaseBeforeDispatch(base)).decision,'OBSERVE_RELEASED');
  assert.equal(f.db.value('usage/pal-2026-09').smsSent,0);
  const active=fixture();const sent=await active.store.reserve(base);const path=`integrationSmsLogs/${sent.logId}`;
  active.db.put(path,{...active.db.value(path),dispatchState:'in-flight'});
  await assert.rejects(active.store.releaseBeforeDispatch(base),denial);
  assert.equal(active.db.value('usage/pal-2026-09').smsSent,1);
});

test('disabled rollback blocks new creation but preserves exact observation and token recovery',async()=>{
  const active=fixture();const made=await active.store.reserve(base),row=active.db.value(`integrationSmsLogs/${made.logId}`);
  const disabled=fixture({mode:'disabled',db:active.db});
  assert.equal((await disabled.store.reserve(base)).decision,'OBSERVE_ONLY');
  assert.match(disabled.store.recoverCallbackToken(base,row),/^[0-9a-f]{64}$/);
  await assert.rejects(disabled.store.reserve({...base,requestId:'f'.repeat(32)}),denial);
  assert.equal(logRows(active.db).length,1);
});

test('actual composition dispatch and callback remain observable and token-recoverable without resend',async()=>{
  const f=fixture();const made=await f.store.reserve(base);const path=`integrationSmsLogs/${made.logId}`;
  const transact=(logId,mutate)=>f.db.runTransaction(async tx=>{const ref=f.db.collection('integrationSmsLogs').doc(logId);
    const snap=await tx.get(ref);const result=mutate(snap.data());if(result.patch)tx.update(ref,result.patch);return result;});
  const binding={providerAccountSid:base.providerAccountSid,sendAttemptId:made.sendAttemptId};
  const messageSid='SM'+'2'.repeat(32);let sends=0;
  const firestoreTimestamp={seconds:NOW,nanoseconds:123456789};
  const flow=createSmsSendCallbackComposition({transact,serverTimestamp:()=>firestoreTimestamp,
    invokeProvider:async()=>{sends++;assert.equal(f.db.value(path).dispatchState,'in-flight');
      assert.equal((await f.store.reserve({...base,usageId:'pal-2026-10'})).lifecycle,'in-flight');
      return {accountSid:base.providerAccountSid,messageSid,status:'queued'};},
    validateProviderSignature:()=>true,authToken:'synthetic-token',
    expectedAccountSid:base.providerAccountSid,callbackBaseUrl:base.callbackBaseUrl,recordFailure:async()=>{}});
  assert.equal((await flow.dispatch(made.logId,binding)).kind,'accepted');assert.equal(sends,1);
  let row=f.db.value(path);assert.equal(row.dispatchState,'accepted');
  assert.deepEqual(row.providerAcceptedAt,firestoreTimestamp);
  const token=f.store.recoverCallbackToken(base,row);const http={code:null,status(code){this.code=code;return this;},send(){return this;}};
  await flow.callback({method:'POST',query:{logId:made.logId,token},headers:{'x-twilio-signature':Buffer.alloc(20,7).toString('base64')},
    body:{AccountSid:base.providerAccountSid,MessageSid:messageSid,MessageStatus:'delivered'}},http);
  assert.equal(http.code,204);row=f.db.value(path);assert.equal(row.status,'delivered');
  assert.deepEqual(row.deliveredAt,firestoreTimestamp);
  assert.equal((await f.store.reserve(base)).lifecycle,'accepted');
  assert.match(f.store.recoverCallbackToken(base,row),/^[0-9a-f]{64}$/);
  assert.equal((await flow.dispatch(made.logId,binding)).kind,'reconcile');assert.equal(sends,1);
  assert.equal(f.db.value('usage/pal-2026-09').smsSent,1);assert.equal(f.db.value('usage/pal-2026-10'),null);
});

test('refund validates request claim and races safely with the actual dispatch claim',async()=>{
  const missing=fixture();const made=await missing.store.reserve(base);
  const claimPath=[...missing.db.docs.keys()].find(x=>x.startsWith('integrationSmsRequestClaims/'));
  missing.db.docs.delete(claimPath);await assert.rejects(missing.store.releaseBeforeDispatch(base),denial);
  assert.equal(missing.db.value('usage/pal-2026-09').smsSent,1);
  const mismatch=fixture();await mismatch.store.reserve(base);
  const mismatchPath=[...mismatch.db.docs.keys()].find(x=>x.startsWith('integrationSmsRequestClaims/'));
  mismatch.db.put(mismatchPath,{...mismatch.db.value(mismatchPath),actorUidHash:'0'.repeat(64)});
  await assert.rejects(mismatch.store.releaseBeforeDispatch(base),denial);
  assert.equal(mismatch.db.value('usage/pal-2026-09').smsSent,1);
  for(const releaseFirst of [true,false]){
    const f=fixture();const prepared=await f.store.reserve(base);const path=`integrationSmsLogs/${prepared.logId}`;
    const reconciler=createSmsSendCallbackReconciler({serverTimestamp:()=>NOW+1,
      transact:(logId,mutate)=>f.db.runTransaction(async tx=>{const ref=f.db.collection('integrationSmsLogs').doc(logId);
        const snap=await tx.get(ref),result=mutate(snap.data());if(result.patch)tx.update(ref,result.patch);return result;})});
    const claim=()=>reconciler.claim(prepared.logId,{providerAccountSid:base.providerAccountSid,
      sendAttemptId:prepared.sendAttemptId});
    const results=releaseFirst?await Promise.allSettled([f.store.releaseBeforeDispatch(base),claim()])
      :await Promise.allSettled([claim(),f.store.releaseBeforeDispatch(base)]);
    const row=f.db.value(path),count=f.db.value('usage/pal-2026-09').smsSent;
    if(releaseFirst){assert.equal(row.dispatchState,'cancelled');assert.equal(count,0);
      assert.equal(results[1].value.decision.kind,'deny');}
    else{assert.equal(row.dispatchState,'in-flight');assert.equal(count,1);assert.equal(results[1].status,'rejected');}
  }
});

test('malformed lifecycle identities timestamps pending accounts and delivered state fail closed',async()=>{
  const messageSid='SM'+'3'.repeat(32),otherAccount='AC'+'4'.repeat(32);
  const cases=[
    row=>({...row,dispatchState:'in-flight',dispatchStartedAt:'sensitive',updatedAt:NOW}),
    row=>({...row,dispatchState:'in-flight',dispatchStartedAt:NOW,updatedAt:NOW,
      pendingProviderCallback:{accountSid:[base.providerAccountSid],messageSid,status:'sent',errorCode:''}}),
    row=>({...row,dispatchState:'in-flight',dispatchStartedAt:NOW,updatedAt:NOW,
      pendingProviderCallback:{accountSid:otherAccount,messageSid,status:'sent',errorCode:''}}),
    row=>({...row,dispatchState:'accepted',dispatchStartedAt:NOW,providerAcceptedAt:NOW,updatedAt:NOW,
      providerId:[messageSid],status:'queued',errorCode:''}),
    row=>({...row,dispatchState:'accepted',dispatchStartedAt:NOW,providerAcceptedAt:{},updatedAt:NOW,
      providerId:messageSid,status:'queued',errorCode:''}),
    row=>({...row,dispatchState:'accepted',dispatchStartedAt:NOW,providerAcceptedAt:NOW,updatedAt:NOW,
      providerId:messageSid,status:'delivered',errorCode:''}),
    row=>({...row,dispatchState:'accepted',dispatchStartedAt:NOW,providerAcceptedAt:NOW,updatedAt:NOW,
      deliveredAt:NOW,providerId:messageSid,status:'queued',errorCode:''})
  ];
  for(const mutate of cases){const f=fixture();const made=await f.store.reserve(base),path=`integrationSmsLogs/${made.logId}`;
    f.db.put(path,mutate(f.db.value(path)));await assert.rejects(f.store.reserve(base),denial);}
});

test('invalid calendar months and callback pepper identity drift fail closed',async()=>{
  for(const usageId of ['pal-2026-00','pal-2026-13','pal-2026-99'])
    await assert.rejects(fixture().store.reserve({...base,usageId}),denial);
  assert.throws(()=>createSmsPreparedReservationStore({db:new FakeFirestore(),callbackPepper:PEPPER,
    callbackTokenKeyId:'bad key',nowSeconds:()=>NOW}),TypeError);
});

test('request is snapshotted before asynchronous transaction work',async()=>{
  const f=fixture();const input=clone(base);const pending=f.store.reserve(input);
  input.messageBody='mutated';input.actorUid='attacker';const made=await pending;
  const row=f.db.value(`integrationSmsLogs/${made.logId}`);
  assert.equal(Object.hasOwn(row,'messageBody'),false);assert.equal(Object.hasOwn(row,'intakeUrl'),false);
  assert.equal(Object.hasOwn(row,'to'),false);assert.equal(row.destinationLast4,base.to.slice(-4));
  assert.equal(Object.hasOwn(row,'destinationHash'),false);
  assert.equal(row.payloadHash.length,64);assert.notEqual(row.actorUidHash,'attacker');
  assert.equal(JSON.stringify(row).includes('synthetic-bearer-token'),false);
});

test('candidate remains unwired and has no provider, SDK, credential, query or logging surface',()=>{
  const source=fs.readFileSync(new URL('../functions/sms-prepared-reservation.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.equal(index.includes('sms-prepared-reservation'),false);
  for(const forbidden of ['twilio','TWILIO_AUTH_TOKEN','firebase-admin','onCall','onRequest',
    '.where(','.delete(','console.','logger.'])assert.equal(source.includes(forbidden),false);
});
