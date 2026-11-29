import test,{after,before} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {createStartGate,createStartedTracker} from './package9-sms-callback-contention-guard.mjs';
import {bounded,observeStarted,settleStarted} from './package9-new-staff-mfa-preparation-guards.mjs';
const projectId='demo-pal-package9-sms-reservation',host='127.0.0.1:8103';
for(const name of ['GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID'])
  if(process.env[name]&&process.env[name]!==projectId)throw Error('Package 9 SMS reservation demo refuses an unexpected project.');
if(process.env.FIRESTORE_EMULATOR_HOST!==host)throw Error('Package 9 SMS reservation demo refuses an unexpected host.');
const depsRoot=process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;if(!depsRoot||!path.isAbsolute(depsRoot))throw Error('Reviewed dependency root required.');
const require=createRequire(import.meta.url),admin=require(path.join(depsRoot,'node_modules','firebase-admin'));
const {createSmsPreparedReservationStore}=require('../../functions/sms-prepared-reservation');
const {createSmsTrustedPreparationAdapter}=require('../../functions/sms-trusted-preparation-adapter');
const {createSmsDeliveryCallbackTransactionAdapter}=require('../../functions/sms-delivery-callback-transaction-adapter');
const {createSmsSendCallbackComposition}=require('../../functions/sms-send-callback-composition');
const {createSmsSendCallbackReconciler}=require('../../functions/sms-send-callback-reconciliation');
const digest=value=>crypto.createHash('sha256').update(value).digest('hex');
const pins=Object.freeze({
  'functions/sms-prepared-reservation.js':['15398','3cf015e2fb081e99fc7df2789f0a5518feeedbd472b9b1fbae72081f571429bc'],
  'functions/sms-preparation-facade.js':['3071','5a2feffce11da88ee030a588c5566ea2d8e3702971e68f9b533ad7c0d2ff4156'],
  'functions/sms-trusted-preparation-policy.js':['5582','05b40fc3cae593e663658528293bc4e585da49bccfcc3767ad949656788a9461'],
  'functions/sms-trusted-preparation-adapter.js':['2916','3fcc481b5a99f4f1be694491e9293cb1382bf0650fcb590dcc7f3ce9479ce3c7'],
  'functions/sms-send-callback-reconciliation.js':['12609','71100f596c47c03747c573a8d356b3dc44c1a341762b6f26caaf55d211b7321a'],
  'functions/sms-send-callback-composition.js':['4575','90aef6a430bbaad01e08394f93a737f69d70a69d39e6c3824f4027c075eb237b'],
  'functions/sms-delivery-callback-policy.js':['5187','e477d02e476b35ec8f2cf077996e19a5117f4afe3512250c1c881070de5f6b50'],
  'functions/sms-delivery-callback-handler.js':['3397','400300f3b08fea2f7033d4da7fd6f33d9a3b081f4718416dda5b186107ea063e'],
  'functions/sms-delivery-callback-transaction-adapter.js':['1111','b4a0071e34e49e77dfe8bf11a0ce3aff80df83ea658e38ac070d4426f98eff8a'],
  'tests/security-emulator/package9-sms-callback-contention-guard.mjs':['827','0b8491b69f1273e1764536171c6ab4f7bb5203a28373d7c3aad4f3bd888043c5'],
  'tests/security-emulator/package9-new-staff-mfa-preparation-guards.mjs':['1553','ddf742a300929299027166f2be7a0bfaeb84021ed40321ddfd99c07a8a01bb4d']
});
const repo=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
for(const [relative,[size,sha]] of Object.entries(pins)){const bytes=fs.readFileSync(path.join(repo,relative));
  if(String(bytes.length)!==size||digest(bytes)!==sha)throw Error('Reviewed source drift.');}
const accountSid='AC'+'1'.repeat(32),callbackBaseUrl='https://api.example.com/twilio/status';
const pepper=Buffer.alloc(32,0x51),keyId='p9-sms-callback-v1',runOwner=`p9-sms-res-${crypto.randomUUID()}`;
const publicToken='A'.repeat(43),publicTokenHash=digest(publicToken);
const actorA=`office-${runOwner}`,actorB=`admin-${runOwner}`,months=Array.from({length:10},(_,i)=>`pal-2026-${String(i+1).padStart(2,'0')}`);
const requests=Array.from({length:13},(_,i)=>{const intakeId=`intake_${i+1}_${runOwner}`;return {requestId:(i+1).toString(16).padStart(32,'0'),
  feature:i%2?'orientation-only':'new-hire-intake',intakeId,intakeUrl:`https://pal-safety-hub.web.app/?intake=${intakeId}&access=${publicToken}`};});
const tracker=createStartedTracker(),owned=new Map();let app,db;
const ns=(namespace,...parts)=>{const hash=crypto.createHash('sha256').update(namespace);for(const part of parts)hash.update('\0').update(part);return hash.digest('hex');};
const pathsFor=(uid,request)=>({log:`integrationSmsLogs/smsv2_${ns('PAL_SMS_LOG_V2',uid,request.requestId)}`,
  claim:`integrationSmsRequestClaims/${ns('PAL_SMS_REQUEST_V1',uid,request.requestId)}`});
const expectedPaths=[];
for(const [uid,request] of [...requests.map(request=>[actorA,request]),[actorB,requests[12]]]){const p=pathsFor(uid,request);
  expectedPaths.push(p.log,p.claim);owned.set(p.log,ns('PAL_SMS_ACTOR_V1',uid));owned.set(p.claim,ns('PAL_SMS_ACTOR_V1',uid));}
expectedPaths.push('integrationSettings/pal');for(const month of months)expectedPaths.push(`usage/${month}`);
const ref=full=>{const [collection,id]=full.split('/');return db.collection(collection).doc(id);};
const profile=uid=>({role:uid===actorB?'admin':'office',status:'active',accountState:'active',disabled:false});
const intake=request=>({intakeId:request.intakeId,phone:'2125550123',status:'In Progress',archived:false,packetSubmitted:false,
  publicAccess:{version:2,tokenHash:publicTokenHash,revokedAt:null,
    expiresAt:admin.firestore.Timestamp.fromMillis(2_000_000_000_000)},
  intakeUrl:`https://pal-safety-hub.web.app/?intake=${request.intakeId}&access=${publicToken}`,
  employeeName:'Synthetic Employee',projectName:'Synthetic Project'});
function make(month,uid=actorA,{database=db,mode='enabled',intakeOverride,configOverride}={}){
  const store=createSmsPreparedReservationStore({db:database,callbackPepper:pepper,callbackTokenKeyId:keyId,
    nowSeconds:()=>1_800_000_000,activationMode:mode});
  const adapter=createSmsTrustedPreparationAdapter({store,getUserProfile:async target=>profile(target),
    getIntake:async id=>{const value=intakeOverride||intake(requests.find(item=>item.intakeId===id));
      const {intakeUrl,...stored}=value;return stored;},
    getProviderConfig:async()=>configOverride||{providerAccountSid:accountSid,callbackBaseUrl},bootstrapAdminEmails:new Set(),
    now:()=>new Date(`${month.slice(4)}-15T12:00:00Z`)});
  const auth={uid,token:{email:`${uid}@example.com`,email_verified:true}};return {store,adapter,auth};}
const transact=()=>createSmsDeliveryCallbackTransactionAdapter({db});
function flow(provider){return createSmsSendCallbackComposition({transact:transact(),serverTimestamp:()=>admin.firestore.FieldValue.serverTimestamp(),
  invokeProvider:provider,validateProviderSignature:()=>true,authToken:'synthetic',expectedAccountSid:accountSid,callbackBaseUrl,recordFailure:async()=>{}});}
const response=()=>({code:null,status(code){this.code=code;return this;},send(){return this;}});
const callback=(logId,token,messageSid,status='delivered')=>({method:'POST',query:{logId,token},
  body:{AccountSid:accountSid,MessageSid:messageSid,MessageStatus:status},headers:{'x-twilio-signature':Buffer.alloc(20,7).toString('base64')}});
async function removeOwned(){for(const full of expectedPaths){await db.runTransaction(async tx=>{const target=ref(full),snap=await tx.get(target);if(!snap.exists)return;
    const row=snap.data();if(full==='integrationSettings/pal'||full.startsWith('usage/'))assert.equal(row.fixtureOwner,runOwner,full);
    else assert.equal(row.actorUidHash,owned.get(full),full);tx.delete(target);});}}
before(async()=>{app=admin.initializeApp({projectId},`pal-package9-sms-res-${Date.now()}`);db=app.firestore();
  for(const full of expectedPaths)assert.equal((await ref(full).get()).exists,false,full);
  await ref('integrationSettings/pal').create({smsMonthlyLimit:2,fixtureOwner:runOwner});
  for(const month of months)await ref(`usage/${month}`).create({smsSent:0,fixtureOwner:runOwner});
  process.stdout.write('P9_SMS_RESERVATION GUARD\n');});
after(async()=>{await tracker.drain(20000);if(db){await removeOwned();for(const full of expectedPaths)assert.equal((await ref(full).get()).exists,false,full);}if(app)await app.delete();
  process.stdout.write('P9_SMS_RESERVATION CLEANUP\n');});

test('concurrent exact request creates one prepared row and one quota charge',async()=>{const ctx=make(months[0]),gate=createStartGate();
  const work=[0,1].map(()=>tracker.track((async()=>{await gate.wait;return ctx.adapter.prepare(requests[0],ctx.auth);})()));
  try{gate.release();const results=await settleStarted(work,20000);assert.deepEqual(new Set(results.map(x=>x.decision)),new Set(['CREATE_PREPARED','OBSERVE_ONLY']));}
  finally{gate.release();await tracker.drain(20000);}assert.equal((await ref(`usage/${months[0]}`).get()).data().smsSent,1);
  process.stdout.write('P9_SMS_RESERVATION SAME_KEY\n');});
test('distinct requests contend safely at the exact monthly quota',async()=>{const ctx=make(months[1]),gate=createStartGate();
  const work=requests.slice(1,4).map(request=>tracker.track((async()=>{await gate.wait;return ctx.adapter.prepare(request,ctx.auth);})()));
  try{gate.release();const settled=await bounded(Promise.allSettled(work),20000);assert.equal(settled.filter(x=>x.status==='fulfilled').length,2);assert.equal(settled.filter(x=>x.status==='rejected').length,1);}
  finally{gate.release();await tracker.drain(20000);}assert.equal((await ref(`usage/${months[1]}`).get()).data().smsSent,2);
  process.stdout.write('P9_SMS_RESERVATION QUOTA\n');});
test('same random request ID remains independently namespaced by UID',async()=>{const a=make(months[2],actorA),b=make(months[2],actorB);
  const request=requests[12],gate=createStartGate();const operations=[[a,a.auth],[b,b.auth]].map(([ctx,auth])=>tracker.track((async()=>{await gate.wait;return ctx.adapter.prepare(request,auth);})()));
  let settled;try{gate.release();settled=await bounded(Promise.allSettled(operations),20000);}finally{gate.release();await tracker.drain(20000);}
  assert.ok(settled.every(result=>result.status==='fulfilled'));const [one,two]=settled.map(result=>result.value);
  assert.notEqual(one.logId,two.logId);assert.equal((await ref(`usage/${months[2]}`).get()).data().smsSent,2);
  process.stdout.write('P9_SMS_RESERVATION UID_NAMESPACE\n');});
test('refund and actual dispatch claim race has one safe winner',async()=>{for(const [offset,releaseFirst] of [[3,true],[4,false]]){
    const ctx=make(months[offset]),request=requests[offset+1],made=await ctx.adapter.prepare(request,ctx.auth),binding={providerAccountSid:accountSid,sendAttemptId:made.sendAttemptId};
    const reconciler=createSmsSendCallbackReconciler({transact:transact(),serverTimestamp:()=>admin.firestore.FieldValue.serverTimestamp()});
    const gate=createStartGate(),release=async()=>{await gate.wait;return ctx.store.releaseBeforeDispatch({...await trustedInput(ctx,request),usageId:months[offset]});};
    const claim=async()=>{await gate.wait;return reconciler.claim(made.logId,binding);};
    const operations=(releaseFirst?[release,claim]:[claim,release]).map(operation=>tracker.track(operation()));
    let settled;try{gate.release();settled=await bounded(Promise.allSettled(operations),20000);}finally{gate.release();await tracker.drain(20000);}
    const row=(await ref(`integrationSmsLogs/${made.logId}`).get()).data(),count=(await ref(`usage/${months[offset]}`).get()).data().smsSent;
    assert.ok((row.dispatchState==='cancelled'&&count===0)||(row.dispatchState==='in-flight'&&count===1));assert.equal(settled.length,2);}
  process.stdout.write('P9_SMS_RESERVATION REFUND_RACE\n');});
async function trustedInput(ctx,request){const data=intake(request),render=require('../../functions/sms-trusted-preparation-policy').renderSmsMessage({feature:request.feature,
  intakeUrl:data.intakeUrl,employeeName:data.employeeName,projectName:data.projectName});return {actorUid:ctx.auth.uid,requestId:request.requestId,feature:request.feature,
  intakeId:request.intakeId,to:'+12125550123',...render,providerAccountSid:accountSid,callbackBaseUrl};}
test('callback-first ordering stages then binds one provider response',async()=>{const ctx=make(months[5]),request=requests[6],made=await ctx.adapter.prepare(request,ctx.auth),row=(await ref(`integrationSmsLogs/${made.logId}`).get()).data();
  const token=ctx.store.recoverCallbackToken({...await trustedInput(ctx,request),usageId:months[5]},row),messageSid='SM'+'6'.repeat(32);let release,entered;
  const providerEntered=new Promise(resolve=>{entered=resolve;}),providerWait=new Promise(resolve=>{release=resolve;});
  const composed=flow(async()=>{entered();await providerWait;return {accountSid,messageSid,status:'queued'};});
  const dispatch=observeStarted(tracker.track(composed.dispatch(made.logId,{providerAccountSid:accountSid,sendAttemptId:made.sendAttemptId})));
  try{const first=await bounded(Promise.race([providerEntered.then(()=>({entered:true})),dispatch.then(outcome=>({outcome}))]),20000);
    assert.equal(first.entered,true);const res=response();await composed.callback(callback(made.logId,token,messageSid),res);assert.equal(res.code,204);release();
    const outcome=await bounded(dispatch,20000);assert.equal(outcome.status,'fulfilled');assert.equal(outcome.value.kind,'accepted');}
  finally{release();await tracker.drain(20000);}const final=(await ref(`integrationSmsLogs/${made.logId}`).get()).data();
  assert.equal(final.status,'delivered');assert.equal(typeof final.dispatchStartedAt.toMillis,'function');assert.equal(typeof final.providerAcceptedAt.toMillis,'function');
  process.stdout.write('P9_SMS_RESERVATION CALLBACK_FIRST\n');});
test('response-first ordering binds then applies one terminal callback',async()=>{const ctx=make(months[6]),request=requests[7],made=await ctx.adapter.prepare(request,ctx.auth),messageSid='SM'+'7'.repeat(32);
  const composed=flow(async()=>({accountSid,messageSid,status:'queued'}));assert.equal((await composed.dispatch(made.logId,{providerAccountSid:accountSid,sendAttemptId:made.sendAttemptId})).kind,'accepted');
  const row=(await ref(`integrationSmsLogs/${made.logId}`).get()).data(),token=ctx.store.recoverCallbackToken({...await trustedInput(ctx,request),usageId:months[6]},row),res=response();
  await composed.callback(callback(made.logId,token,messageSid),res);assert.equal(res.code,204);const final=(await ref(`integrationSmsLogs/${made.logId}`).get()).data();
  assert.equal(final.status,'delivered');assert.equal(typeof final.dispatchStartedAt.toMillis,'function');assert.equal(typeof final.providerAcceptedAt.toMillis,'function');
  process.stdout.write('P9_SMS_RESERVATION RESPONSE_FIRST\n');});
test('exact replay preserves original month and disabled mode cannot create',async()=>{const ctx=make(months[7]),request=requests[8],made=await ctx.adapter.prepare(request,ctx.auth);
  const disabled=make(months[8],actorA,{mode:'disabled'}),replay=await disabled.adapter.prepare(request,disabled.auth);assert.equal(replay.logId,made.logId);assert.equal(replay.usageId,months[7]);
  await assert.rejects(disabled.adapter.prepare(requests[9],disabled.auth),{code:'permission-denied'});assert.equal((await ref(`usage/${months[8]}`).get()).data().smsSent,0);
  process.stdout.write('P9_SMS_RESERVATION REPLAY_DISABLED\n');});
test('lost transaction result recovers only exact committed observation',async()=>{let lose=true;const wrapped={collection:(...args)=>db.collection(...args),runTransaction:async callback=>{const result=await db.runTransaction(callback);if(lose){lose=false;throw Error('synthetic lost result');}return result;}};
  const ctx=make(months[8],actorA,{database:wrapped}),result=await ctx.adapter.prepare(requests[10],ctx.auth);assert.equal(result.decision,'OBSERVE_ONLY');assert.equal((await ref(`usage/${months[8]}`).get()).data().smsSent,1);
  process.stdout.write('P9_SMS_RESERVATION LOST_RESULT\n');});
test('authoritative payload and provider mismatch deny without writes',async()=>{const ctx=make(months[9]),request=requests[11],made=await ctx.adapter.prepare(request,ctx.auth),before=(await ref(`integrationSmsLogs/${made.logId}`).get()).data();
  const changed=make(months[9],actorA,{intakeOverride:{...intake(request),projectName:'Changed'}});await assert.rejects(changed.adapter.prepare(request,changed.auth),{code:'permission-denied'});
  const provider=make(months[9],actorA,{configOverride:{providerAccountSid:'AC'+'2'.repeat(32),callbackBaseUrl}});await assert.rejects(provider.adapter.prepare(request,provider.auth),{code:'permission-denied'});
  assert.deepEqual((await ref(`integrationSmsLogs/${made.logId}`).get()).data(),before);process.stdout.write('P9_SMS_RESERVATION MISMATCH\n');});
test('exact owned document manifest is cleaned',()=>{assert.equal(new Set(expectedPaths).size,expectedPaths.length);assert.equal(owned.size,28);assert.equal(expectedPaths.length,39);
  process.stdout.write('P9_SMS_RESERVATION MANIFEST\n');process.stdout.write('PAL_PACKAGE9_SMS_RESERVATION_MATRIX_COMPLETE\n');});
