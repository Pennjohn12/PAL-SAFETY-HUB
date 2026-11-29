import test, {after, before} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {createStartGate,createStartedTracker} from './package9-sms-callback-contention-guard.mjs';
import {settleStarted} from './package9-new-staff-mfa-preparation-guards.mjs';

const projectId='demo-pal-package9-sms-callback';
const host='127.0.0.1:8102';
for(const name of ['GCLOUD_PROJECT','GOOGLE_CLOUD_PROJECT','FIREBASE_PROJECT_ID'])
  if(process.env[name]&&process.env[name]!==projectId)throw Error('Package 9 SMS callback demo refuses an unexpected project.');
if(process.env.FIRESTORE_EMULATOR_HOST!==host)throw Error('Package 9 SMS callback demo refuses an unexpected host.');
const depsRoot=process.env.PAL_PACKAGE9_FACTOR_DEPS_ROOT;
if(!depsRoot||!path.isAbsolute(depsRoot))throw Error('Reviewed dependency root required.');
const require=createRequire(import.meta.url);
const admin=require(path.join(depsRoot,'node_modules','firebase-admin'));
const {createSmsDeliveryCallbackHandler}=require('../../functions/sms-delivery-callback-handler');
const {createSmsDeliveryCallbackTransactionAdapter}=require('../../functions/sms-delivery-callback-transaction-adapter');
const digest=value=>crypto.createHash('sha256').update(value).digest('hex');
const pins=Object.freeze({
  'functions/sms-delivery-callback-policy.js':'e477d02e476b35ec8f2cf077996e19a5117f4afe3512250c1c881070de5f6b50',
  'functions/sms-delivery-callback-handler.js':'400300f3b08fea2f7033d4da7fd6f33d9a3b081f4718416dda5b186107ea063e',
  'functions/sms-delivery-callback-transaction-adapter.js':'b4a0071e34e49e77dfe8bf11a0ce3aff80df83ea658e38ac070d4426f98eff8a'
});
for(const [file,hash] of Object.entries(pins))assert.equal(digest(fs.readFileSync(new URL(`../../${file}`,import.meta.url))),hash,file);

const accountSid='AC11111111111111111111111111111111';
const messageSid='SM22222222222222222222222222222222';
const otherMessageSid='SM33333333333333333333333333333333';
const authToken='synthetic-account-auth-token';
const callbackBaseUrl='https://us-central1-pal-safety-hub.cloudfunctions.net/updateTextDeliveryStatus';
const signature=Buffer.alloc(20,7).toString('base64');
const callbackToken='a'.repeat(64);
const callbackTokenHash=crypto.createHash('sha256').update(callbackToken).digest('hex');
const ids=Object.freeze({
  invalid:'PAL-P9-SMS-INVALID',token:'PAL-P9-SMS-TOKEN',account:'PAL-P9-SMS-ACCOUNT',
  provider:'PAL-P9-SMS-PROVIDER',terminal:'PAL-P9-SMS-TERMINAL',replay:'PAL-P9-SMS-REPLAY',
  failure:'PAL-P9-SMS-FAILURE',reporter:'PAL-P9-SMS-REPORTER',missing:'PAL-P9-SMS-MISSING'
});
const runOwner=`p9-sms-${crypto.randomUUID()}`;
const owned=new Set();
let app,db;
const tracker=createStartedTracker();
const ref=id=>db.collection('integrationSmsLogs').doc(id);
const row=(overrides={})=>({fixtureOwner:runOwner,status:'sent',callbackTokenHash,
  providerAccountSid:accountSid,providerId:messageSid,feature:'orientation-only',...overrides});
const tokenFor=id=>id==='PAL-P9-SMS-TOKEN'?'b'.repeat(64):callbackToken;
const request=(id,status='sent',overrides={})=>({method:'POST',query:{logId:id,token:tokenFor(id)},
  body:{AccountSid:accountSid,MessageSid:messageSid,MessageStatus:status,FutureTwilioParameter:'retained',...overrides},
  headers:{'x-twilio-signature':signature,host:'spoofed.invalid','x-forwarded-host':'also-spoofed.invalid'}});
const response=()=>({code:null,body:null,status(code){this.code=code;return this;},send(value=''){this.body=value;return this;}});
function verifierFor(id){
  const expected=`${callbackBaseUrl}?logId=${id}&token=${tokenFor(id)}`;
  return (tokenValue,sig,url,params)=>tokenValue===authToken&&sig===signature&&url===expected
    &&params.FutureTwilioParameter==='retained'&&params.AccountSid===accountSid;
}
function handler(id,{validator=verifierFor(id),transact,reporter=async()=>{}}={}){
  return createSmsDeliveryCallbackHandler({expectedAccountSid:accountSid,callbackBaseUrl,authToken,
    validateProviderSignature:validator,
    transact:transact||createSmsDeliveryCallbackTransactionAdapter({db}),recordFailure:reporter,
    serverTimestamp:()=>admin.firestore.FieldValue.serverTimestamp()});
}
async function seed(id,value=row()){
  const target=ref(id);
  assert.equal((await target.get()).exists,false,id);
  await target.create(value);owned.add(id);
}

before(async()=>{
  app=admin.initializeApp({projectId},`pal-package9-sms-${Date.now()}`);db=app.firestore();
  for(const id of Object.values(ids))assert.equal((await ref(id).get()).exists,false,id);
  process.stdout.write('P9_SMS_CALLBACK GUARD\n');
});
after(async()=>{
  await tracker.drain(20000);
  if(db){
    for(const id of owned){
      await db.runTransaction(async transaction=>{
        const target=ref(id),snap=await transaction.get(target);
        if(!snap.exists)return;
        assert.equal(snap.data().fixtureOwner,runOwner,id);
        transaction.delete(target);
      });
    }
    for(const id of Object.values(ids))assert.equal((await ref(id).get()).exists,false,id);
  }
  if(app)await app.delete();
  process.stdout.write('P9_SMS_CALLBACK CLEANUP\n');
});

test('missing row and invalid signature cannot create or enter an unauthorized transaction',async()=>{
  let transactions=0;
  const base=createSmsDeliveryCallbackTransactionAdapter({db});
  const counted=async(...args)=>{transactions+=1;return base(...args);};
  const invalidResponse=response();
  await handler(ids.invalid,{validator:()=>false,transact:counted})(request(ids.invalid),invalidResponse);
  assert.deepEqual([invalidResponse.code,transactions],[403,0]);
  const missingResponse=response();
  await handler(ids.missing,{transact:counted})(request(ids.missing),missingResponse);
  assert.deepEqual([missingResponse.code,transactions],[403,1]);
  assert.equal((await ref(ids.missing).get()).exists,false);
  process.stdout.write('P9_SMS_CALLBACK AUTH_DENIAL\n');
});

test('transaction-fresh token account and provider drift deny without mutation',async()=>{
  await seed(ids.token);
  await seed(ids.account,row({providerAccountSid:'AC'+'0'.repeat(32)}));
  await seed(ids.provider,row({providerId:otherMessageSid}));
  for(const id of [ids.token,ids.account,ids.provider]){
    const before=(await ref(id).get()).data(),res=response();
    await handler(id)(request(id),res);assert.equal(res.code,403,id);
    assert.deepEqual((await ref(id).get()).data(),before,id);
  }
  process.stdout.write('P9_SMS_CALLBACK FRESH_BINDINGS\n');
});

test('competing terminal callbacks permit one terminal winner and no regression',async()=>{
  await seed(ids.terminal);
  const failures=[];
  const base=createSmsDeliveryCallbackTransactionAdapter({db});
  let decisionRuns=0;
  const contested=async(id,decide)=>base(id,async current=>{
    decisionRuns+=1;
    return decide(current);
  });
  const delivered=response(),failed=response(),gate=createStartGate();
  const started=[
    tracker.track((async()=>{await gate.wait;return handler(ids.terminal,{transact:contested,reporter:async value=>failures.push(value)})(request(ids.terminal,'delivered'),delivered);})()),
    tracker.track((async()=>{await gate.wait;return handler(ids.terminal,{transact:contested,reporter:async value=>failures.push(value)})(request(ids.terminal,'failed',{ErrorCode:'30003'}),failed);})())
  ];
  try{gate.release();await settleStarted(started,20000);}
  finally{gate.release();await tracker.drain(20000);}
  assert.equal(delivered.code,204);assert.equal(failed.code,204);
  const final=(await ref(ids.terminal).get()).data();
  assert.ok(['delivered','failed'].includes(final.status));
  assert.equal(failures.length,final.status==='failed'?1:0);
  assert.equal(final.fixtureOwner,runOwner);
  assert.ok(decisionRuns>=2);
  process.stdout.write(decisionRuns>2?'P9_SMS_CALLBACK RETRY_OBSERVED\n':'P9_SMS_CALLBACK SERVER_SERIALIZED\n');
  process.stdout.write('P9_SMS_CALLBACK TERMINAL_RACE\n');
});

test('exact terminal replay is read-only and does not duplicate best-effort reporting',async()=>{
  await seed(ids.replay);
  const failures=[],invoke=handler(ids.replay,{reporter:async value=>failures.push(value)});
  const first=response(),second=response(),callback=request(ids.replay,'failed',{ErrorCode:'30003'});
  await invoke(callback,first);const afterFirst=(await ref(ids.replay).get()).data();
  await invoke(callback,second);const afterSecond=(await ref(ids.replay).get()).data();
  assert.deepEqual([first.code,second.code,failures.length],[204,204,1]);
  assert.deepEqual(afterSecond,afterFirst);
  process.stdout.write('P9_SMS_CALLBACK REPLAY\n');
});

test('transaction failure returns fixed unavailable and creates no failure report',async()=>{
  await seed(ids.failure);let reports=0;
  const res=response();
  await handler(ids.failure,{transact:async()=>{throw new Error('sensitive transaction text');},reporter:async()=>{reports+=1;}})(
    request(ids.failure,'failed',{ErrorCode:'30003'}),res);
  assert.deepEqual([res.code,res.body,reports],[500,'Callback unavailable',0]);
  assert.equal((await ref(ids.failure).get()).data().status,'sent');
  process.stdout.write('P9_SMS_CALLBACK TRANSACTION_FAILURE\n');
});

test('reporting failure stays sanitized after committed delivery state',async()=>{
  await seed(ids.reporter,row({feature:'employee-secret-do-not-log'}));
  let captured;
  const res=response();
  await handler(ids.reporter,{reporter:async value=>{captured=value;throw new Error('sensitive reporter text');}})(
    request(ids.reporter,'failed',{ErrorCode:'30003'}),res);
  assert.deepEqual([res.code,res.body],[204,'']);
  assert.deepEqual(captured,{service:'sms',feature:'text-delivery',code:'30003',message:'Twilio reported failed.'});
  assert.equal((await ref(ids.reporter).get()).data().status,'failed');
  process.stdout.write('P9_SMS_CALLBACK REPORTING_FAILURE\n');
});

test('exact owned manifest is fixed',()=>{
  assert.equal(new Set(Object.values(ids)).size,Object.values(ids).length);
  assert.equal(owned.size,7);
  process.stdout.write('P9_SMS_CALLBACK MANIFEST\n');
  process.stdout.write('PAL_PACKAGE9_SMS_CALLBACK_MATRIX_COMPLETE\n');
});
