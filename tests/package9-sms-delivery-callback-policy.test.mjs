import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const {parseCallbackInput,decideDeliveryTransition,normalizeTwilioForm}=require('../functions/sms-delivery-callback-policy.js');
const {boundedFailureFeature,createSmsDeliveryCallbackHandler}=require('../functions/sms-delivery-callback-handler.js');
const {createSmsDeliveryCallbackTransactionAdapter}=require('../functions/sms-delivery-callback-transaction-adapter.js');

const accountSid='AC11111111111111111111111111111111';
const messageSid='SM22222222222222222222222222222222';
const otherMessageSid='SM33333333333333333333333333333333';
const callbackBaseUrl='https://us-central1-pal-safety-hub.cloudfunctions.net/updateTextDeliveryStatus';
const token='a'.repeat(64);
const signature=Buffer.alloc(20,7).toString('base64');
const callbackTokenHash=crypto.createHash('sha256').update(token).digest('hex');

function body(overrides={}){
  return {AccountSid:accountSid,MessageSid:messageSid,MessageStatus:'sent',FutureTwilioParameter:'retained',...overrides};
}
function parsed(overrides={}){
  return parseCallbackInput({
    query:{logId:'sms-log-1',token},body:body(overrides),signature,expectedAccountSid:accountSid,callbackBaseUrl
  });
}
function fakeSignature(authToken,sig,url,params){
  return authToken==='synthetic-account-auth-token'&&sig===signature
    &&url===`${callbackBaseUrl}?logId=sms-log-1&token=${token}`
    &&params.FutureTwilioParameter==='retained';
}
function request(overrides={}){
  return {
    method:'POST',query:{logId:'sms-log-1',token},body:body(),
    headers:{'x-twilio-signature':signature,host:'spoofed.invalid','x-forwarded-host':'also-spoofed.invalid'},
    ...overrides
  };
}
function response(){
  return {code:null,body:null,status(code){this.code=code;return this;},send(value=''){this.body=value;return this;}};
}
function store(initial){
  let row={...initial};
  let transactions=0;
  return {
    get row(){return {...row};},
    get transactions(){return transactions;},
    async transact(logId,mutate){
      assert.equal(logId,'sms-log-1');
      transactions+=1;
      const before={...row};
      const result=mutate(before);
      if(result.patch)row={...row,...result.patch};
      return {...result,feature:before.feature};
    }
  };
}

test('exact configured URL and every bounded form parameter reach the injected signature validator',()=>{
  const value=parsed();
  assert.ok(value);
  assert.equal(value.url,`${callbackBaseUrl}?logId=sms-log-1&token=${token}`);
  assert.equal(value.params.FutureTwilioParameter,'retained');
  assert.equal(value.accountSid,accountSid);
  assert.equal(value.messageSid,messageSid);
  assert.equal(value.status,'sent');
});

test('callback parsing is bounded and binds account, message, aliases and exact query shape',()=>{
  assert.equal(normalizeTwilioForm({AccountSid:['not-a-string']}),null);
  assert.equal(parsed({AccountSid:'AC'+'0'.repeat(32)}),null);
  assert.equal(parsed({MessageSid:''}),null);
  assert.equal(parsed({SmsSid:otherMessageSid}),null);
  assert.equal(parsed({SmsStatus:'failed'}),null);
  assert.equal(parsed({ErrorCode:'sensitive-not-numeric'}),null);
  assert.equal(parseCallbackInput({query:{logId:'sms-log-1',token,extra:'x'},body:body(),signature,expectedAccountSid:accountSid,callbackBaseUrl}),null);
  assert.equal(parseCallbackInput({query:{logId:'sms-log-1',token},body:body(),signature,expectedAccountSid:accountSid,callbackBaseUrl:'http://spoofed.invalid/callback'}),null);
});

test('transition policy requires bearer, AccountSid and nonblank exact MessageSid bindings',()=>{
  const callback=parsed();
  const base={status:'queued',callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid};
  assert.equal(decideDeliveryTransition({row:base,callback}).kind,'apply');
  assert.deepEqual(decideDeliveryTransition({row:{...base,callbackTokenHash:'0'.repeat(64)},callback}),{kind:'deny',reason:'CALLBACK_AUTH'});
  assert.deepEqual(decideDeliveryTransition({row:{...base,providerAccountSid:'AC'+'0'.repeat(32)},callback}),{kind:'deny',reason:'ACCOUNT_MISMATCH'});
  assert.deepEqual(decideDeliveryTransition({row:{...base,providerId:''},callback}),{kind:'deny',reason:'MESSAGE_MISMATCH'});
  assert.deepEqual(decideDeliveryTransition({row:{...base,providerId:otherMessageSid},callback}),{kind:'deny',reason:'MESSAGE_MISMATCH'});
});

test('fixed delivery-state policy applies only forward progress and makes replay or out-of-order callbacks read-only',()=>{
  const base={callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid};
  assert.equal(decideDeliveryTransition({row:{...base,status:'queued'},callback:parsed({MessageStatus:'sent'})}).kind,'apply');
  assert.equal(decideDeliveryTransition({row:{...base,status:'sent'},callback:parsed({MessageStatus:'sent'})}).kind,'replay');
  assert.equal(decideDeliveryTransition({row:{...base,status:'sent'},callback:parsed({MessageStatus:'queued'})}).kind,'stale');
  assert.equal(decideDeliveryTransition({row:{...base,status:'delivered'},callback:parsed({MessageStatus:'failed',ErrorCode:'30003'})}).kind,'stale');
  assert.equal(decideDeliveryTransition({row:{...base,status:'failed'},callback:parsed({MessageStatus:'delivered'})}).kind,'stale');
  assert.equal(decideDeliveryTransition({row:{...base,status:'unknown'},callback:parsed()}).kind,'deny');
});

test('handler rejects invalid synthetic signatures before transaction and never trusts request host headers',async()=>{
  const state=store({status:'queued',callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid});
  const handler=createSmsDeliveryCallbackHandler({
    expectedAccountSid:accountSid,callbackBaseUrl,authToken:'synthetic-account-auth-token',
    validateProviderSignature:()=>false,transact:state.transact,recordFailure:async()=>{},serverTimestamp:()=>1
  });
  const res=response();
  await handler(request(),res);
  assert.equal(res.code,403);
  assert.equal(state.transactions,0);
});

test('concurrent handlers transactionally re-read state and emit one failure record for one applied terminal transition',async()=>{
  const state=store({status:'sent',callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid,feature:'orientation-only'});
  const failures=[];
  const handler=createSmsDeliveryCallbackHandler({
    expectedAccountSid:accountSid,callbackBaseUrl,authToken:'synthetic-account-auth-token',
    validateProviderSignature:fakeSignature,transact:state.transact,
    recordFailure:async value=>failures.push(value),serverTimestamp:()=>123
  });
  const failedRequest=request({body:body({MessageStatus:'failed',ErrorCode:'30003'})});
  const first=response();
  const replay=response();
  await Promise.all([handler(failedRequest,first),handler(failedRequest,replay)]);
  assert.equal(first.code,204);
  assert.equal(replay.code,204);
  assert.equal(state.row.status,'failed');
  assert.equal(failures.length,1);
  assert.deepEqual(failures[0],{service:'sms',feature:'orientation-only',code:'30003',message:'Twilio reported failed.'});
  assert.doesNotMatch(JSON.stringify(failures),/sms-log-1|SM222|a{20}|phone|token/i);
});

test('out-of-order and conflicting terminal callbacks create no write-side failure evidence',async()=>{
  const state=store({status:'delivered',callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid,feature:'orientation'});
  const failures=[];
  const handler=createSmsDeliveryCallbackHandler({
    expectedAccountSid:accountSid,callbackBaseUrl,authToken:'synthetic-account-auth-token',
    validateProviderSignature:fakeSignature,transact:state.transact,
    recordFailure:async value=>failures.push(value),serverTimestamp:()=>123
  });
  const res=response();
  await handler(request({body:body({MessageStatus:'failed',ErrorCode:'30003'})}),res);
  assert.equal(res.code,204);
  assert.equal(state.row.status,'delivered');
  assert.equal(failures.length,0);
});

test('failure feature output is a finite allowlist with a fixed sensitive-safe fallback',()=>{
  assert.equal(boundedFailureFeature('new-hire-intake'),'new-hire-intake');
  assert.equal(boundedFailureFeature('orientation-only'),'orientation-only');
  assert.equal(boundedFailureFeature('employee-secret-123'),'text-delivery');
  assert.equal(boundedFailureFeature('x'.repeat(100000)),'text-delivery');
  assert.equal(boundedFailureFeature({secret:'do-not-log'}),'text-delivery');
  assert.equal(boundedFailureFeature(null),'text-delivery');
});

for(const unsafeFeature of ['employee-secret-123','x'.repeat(100000),{secret:'do-not-log'}])test('handler never copies an unapproved stored feature into failure evidence',async()=>{
  const state=store({status:'sent',callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid,feature:unsafeFeature});
  const failures=[];
  const handler=createSmsDeliveryCallbackHandler({
    expectedAccountSid:accountSid,callbackBaseUrl,authToken:'synthetic-account-auth-token',
    validateProviderSignature:fakeSignature,transact:state.transact,
    recordFailure:async value=>failures.push(value),serverTimestamp:()=>123
  });
  const res=response();
  await handler(request({body:body({MessageStatus:'failed',ErrorCode:'30003'})}),res);
  assert.equal(res.code,204);
  assert.equal(failures.length,1);
  assert.equal(failures[0].feature,'text-delivery');
  assert.doesNotMatch(JSON.stringify(failures),/employee-secret|do-not-log|x{100}/);
});

test('validator transaction and best-effort reporter failures return only fixed responses',async()=>{
  const common={expectedAccountSid:accountSid,callbackBaseUrl,authToken:'synthetic-account-auth-token',serverTimestamp:()=>123};
  const validatorResponse=response();
  await createSmsDeliveryCallbackHandler({...common,validateProviderSignature:()=>{throw new Error('sensitive validator text');},transact:async()=>{throw new Error('unused');},recordFailure:async()=>{}})(request(),validatorResponse);
  assert.deepEqual({code:validatorResponse.code,body:validatorResponse.body},{code:403,body:'Invalid callback'});
  const transactionResponse=response();
  await createSmsDeliveryCallbackHandler({...common,validateProviderSignature:fakeSignature,transact:async()=>{throw new Error('sensitive database text');},recordFailure:async()=>{}})(request(),transactionResponse);
  assert.deepEqual({code:transactionResponse.code,body:transactionResponse.body},{code:500,body:'Callback unavailable'});
  const state=store({status:'sent',callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid,feature:'orientation-only'});
  const reporterResponse=response();
  await createSmsDeliveryCallbackHandler({...common,validateProviderSignature:fakeSignature,transact:state.transact,recordFailure:async()=>{throw new Error('sensitive reporter text');}})(request({body:body({MessageStatus:'failed'})}),reporterResponse);
  assert.deepEqual({code:reporterResponse.code,body:reporterResponse.body},{code:204,body:''});
});

function retryingFirestore(initial,drift){
  let row={...initial};
  let attempts=0;
  let committedWrites=0;
  const ref={path:'integrationSmsLogs/sms-log-1'};
  const db={
    collection(name){assert.equal(name,'integrationSmsLogs');return {doc(id){assert.equal(id,'sms-log-1');return ref;}};},
    async runTransaction(callback){
      const invoke=async commit=>{
        const writes=[];
        const transaction={
          async get(actualRef){assert.equal(actualRef,ref);return {exists:true,data:()=>({...row})};},
          set(actualRef,patch,options){assert.equal(actualRef,ref);assert.deepEqual(options,{merge:true});writes.push({...patch});}
        };
        attempts+=1;
        const result=await callback(transaction);
        if(commit){for(const patch of writes){row={...row,...patch};committedWrites+=1;}}
        return result;
      };
      await invoke(false);
      row={...row,...drift};
      return invoke(true);
    }
  };
  return {db,get row(){return {...row};},get attempts(){return attempts;},get committedWrites(){return committedWrites;}};
}

test('Firestore adapter callback retry re-reads a newly terminal row and commits no regression',async()=>{
  const fake=retryingFirestore(
    {status:'queued',callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid,feature:'orientation-only'},
    {status:'delivered'}
  );
  const failures=[];
  const handler=createSmsDeliveryCallbackHandler({
    expectedAccountSid:accountSid,callbackBaseUrl,authToken:'synthetic-account-auth-token',
    validateProviderSignature:fakeSignature,
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),
    recordFailure:async value=>failures.push(value),serverTimestamp:()=>123
  });
  const res=response();
  await handler(request(),res);
  assert.equal(res.code,204);
  assert.equal(fake.attempts,2);
  assert.equal(fake.committedWrites,0);
  assert.equal(fake.row.status,'delivered');
  assert.equal(failures.length,0);
});

for(const scenario of [
  ['token',{callbackTokenHash:'0'.repeat(64)},403],
  ['account',{providerAccountSid:'AC'+'0'.repeat(32)},403],
  ['provider',{providerId:otherMessageSid},403],
  ['status',{status:'delivered'},204]
])test(`Firestore adapter retry uses current ${scenario[0]} binding`,async()=>{
  const fake=retryingFirestore(
    {status:'queued',callbackTokenHash,providerAccountSid:accountSid,providerId:messageSid,feature:'sensitive-value'},
    scenario[1]
  );
  const failures=[];
  const handler=createSmsDeliveryCallbackHandler({
    expectedAccountSid:accountSid,callbackBaseUrl,authToken:'synthetic-account-auth-token',
    validateProviderSignature:fakeSignature,
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),
    recordFailure:async value=>failures.push(value),serverTimestamp:()=>123
  });
  const res=response();
  await handler(request(),res);
  assert.equal(res.code,scenario[2]);
  assert.equal(fake.attempts,2);
  assert.equal(fake.committedWrites,0);
  assert.equal(failures.length,0);
});
