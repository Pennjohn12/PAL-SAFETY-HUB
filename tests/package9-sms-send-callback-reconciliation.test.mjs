import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const {parseCallbackInput}=require('../functions/sms-delivery-callback-policy.js');
const {createSmsDeliveryCallbackTransactionAdapter}=require('../functions/sms-delivery-callback-transaction-adapter.js');
const {
  buildCallbackPatch,
  createPreparedSmsBinding,
  createSmsSendCallbackReconciler,
  decideEarlyAwareCallback,
  decideProviderInvocation,
  decideProviderResponse,
  exactPendingCallback
}=require('../functions/sms-send-callback-reconciliation.js');

const accountSid='AC11111111111111111111111111111111';
const messageSid='SM22222222222222222222222222222222';
const otherMessageSid='SM33333333333333333333333333333333';
const attempt='a'.repeat(64);
const token='b'.repeat(64);
const callbackTokenHash=crypto.createHash('sha256').update(token).digest('hex');
const signature=Buffer.alloc(20,7).toString('base64');
const callbackBaseUrl='https://us-central1-pal-safety-hub.cloudfunctions.net/updateTextDeliveryStatus';

function callback(status='sent',overrides={}){
  return parseCallbackInput({
    query:{logId:'sms-log-1',token},signature,expectedAccountSid:accountSid,callbackBaseUrl,
    body:{AccountSid:accountSid,MessageSid:messageSid,MessageStatus:status,...overrides}
  });
}

function prepared(overrides={}){
  return {...createPreparedSmsBinding({providerAccountSid:accountSid,sendAttemptId:attempt}),callbackTokenHash,...overrides};
}

function fakeFirestore(initial){
  let row={...initial};
  let writes=0;
  const ref={path:'integrationSmsLogs/sms-log-1'};
  const db={
    collection(name){assert.equal(name,'integrationSmsLogs');return {doc(id){assert.equal(id,'sms-log-1');return ref;}};},
    async runTransaction(callback){
      const patches=[];
      const transaction={
        async get(actual){assert.equal(actual,ref);return {exists:true,data:()=>({...row})};},
        set(actual,patch,options){assert.equal(actual,ref);assert.deepEqual(options,{merge:true});patches.push({...patch});}
      };
      const result=await callback(transaction);
      for(const patch of patches){row={...row,...patch};writes+=1;}
      return result;
    }
  };
  return {db,get row(){return {...row};},get writes(){return writes;}};
}

function retryingFirestore(initial,drift){
  let row={...initial};
  let attempts=0;
  let writes=0;
  const ref={path:'integrationSmsLogs/sms-log-1'};
  const db={
    collection(name){assert.equal(name,'integrationSmsLogs');return {doc(id){assert.equal(id,'sms-log-1');return ref;}};},
    async runTransaction(callback){
      const invoke=async commit=>{
        const patches=[];
        const transaction={
          async get(actual){assert.equal(actual,ref);return {exists:true,data:()=>({...row})};},
          set(actual,patch,options){assert.equal(actual,ref);assert.deepEqual(options,{merge:true});patches.push({...patch});}
        };
        attempts+=1;
        const result=await callback(transaction);
        if(commit)for(const patch of patches){row={...row,...patch};writes+=1;}
        return result;
      };
      await invoke(false);
      row={...row,...drift};
      return invoke(true);
    }
  };
  return {db,get row(){return {...row};},get attempts(){return attempts;},get writes(){return writes;}};
}

test('prepared binding persists exact immutable account and attempt before any provider invocation',()=>{
  const value=createPreparedSmsBinding({providerAccountSid:accountSid,sendAttemptId:attempt});
  assert.deepEqual(value,{
    providerAccountSid:accountSid,providerId:'',sendAttemptId:attempt,
    dispatchState:'prepared',status:'submitting',pendingProviderCallback:null
  });
  assert.throws(()=>createPreparedSmsBinding({providerAccountSid:'',sendAttemptId:attempt}),/SMS_SEND_BINDING_INVALID/);
  assert.throws(()=>createPreparedSmsBinding({providerAccountSid:[accountSid],sendAttemptId:[attempt]}),/SMS_SEND_BINDING_INVALID/);
  assert.throws(()=>createPreparedSmsBinding({providerAccountSid:accountSid,sendAttemptId:attempt,extra:'x'}),/SMS_SEND_BINDING_INVALID/);
});

test('dispatch claim permits one invocation and converts every retry into reconciliation without automatic resend',async()=>{
  const fake=fakeFirestore(prepared());
  let tick=100;
  const reconciler=createSmsSendCallbackReconciler({
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),serverTimestamp:()=>++tick
  });
  assert.equal((await reconciler.claim('sms-log-1',{providerAccountSid:accountSid,sendAttemptId:attempt})).decision.kind,'invoke');
  assert.equal(fake.row.dispatchState,'in-flight');
  assert.equal((await reconciler.claim('sms-log-1',{providerAccountSid:accountSid,sendAttemptId:attempt})).decision.kind,'reconcile');
  assert.equal(fake.writes,1);
});

test('a validated early callback is staged without adopting a blank provider message binding',()=>{
  const row=prepared({dispatchState:'in-flight'});
  const decision=decideEarlyAwareCallback({row,callback:callback('delivered')});
  assert.equal(decision.kind,'stage');
  assert.equal(row.providerId,'');
  assert.equal(decision.pending.messageSid,messageSid);
  assert.equal(decision.pending.status,'delivered');
  assert.equal(Object.hasOwn(decision,'providerId'),false);
  assert.deepEqual(buildCallbackPatch(decision,123),{
    pendingProviderCallback:{accountSid,messageSid,status:'delivered',errorCode:''},updatedAt:123
  });
  assert.equal(Object.hasOwn(buildCallbackPatch(decision,123),'providerId'),false);
});

test('matching provider response establishes the immutable message binding and preserves a later early callback state',async()=>{
  const fake=fakeFirestore(prepared({dispatchState:'in-flight'}));
  let tick=200;
  const reconciler=createSmsSendCallbackReconciler({
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),serverTimestamp:()=>++tick
  });
  const staged=await reconciler.acceptCallback('sms-log-1',callback('delivered'));
  assert.equal(staged.decision.kind,'stage');
  assert.equal(fake.row.providerId,'');
  assert.deepEqual(fake.row.pendingProviderCallback,{accountSid,messageSid,status:'delivered',errorCode:''});
  const result=await reconciler.acceptProviderResponse(
    'sms-log-1',{providerAccountSid:accountSid,sendAttemptId:attempt},
    {accountSid,messageSid,status:'queued'}
  );
  assert.equal(result.decision.kind,'bind');
  assert.equal(fake.row.providerId,messageSid);
  assert.equal(fake.row.providerAccountSid,accountSid);
  assert.equal(fake.row.sendAttemptId,attempt);
  assert.equal(fake.row.status,'delivered');
  assert.equal(fake.row.dispatchState,'accepted');
  assert.equal(fake.row.pendingProviderCallback,null);
});

test('response-first binding then actual callback method applies terminal state once and cannot regress it',async()=>{
  const fake=fakeFirestore(prepared({dispatchState:'accepted',providerId:messageSid,status:'sent'}));
  const reconciler=createSmsSendCallbackReconciler({
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),serverTimestamp:()=>300
  });
  assert.equal((await reconciler.acceptCallback('sms-log-1',callback('delivered'))).decision.kind,'apply');
  assert.equal(fake.row.status,'delivered');
  assert.equal(fake.writes,1);
  assert.equal((await reconciler.acceptCallback('sms-log-1',callback('delivered'))).decision.kind,'replay');
  assert.equal((await reconciler.acceptCallback('sms-log-1',callback('failed',{ErrorCode:'30003'}))).decision.kind,'stale');
  assert.equal(fake.row.status,'delivered');
  assert.equal(fake.writes,1);
});

test('transaction retry after response wins an in-flight race applies the terminal callback exactly once',async()=>{
  const fake=retryingFirestore(
    prepared({dispatchState:'in-flight'}),
    {dispatchState:'accepted',providerId:messageSid,status:'queued',pendingProviderCallback:null}
  );
  const reconciler=createSmsSendCallbackReconciler({
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),serverTimestamp:()=>400
  });
  const result=await reconciler.acceptCallback('sms-log-1',callback('delivered'));
  assert.equal(result.decision.kind,'apply');
  assert.equal(fake.attempts,2);
  assert.equal(fake.writes,1);
  assert.equal(fake.row.status,'delivered');
  assert.equal(fake.row.providerId,messageSid);
});

test('conflicting early callback and response message IDs deny without binding or repair',()=>{
  const row=prepared({
    dispatchState:'in-flight',
    pendingProviderCallback:{accountSid,messageSid,status:'sent',errorCode:''}
  });
  const decision=decideProviderResponse({
    row,response:{accountSid,messageSid:otherMessageSid,status:'queued'},
    providerAccountSid:accountSid,sendAttemptId:attempt
  });
  assert.deepEqual(decision,{kind:'deny',reason:'PROVIDER_BINDING_MISMATCH'});
  assert.equal(row.providerId,'');
});

test('existing rows without the new account attempt and dispatch bindings fail closed',()=>{
  const legacy={status:'submitting',providerId:'',callbackTokenHash};
  assert.equal(decideProviderInvocation({row:legacy,providerAccountSid:accountSid,sendAttemptId:attempt}).kind,'deny');
  assert.equal(decideEarlyAwareCallback({row:legacy,callback:callback('queued')}).kind,'deny');
  assert.equal(decideProviderResponse({
    row:legacy,response:{accountSid,messageSid,status:'queued'},providerAccountSid:accountSid,sendAttemptId:attempt
  }).kind,'deny');
  assert.equal(decideEarlyAwareCallback({
    row:{status:'queued',providerId:messageSid,providerAccountSid:accountSid,callbackTokenHash},
    callback:callback('sent')
  }).kind,'deny');
});

test('missing pending differs from explicit null and malformed schemas fail closed',async()=>{
  assert.equal(exactPendingCallback(undefined),false);
  assert.equal(exactPendingCallback(null),null);
  assert.equal(exactPendingCallback({accountSid:[accountSid],messageSid,status:'sent',errorCode:''}),false);
  assert.equal(decideProviderInvocation({
    row:{...prepared(),pendingProviderCallback:undefined},providerAccountSid:accountSid,sendAttemptId:attempt
  }).kind,'deny');

  const fake=fakeFirestore(prepared());
  const reconciler=createSmsSendCallbackReconciler({
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),serverTimestamp:()=>500
  });
  const malformedCallbacks=[null,[],{...callback('sent'),accountSid:[accountSid]},{...callback('sent'),extra:'x'}];
  for(const value of malformedCallbacks){
    assert.equal((await reconciler.acceptCallback('sms-log-1',value)).decision.kind,'deny');
  }
  const malformedResponses=[null,[],{accountSid:[accountSid],messageSid,status:'queued'},{accountSid,messageSid,status:'queued',extra:'x'}];
  for(const value of malformedResponses){
    assert.equal((await reconciler.acceptProviderResponse(
      'sms-log-1',{providerAccountSid:accountSid,sendAttemptId:attempt},value
    )).decision.kind,'deny');
  }
  assert.equal(fake.writes,0);
});

test('caller binding extras cannot replace the transaction-fresh row or response',async()=>{
  const actual=prepared({dispatchState:'accepted',providerId:otherMessageSid,status:'sent'});
  const fake=fakeFirestore(actual);
  const reconciler=createSmsSendCallbackReconciler({
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),serverTimestamp:()=>600
  });
  const injectedRow=prepared({dispatchState:'prepared'});
  assert.equal((await reconciler.claim('sms-log-1',{
    providerAccountSid:accountSid,sendAttemptId:attempt,row:injectedRow
  })).decision.kind,'deny');
  assert.equal((await reconciler.acceptProviderResponse(
    'sms-log-1',
    {providerAccountSid:accountSid,sendAttemptId:attempt,row:prepared({dispatchState:'in-flight'}),response:{accountSid,messageSid,status:'queued'}},
    {accountSid,messageSid,status:'queued'}
  )).decision.kind,'deny');
  assert.deepEqual(fake.row,actual);
  assert.equal(fake.writes,0);
});

test('exact accepted response replay is read-only while any changed attempt account or message denies',()=>{
  const row=prepared({dispatchState:'accepted',providerId:messageSid,status:'sent'});
  assert.equal(decideProviderResponse({
    row,response:{accountSid,messageSid,status:'queued'},providerAccountSid:accountSid,sendAttemptId:attempt
  }).kind,'replay');
  assert.equal(decideProviderResponse({
    row,response:{accountSid,messageSid:otherMessageSid,status:'queued'},providerAccountSid:accountSid,sendAttemptId:attempt
  }).kind,'deny');
  assert.equal(decideProviderResponse({
    row,response:{accountSid,messageSid,status:'queued'},providerAccountSid:accountSid,sendAttemptId:'c'.repeat(64)
  }).kind,'deny');
});

test('candidate remains unwired while tests bind the exact current sendAppText and callback source surfaces',()=>{
  const source=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.match(source,/exports\.sendAppText\s*=\s*onCall/);
  assert.match(source,/exports\.updateTextDeliveryStatus\s*=\s*onRequest/);
  assert.match(source,/provider:\s*'twilio',\s*providerId:\s*''/);
  assert.match(source,/Messages\.json/);
  assert.doesNotMatch(source,/sms-send-callback-reconciliation/);
});
