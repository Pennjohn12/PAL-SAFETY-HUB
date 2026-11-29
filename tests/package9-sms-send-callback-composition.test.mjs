import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {createRequire} from 'node:module';

const require=createRequire(import.meta.url);
const {createSmsDeliveryCallbackTransactionAdapter}=require('../functions/sms-delivery-callback-transaction-adapter.js');
const {createPreparedSmsBinding}=require('../functions/sms-send-callback-reconciliation.js');
const {createSmsSendCallbackComposition}=require('../functions/sms-send-callback-composition.js');

const accountSid='AC11111111111111111111111111111111';
const messageSid='SM22222222222222222222222222222222';
const otherMessageSid='SM33333333333333333333333333333333';
const attempt='a'.repeat(64);
const token='b'.repeat(64);
const callbackTokenHash=crypto.createHash('sha256').update(token).digest('hex');
const signature=Buffer.alloc(20,7).toString('base64');
const callbackBaseUrl='https://us-central1-pal-safety-hub.cloudfunctions.net/updateTextDeliveryStatus';
const binding={providerAccountSid:accountSid,sendAttemptId:attempt};

function row(overrides={}){
  return {...createPreparedSmsBinding(binding),callbackTokenHash,feature:'orientation-only',...overrides};
}
function request(logId='sms-log-1',status='sent',overrides={}){
  return {
    method:'POST',query:{logId,token},
    body:{AccountSid:accountSid,MessageSid:messageSid,MessageStatus:status,...overrides},
    headers:{'x-twilio-signature':signature}
  };
}
function response(){return {code:null,body:null,status(code){this.code=code;return this;},send(value=''){this.body=value;return this;}};}
function validSignature(auth,sig,url,params){
  return auth==='synthetic-auth-token'&&sig===signature
    &&url.startsWith(`${callbackBaseUrl}?logId=`)&&url.endsWith(`&token=${token}`)
    &&params.AccountSid===accountSid;
}
function memoryDb(initial={}){
  const rows=new Map(Object.entries(initial).map(([id,value])=>[id,{...value}]));
  let transactions=0;
  let inTransaction=false;
  const db={
    collection(name){assert.equal(name,'integrationSmsLogs');return {doc(id){return {id,path:`integrationSmsLogs/${id}`};}};},
    async runTransaction(callback){
      transactions+=1;inTransaction=true;
      const writes=[];
      const tx={
        async get(ref){const value=rows.get(ref.id);return {exists:Boolean(value),data:()=>value?{...value}:undefined};},
        set(ref,patch,options){assert.deepEqual(options,{merge:true});writes.push([ref.id,{...patch}]);}
      };
      try{const result=await callback(tx);for(const [id,patch] of writes)rows.set(id,{...(rows.get(id)||{}),...patch});return result;}
      finally{inTransaction=false;}
    }
  };
  return {db,get:(id='sms-log-1')=>({...rows.get(id)}),get transactions(){return transactions;},get inTransaction(){return inTransaction;}};
}
function retryingDb(initial,drift){
  let current={...initial};let attempts=0;let writes=0;const ref={id:'sms-log-1',path:'integrationSmsLogs/sms-log-1'};
  const db={
    collection(){return {doc(){return ref;}};},
    async runTransaction(callback){
      const invoke=async commit=>{
        const patches=[];attempts+=1;
        const result=await callback({
          async get(){return {exists:true,data:()=>({...current})};},
          set(actual,patch,options){assert.equal(actual,ref);assert.deepEqual(options,{merge:true});patches.push({...patch});}
        });
        if(commit)for(const patch of patches){current={...current,...patch};writes+=1;}
        return result;
      };
      await invoke(false);current={...current,...drift};return invoke(true);
    }
  };
  return {db,get:()=>({...current}),get attempts(){return attempts;},get writes(){return writes;}};
}
function composition(fake,{invokeProvider,recordFailure=async()=>{},validateProviderSignature=validSignature}={}){
  return compositionWithTransact(createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),{
    invokeProvider,recordFailure,validateProviderSignature
  });
}
function compositionWithTransact(transact,{invokeProvider,recordFailure=async()=>{},validateProviderSignature=validSignature}={}){
  return createSmsSendCallbackComposition({
    transact,serverTimestamp:()=>123,
    invokeProvider:invokeProvider||(async()=>({accountSid,messageSid,status:'queued'})),
    validateProviderSignature,authToken:'synthetic-auth-token',expectedAccountSid:accountSid,
    callbackBaseUrl,recordFailure
  });
}

test('provider invocation starts only after committed claim and duplicate claim never resends',async()=>{
  const fake=memoryDb({'sms-log-1':row()});let calls=0;
  const flow=composition(fake,{invokeProvider:async()=>{
    calls+=1;assert.equal(fake.inTransaction,false);assert.equal(fake.get().dispatchState,'in-flight');
    return {accountSid,messageSid,status:'queued'};
  }});
  assert.equal((await flow.dispatch('sms-log-1',binding)).kind,'accepted');
  assert.equal(fake.get().providerId,messageSid);
  assert.equal((await flow.dispatch('sms-log-1',binding)).kind,'reconcile');
  assert.equal((await flow.dispatch('sms-log-1',{...binding,extra:'x'})).kind,'reconcile');
  assert.equal(calls,1);
});

test('provider crash remains ambiguous and every later claim is reconciliation-only',async()=>{
  const fake=memoryDb({'sms-log-1':row()});let calls=0;
  const flow=composition(fake,{invokeProvider:async()=>{calls+=1;throw new Error('sensitive provider failure');}});
  assert.deepEqual(await flow.dispatch('sms-log-1',binding),{kind:'ambiguous',automaticRetry:false});
  assert.equal(fake.get().dispatchState,'in-flight');
  assert.equal((await flow.dispatch('sms-log-1',binding)).kind,'reconcile');
  assert.equal(calls,1);
});

test('dispatch snapshots binding before an awaited claim and ignores caller mutation',async()=>{
  const fake=memoryDb({'sms-log-1':row()});
  const base=createSmsDeliveryCallbackTransactionAdapter({db:fake.db});
  let release;const gate=new Promise(resolve=>{release=resolve;});let first=true;let seen;
  const delayed=async(...args)=>{if(first){first=false;await gate;}return base(...args);};
  const flow=compositionWithTransact(delayed,{invokeProvider:async value=>{seen=value;return {accountSid,messageSid,status:'queued'};}});
  const mutable={...binding};const pending=flow.dispatch('sms-log-1',mutable);
  mutable.providerAccountSid='AC'+'0'.repeat(32);mutable.sendAttemptId='c'.repeat(64);release();
  assert.equal((await pending).kind,'accepted');
  assert.equal(seen.providerAccountSid,accountSid);assert.equal(seen.sendAttemptId,attempt);
  assert.equal(fake.get().providerId,messageSid);
});

test('dispatch reuses its frozen binding snapshot after caller mutation during provider await',async()=>{
  const fake=memoryDb({'sms-log-1':row()});let resolveProvider;let entered;
  const providerGate=new Promise(resolve=>{resolveProvider=resolve;});
  const providerEntered=new Promise(resolve=>{entered=resolve;});
  const flow=composition(fake,{invokeProvider:async()=>{entered();await providerGate;return {accountSid,messageSid,status:'queued'};}});
  const mutable={...binding};const pending=flow.dispatch('sms-log-1',mutable);await providerEntered;
  mutable.providerAccountSid='AC'+'0'.repeat(32);mutable.sendAttemptId='c'.repeat(64);resolveProvider();
  assert.equal((await pending).kind,'accepted');assert.equal(fake.get().providerId,messageSid);
});

test('claim and post-provider persistence failures emit fixed no-retry results and never leak or resend',async()=>{
  let providerCalls=0;
  const claimFlow=compositionWithTransact(async()=>{throw new Error('sensitive claim text');},{
    invokeProvider:async()=>{providerCalls+=1;return {accountSid,messageSid,status:'queued'};}
  });
  assert.deepEqual(await claimFlow.dispatch('sms-log-1',binding),{
    kind:'unavailable',automaticRetry:false,decision:'claim-failed'
  });
  assert.equal(providerCalls,0);

  const fake=memoryDb({'sms-log-1':row()});const base=createSmsDeliveryCallbackTransactionAdapter({db:fake.db});
  let calls=0;let reports=0;
  const failing=async(...args)=>{calls+=1;if(calls===2)throw new Error('sensitive persistence text');return base(...args);};
  const persistFlow=compositionWithTransact(failing,{
    invokeProvider:async()=>{providerCalls+=1;return {accountSid,messageSid,status:'queued'};},
    recordFailure:async()=>{reports+=1;}
  });
  assert.deepEqual(await persistFlow.dispatch('sms-log-1',binding),{
    kind:'ambiguous',automaticRetry:false,decision:'persistence-failed'
  });
  assert.equal(fake.get().dispatchState,'in-flight');assert.equal(providerCalls,1);assert.equal(reports,0);
  assert.equal((await persistFlow.dispatch('sms-log-1',binding)).kind,'reconcile');assert.equal(providerCalls,1);
});

test('callback-first race stages without adoption then matching response commits terminal state and one sanitized report',async()=>{
  const fake=memoryDb({'sms-log-1':row()});const reports=[];let flow;
  flow=composition(fake,{
    recordFailure:async value=>reports.push(value),
    invokeProvider:async()=>{
      const res=response();await flow.callback(request('sms-log-1','failed',{ErrorCode:'30003'}),res);
      assert.equal(res.code,204);assert.equal(fake.get().providerId,'');assert.equal(reports.length,0);
      return {accountSid,messageSid,status:'queued'};
    }
  });
  assert.equal((await flow.dispatch('sms-log-1',binding)).kind,'accepted');
  assert.equal(fake.get().providerId,messageSid);assert.equal(fake.get().status,'failed');
  assert.deepEqual(reports,[{service:'sms',feature:'orientation-only',code:'30003',message:'Twilio reported failed.'}]);
  assert.doesNotMatch(JSON.stringify(reports),/sms-log|SM222|b{20}|token/i);
});

test('response-first flow applies one later terminal callback and replay cannot duplicate reporting',async()=>{
  const fake=memoryDb({'sms-log-1':row()});const reports=[];
  const flow=composition(fake,{recordFailure:async value=>reports.push(value)});
  await flow.dispatch('sms-log-1',binding);
  const failed=request('sms-log-1','undelivered',{ErrorCode:'30005'});
  const first=response();await flow.callback(failed,first);
  const replay=response();await flow.callback(failed,replay);
  assert.equal(first.code,204);assert.equal(replay.code,204);assert.equal(fake.get().status,'undelivered');
  assert.equal(reports.length,1);
});

test('full signed callback composition re-evaluates a response commit on transaction retry',async()=>{
  const fake=retryingDb(
    row({dispatchState:'in-flight'}),
    {dispatchState:'accepted',providerId:messageSid,status:'queued',pendingProviderCallback:null}
  );
  const flow=composition(fake);const res=response();
  await flow.callback(request('sms-log-1','delivered'),res);
  assert.equal(res.code,204);assert.equal(fake.attempts,2);assert.equal(fake.writes,1);
  assert.equal(fake.get().status,'delivered');assert.equal(fake.get().providerId,messageSid);
});

test('signature parser binds the selected log and rejects wrong signature token account message or resource',async()=>{
  const fake=memoryDb({'sms-log-1':row({dispatchState:'accepted',providerId:messageSid,status:'queued'})});
  const flow=composition(fake);
  const cases=[
    {...request(),headers:{'x-twilio-signature':'invalid'}},
    {...request(),query:{logId:'sms-log-1',token:'c'.repeat(64)}},
    request('sms-log-1','sent',{AccountSid:'AC'+'0'.repeat(32)}),
    request('sms-log-1','sent',{MessageSid:otherMessageSid}),
    request('different-log','sent')
  ];
  for(const candidate of cases){const res=response();await flow.callback(candidate,res);assert.equal(res.code,403);}
  assert.equal(fake.get().status,'queued');
});

test('direct reconciler resource mismatch and current exports remain unwired',async()=>{
  const fake=memoryDb({'sms-log-1':row({dispatchState:'in-flight'})});
  const {createSmsSendCallbackReconciler}=require('../functions/sms-send-callback-reconciliation.js');
  const reconciler=createSmsSendCallbackReconciler({
    transact:createSmsDeliveryCallbackTransactionAdapter({db:fake.db}),serverTimestamp:()=>1
  });
  const parsed=require('../functions/sms-delivery-callback-policy.js').parseCallbackInput({
    query:{logId:'sms-log-1',token},body:request().body,signature,expectedAccountSid:accountSid,callbackBaseUrl
  });
  assert.equal((await reconciler.acceptCallback('different-log',parsed)).decision.kind,'deny');
  assert.equal(fake.transactions,0);
  const source=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  assert.doesNotMatch(source,/sms-send-callback-composition|sms-send-callback-reconciliation/);
});
