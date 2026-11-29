// Actual submission/session code with existing injected transaction ports only.
// No SDK, listener, Auth provider, emulator or durable record writes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {fixture} from './helpers/linked-field-submission-fixture.mjs';
const require=createRequire(import.meta.url);
const {createLinkedFieldSubmissionSession}=require('../functions/linked-field-submission-session');
const denied=e=>e.code==='permission-denied'&&e.message==='Employee-link action denied.';

function sessionFixture(){
  const f=fixture();let mode='enabled',clock=1000,settled=()=>{},read=()=>{};
  f.auth.tokensValidAfterTime=new Date(900000).toISOString();
  class Timestamp{constructor(s,n){this._seconds=s;this._nanoseconds=n;}get seconds(){return this._seconds;}get nanoseconds(){return this._nanoseconds;}}
  class FieldValue{static serverTimestamp(){return new FieldValue();}}
  const native=f.options.db;
  const db={doc:native.doc,collection:native.collection,runTransaction:async(fn,options)=>{
    const result=await native.runTransaction(tx=>fn({create:tx.create,get:async ref=>{
      const snapshot=await tx.get(ref);read(ref);
      if(!snapshot.exists||typeof snapshot.data!=='function')return snapshot;
      return {...snapshot,data:()=>{const row=snapshot.data();
        if(row.createdAt)row.createdAt=new Timestamp(row.createdAt.seconds,row.createdAt.nanoseconds);return row;}};
    }}),options);
    settled();return result;
  }};
  const request={auth:{uid:f.auth.uid,token:{email:f.auth.email,email_verified:true,auth_time:990,iat:995,exp:1200}},data:f.body};
  const service=createLinkedFieldSubmissionSession({db,authApi:f.options.authApi,Timestamp,FieldValue,now:()=>clock,readActivationMode:()=>mode,intent:'draft'});
  return {...f,request,service,setMode:v=>{mode=v;},setClock:v=>{clock=v;},afterSettlement:fn=>{settled=fn;},afterRead:fn=>{read=fn;}};
}

test('withdrawn activation at provider settlement preserves committed receipts without returning success',async()=>{
  const f=sessionFixture();f.afterSettlement(()=>f.setMode('disabled'));
  await assert.rejects(f.service.submit(f.request),e=>e.code==='failed-precondition');
  assert.equal(f.counts().commits,1);assert.equal(f.targetRows().length,3);
  const before=structuredClone(f.targetRows());
  f.afterSettlement(()=>{});f.setMode('enabled');
  assert.equal((await f.service.reconcile(f.request)).status,'draft');
  assert.deepEqual(f.targetRows(),before);assert.equal(f.counts().commits,1);
});

test('revocation or expiry at provider settlement cannot return a stale submission or confirmation',async()=>{
  for(const method of ['submit','reconcile'])for(const change of ['revoked','expired']){
    const f=sessionFixture();if(method==='reconcile')await f.service.submit(f.request);
    f.afterSettlement(()=>{if(change==='revoked')f.auth.tokensValidAfterTime=new Date(999000).toISOString();else f.setClock(1200);});
    await assert.rejects(f.service[method](f.request),denied);
    assert.equal(f.targetRows().length,3);assert.equal(f.counts().commits,1);
  }
});

test('revocation or expiry during receipt reads aborts the modeled transaction before commit',async()=>{
  for(const change of ['revoked','expired']){
    const f=sessionFixture();f.afterRead(ref=>{
      if(!ref.path?.startsWith('employeeFieldSubmissionAudits/'))return;
      if(change==='revoked')f.auth.tokensValidAfterTime=new Date(999000).toISOString();else f.setClock(1200);
    });
    await assert.rejects(f.service.submit(f.request),denied);
    assert.equal(f.targetRows().length,0);assert.equal(f.counts().commits,0);
    assert.equal(f.counts().attempts,1);
  }
});
