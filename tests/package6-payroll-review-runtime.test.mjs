import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const require=createRequire(import.meta.url),{createSensitivePayrollReviewRuntimeCandidate}=require('../functions/sensitive-payroll-review-runtime-candidate.js');
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
function fixture(){
  const f=payrollReviewFixture(),app={options:{projectId:'pal-safety-hub-staging'}},db={...f.options.db,projectId:'pal-safety-hub-staging'},auth={...f.options.authApi,app};
  let providers=0,mode='enabled';
  const options={app,getFirestore:a=>{assert.equal(a,app);providers++;return db;},getAuth:a=>{assert.equal(a,app);providers++;return auth;},onCall:(_caps,handler)=>handler,HttpsError,
    now:f.options.now,readActivationMode:()=>mode,serverTimestamp:f.options.serverTimestamp,serviceAccount:'pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com'};
  return {f,app,db,auth,options,providers:()=>providers,mode:m=>mode=m,build:()=>createSensitivePayrollReviewRuntimeCandidate(options).getSensitivePayrollReviewV1};
}
test('inactive runtime binds explicit Admin app providers and actual local review/audit policy without automatic provider use',async()=>{
  const p=fixture(),handler=p.build();assert.equal(p.providers(),0);assert.equal(p.f.writes(),0);
  assert.equal((await handler(p.f.request())).status,'payroll-review-ready');assert.ok(p.providers()>0);assert.equal(p.f.audits().length,1);
});
test('disabled and anonymous requests stay ahead of lazy providers; wrong project refuses composition',async()=>{
  for(const state of ['disabled','anonymous']){const p=fixture();if(state==='disabled')p.mode('disabled');
    const request=state==='anonymous'?{get data(){throw Error('PRIVATE');}}:p.f.request();await assert.rejects(p.build()(request),/Protected payroll is unavailable/);assert.equal(p.providers(),0);assert.equal(p.f.writes(),0);
  }
  const wrong=fixture();wrong.app.options.projectId='pal-safety-hub';assert.throws(wrong.build);assert.equal(wrong.providers(),0);
});
test('cross-project store or cross-app Auth and synchronous provider drift fail closed without a private response',async()=>{
  for(const change of [p=>p.db.projectId='pal-safety-hub',p=>p.auth.app={},p=>{p.options.getAuth=()=>{p.mode('disabled');return p.auth;};},p=>{p.options.getFirestore=()=>{p.app.options.projectId='pal-safety-hub';return p.db;};}]){
    const p=fixture();change(p);await assert.rejects(p.build()(p.f.request()),/Protected payroll is unavailable/);assert.equal(p.f.docs.size>=2,true);
    assert.equal(p.f.audits().filter(row=>row.decision==='allowed').length,0);
  }
});
test('provider failure late app drift and revoked entitlement never escape raw errors or protected data',async()=>{
  for(const change of [p=>{p.options.getAuth=()=>{throw Error('PRIVATE provider secret');};},p=>p.f.onSettled(()=>{p.app.options.projectId='pal-safety-hub';}),p=>{p.f.profile.sensitiveVaultAccess=false;}]){
    const p=fixture();change(p);await assert.rejects(p.build()(p.f.request()),e=>e instanceof HttpsError&&e.message==='Protected payroll is unavailable.');
  }
});
