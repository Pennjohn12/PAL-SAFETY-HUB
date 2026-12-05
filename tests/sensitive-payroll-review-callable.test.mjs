import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
import {createSensitivePayrollReviewPage} from '../assets/js/security/sensitive-payroll-review-page.js';
const require=createRequire(import.meta.url),{createSensitivePayrollReviewCallableCandidate}=require('../functions/sensitive-payroll-review-callable-candidate.js');
const ACCOUNT='pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com';
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
function fixture(){const f=payrollReviewFixture();let caps,registrations=0;
  const options={...f.options,onCall:(c,fn)=>{caps=c;registrations++;return fn;},HttpsError,readProjectId:()=> 'pal-safety-hub-staging',serviceAccount:ACCOUNT};
  return {f,options,caps:()=>caps,registrations:()=>registrations,build:()=>createSensitivePayrollReviewCallableCandidate(options)};
}
test('inactive callable fixes route and dedicated runtime and projects real transport metadata into strict service envelope',async()=>{
  const p=fixture(),routes=p.build();assert.deepEqual(Object.keys(routes),['getSensitivePayrollReviewV1']);assert.equal(p.f.writes(),0);assert.equal(p.registrations(),1);
  assert.deepEqual(p.caps(),{region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,concurrency:1,cpu:1,serviceAccount:ACCOUNT});
  const result=await routes.getSensitivePayrollReviewV1({...p.f.request(),rawRequest:{synthetic:true},app:{synthetic:true}});assert.equal(result.status,'payroll-review-ready');assert.equal(p.f.audits().length,1);
});
test('disabled wrong-project and anonymous callable refuse before body getter or backend Auth/store access',async()=>{
  for(const variant of ['disabled','project','anonymous']){const p=fixture();let reads=0;
    p.options.authApi={getUser:()=>{reads++;throw Error('PRIVATE');}};p.options.db={doc:()=>{reads++;},runTransaction:()=>{reads++;}};
    if(variant==='disabled')p.options.readActivationMode=()=> 'disabled';if(variant==='project')p.options.readProjectId=()=> 'pal-safety-hub';
    const request={get data(){throw Error('PRIVATE body');}};if(variant!=='anonymous')request.auth=p.f.auth;
    await assert.rejects(p.build().getSensitivePayrollReviewV1(request),e=>e instanceof HttpsError&&e.message==='Protected payroll is unavailable.');assert.equal(reads,0);
  }
});
test('body auth spoofing stale MFA revoked entitlement and provider errors cannot return protected payloads',async()=>{
  for(const variant of ['spoof','stale','revoked','provider']){const p=fixture(),request=p.f.request();
    if(variant==='spoof'){delete request.auth;request.data.auth=p.f.auth;}if(variant==='stale')request.auth.token.auth_time=0;
    if(variant==='revoked')p.f.profile.sensitiveVaultAccess=false;if(variant==='provider')p.options.authApi={getUser:async()=>{throw Error('PRIVATE provider token');}};
    await assert.rejects(p.build().getSensitivePayrollReviewV1(request),e=>e instanceof HttpsError&&e.message==='Protected payroll is unavailable.');
  }
});
test('wrong runtime and accessor configuration refuse registration and late project drift refuses private response',async()=>{
  const p=fixture();p.options.serviceAccount='pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com';assert.throws(p.build);assert.equal(p.registrations(),0);
  const getter=fixture();Object.defineProperty(getter.options,'serviceAccount',{enumerable:true,get:()=>{throw Error('PRIVATE');}});assert.throws(getter.build);assert.equal(getter.registrations(),0);
  const late=fixture();let project='pal-safety-hub-staging';late.options.readProjectId=()=>project;late.f.onSettled(()=>{project='pal-safety-hub';});
  await assert.rejects(late.build().getSensitivePayrollReviewV1(late.f.request()),{code:'permission-denied',message:'Protected payroll is unavailable.'});
});
test('inactive page SDK-shaped request composes callable server authorization audit and literal DOM without real HTTP',async()=>{
  const p=fixture(),handler=p.build().getSensitivePayrollReviewV1,app={options:{projectId:'pal-safety-hub-staging'}},auth={app,currentUser:{uid:p.f.uid}},container={hidden:true,children:[],replaceChildren(...nodes){this.children=nodes;},setAttribute(){}},document={createElement:()=>({children:[],appendChild(n){this.children.push(n);},textContent:''})};let calls=0;
  const page=createSensitivePayrollReviewPage({app,auth,container,document,readActivationMode:()=> 'enabled',onIdTokenChanged:(_,next)=>{next(auth.currentUser);return()=>{};},getFunctions:()=>({}),httpsCallable:(_,route)=>{assert.equal(route,'getSensitivePayrollReviewV1');return async data=>{calls++;return {data:await handler({auth:structuredClone(p.f.auth),data,rawRequest:{synthetic:true}})};};}});
  assert.equal(calls,0);page.selectPayroll({payrollId:'payroll-1',projectId:'project-1'});assert.deepEqual(await page.open({purpose:'Synthetic payroll processing',correlationId:'synthetic-callable-page-1'}),{status:'ready'});assert.equal(calls,1);assert.match(JSON.stringify(container.children),/SSN last four 0000/);page.close();assert.equal(container.hidden,true);assert.deepEqual(container.children,[]);
});
