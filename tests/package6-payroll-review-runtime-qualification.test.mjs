import test from 'node:test';
import assert from 'node:assert/strict';
import {buildPayrollReviewRuntimeSource} from '../tools/package6-payroll-review-runtime-source.mjs';
import {requirePayrollReviewRuntimeQualificationScope,preparePayrollReviewRuntimeQualification,payrollReviewRuntimeQualificationFixture} from '../tools/package6-payroll-review-runtime-qualification.mjs';
import {payrollReviewFixture} from './helpers/sensitive-payroll-review-fixture.mjs';
const environment=()=>({GCLOUD_PROJECT:'pal-safety-hub-staging',GOOGLE_CLOUD_PROJECT:'pal-safety-hub-staging',FIRESTORE_EMULATOR_HOST:'127.0.0.1:8095',
  METADATA_SERVER_DETECTION:'none',PAL_APPROVED_P6_REVIEW_RUNTIME:'CONTROL_ROOM_ONE_RUN',PAL_P6_REVIEW_CREDENTIAL_MODE:'MEMORY_ONLY_SYNTHETIC'});
class HttpsError extends Error {constructor(code,message){super(message);this.code=code;}}
function fixture(){
  const f=payrollReviewFixture(),app={options:{projectId:'pal-safety-hub-staging'}},native={...f.options.db,projectId:app.options.projectId};let providers=0,wrapped=0;
  const options={env:environment(),bundle:buildPayrollReviewRuntimeSource(),app,getFirestore:a=>{assert.equal(a,app);providers++;return native;},
    onCall:(_,handler)=>handler,HttpsError,serverTimestamp:f.options.serverTimestamp,users:new Map([[f.uid,f.user]]),now:f.options.now,
    readActivationMode:()=> 'enabled',wrapStore:db=>{assert.equal(db,native);wrapped++;return db;}};
  return {f,native,options,counts:()=>({providers,wrapped})};
}
test('pre-SDK contract refuses wrong namespace host overrides credential mode and accessor inputs',()=>{
  const positive=requirePayrollReviewRuntimeQualificationScope(environment());assert.equal(positive.executionReady,false);assert.equal(positive.credentialProvenanceVerified,false);
  for(const mutate of [e=>e.GCLOUD_PROJECT='demo-pal-package6-payroll-flow',e=>e.FIRESTORE_EMULATOR_HOST='firestore.googleapis.com:443',
    e=>e.FIRESTORE_EMULATOR_HOST='localhost:8095',e=>e.PAL_P6_REVIEW_CREDENTIAL_MODE='ADC',e=>e.GOOGLE_APPLICATION_CREDENTIALS='synthetic-forbidden',
    e=>e.https_proxy='synthetic-forbidden',e=>Object.defineProperty(e,'NODE_OPTIONS',{get(){throw Error('must not read value');}}),
    e=>Object.defineProperty(e,'GCLOUD_PROJECT',{get(){throw Error('must not read value');}})]){
    const p=fixture();mutate(p.options.env);assert.throws(()=>preparePayrollReviewRuntimeQualification(p.options),/P6_REVIEW_RUNTIME_QUALIFICATION_DENIED/);
    assert.deepEqual(p.counts(),{providers:0,wrapped:0});
  }
});
test('prepared enabled runtime uses strict source and same-app synthetic Auth with captured actual local service policy',async()=>{
  const p=fixture(),q=preparePayrollReviewRuntimeQualification(p.options);assert.deepEqual(p.counts(),{providers:0,wrapped:0});
  assert.equal((await q.routes.getSensitivePayrollReviewV1(p.f.request())).status,'payroll-review-ready');assert.ok(p.counts().providers>0);assert.ok(p.counts().wrapped>0);
  assert.equal(p.f.audits().filter(row=>row.decision==='allowed').length,1);
  q.replaceSyntheticUser(p.f.uid,{...p.f.user,disabled:true});await assert.rejects(q.routes.getSensitivePayrollReviewV1(p.f.request()),/Protected payroll is unavailable/);
  assert.throws(()=>q.replaceSyntheticUser('other',p.f.user));assert.throws(()=>q.replaceSyntheticUser(p.f.uid,{...p.f.user,email:'real@example.com'}));
});
test('qualification refuses demo-store relabeling source drift and non-synthetic fixture identities',async()=>{
  const p=fixture(),q=preparePayrollReviewRuntimeQualification(p.options);p.native.projectId='demo-pal-package6-payroll-flow';
  await assert.rejects(q.routes.getSensitivePayrollReviewV1(p.f.request()),/Protected payroll is unavailable/);assert.equal(p.counts().wrapped,0);assert.equal(p.f.writes(),0);
  const changed=fixture(),entry=changed.options.bundle.manifest.entry;
  changed.options.bundle={...changed.options.bundle,files:{...changed.options.bundle.files,[entry]:changed.options.bundle.files[entry]+'\n/*drift*/'}};
  assert.throws(()=>preparePayrollReviewRuntimeQualification(changed.options),/P6_REVIEW_RUNTIME_QUALIFICATION_DENIED/);assert.equal(changed.counts().providers,0);
  const real=fixture();real.options.users=new Map([[real.f.uid,{...real.f.user,email:'someone@example.com'}]]);
  assert.throws(()=>preparePayrollReviewRuntimeQualification(real.options),/P6_REVIEW_RUNTIME_QUALIFICATION_DENIED/);assert.equal(real.counts().providers,0);
});
test('native fixture preparation reuses exact payroll schema and bounds seeds plus future audit paths without ownership credit',()=>{
  const fixture=payrollReviewRuntimeQualificationFixture('p6review-'+'a'.repeat(32)),original=payrollReviewFixture();
  assert.equal(fixture.seeds.size,2);assert.equal(fixture.fixedPaths.length,3);assert.equal(fixture.maxAuditPaths,2);assert.equal(fixture.maxPaths,5);
  assert.equal(fixture.cleanupReady,false);assert.equal(fixture.ownershipQualificationReady,false);
  for(const [name,row]of fixture.seeds){assert.equal(row.fixtureOwner,fixture.owner);const {fixtureOwner,...data}=row;assert.deepEqual(data,original.docs.get(name));}
  assert.deepEqual(fixture.request,original.request());assert.throws(()=>payrollReviewRuntimeQualificationFixture('unowned'));
  assert.throws(()=>payrollReviewRuntimeQualificationFixture(fixture.owner+'\n'));
});
