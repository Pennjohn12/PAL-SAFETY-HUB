import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as crypto from 'node:crypto';
import {buildDocumentServerSource,DOCUMENT_HOST_PINS} from '../tools/package6-document-server-source.mjs';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {loadDocumentHost,createDocumentServerFixture} from './helpers/package6-document-server-fixture.mjs';
const bundle=buildDocumentServerSource();
const factory=loadDocumentHost,fixture=createDocumentServerFixture;
test('complete current ten-route closure excludes configured backend/SDKs and rejects changed source pins',()=>{
  assert.equal(bundle.manifest.files.length,43);assert.equal(bundle.manifest.routes.length,10);assert.equal(bundle.manifest.executionReady,false);
  assert.equal(Object.hasOwn(bundle.files,'functions-public-intake/index.js'),false);
  for(const row of bundle.manifest.files)assert.equal(row.sha256,crypto.createHash('sha256').update(bundle.files[row.path]).digest('hex'));
  assert.throws(()=>buildDocumentServerSource(name=>name==='initial-scan-server-candidate.js'?Buffer.from('changed'):fs.readFileSync(new URL('../functions-public-intake/'+name,import.meta.url))),/P6_DOCUMENT_SOURCE_DENIED/);
  assert.equal(Object.keys(DOCUMENT_HOST_PINS).length,7);
});
test('registration uses exact existing resource policies; every disabled route denies before body/provider access',async()=>{
  const f=fixture(),routes=factory()(f.options);assert.deepEqual(Object.keys(routes),bundle.manifest.routes);assert.equal(f.calls.length,0);assert.equal(f.registered.length,10);
  assert.equal(f.registered.filter(x=>x.kind==='http').length,1);assert.equal(f.registered.at(-1).config.invoker,'private');
  for(const registration of f.registered){assert.equal(registration.config.serviceAccount,f.options.serviceAccount);assert.equal(registration.config.region,'us-central1');}
  const request={method:'POST',get data(){throw Error('PRIVATE_BODY');},get body(){throw Error('PRIVATE_BODY');}};
  for(const [name,route]of Object.entries(routes)){
    if(name==='recordInitialScanResultV1'){const replies=[];await route(request,{status:code=>({json:body=>replies.push({code,body})})});assert.equal(replies[0].code,403);}
    else await assert.rejects(route(request),{code:'failed-precondition'});
  }
  assert.equal(f.calls.length,0);
});
test('wrong construction project/buckets/service account and accessor/extra ports deny before registration',()=>{
  for(const change of [f=>f.options.app.options.projectId='production',f=>f.options.expectedScanBucket=f.options.expectedBucket,f=>f.options.app.options.storageBucket='other-bucket',f=>f.options.serviceAccount='synthetic@production.iam.gserviceaccount.com',f=>f.options.extra=true,
    f=>Object.defineProperty(f.options,'getAuth',{get(){throw Error('MUST_NOT_INSPECT');}})]){
    const f=fixture();change(f);assert.throws(()=>factory()(f.options));assert.equal(f.calls.length,0);assert.equal(f.registered.length,0);
  }
});
test('registered public read and private writer share exact app/store and minimized results without private readback',async()=>{
  const f=fixture(),routes=factory()(f.options);f.enable();const read=await routes.getPublicIntakeV2(f.request);
  assert.equal(read.intake.payrollIdUploadCount,2);assert.equal(Object.hasOwn(read.intake,'payrollIdFiles'),false);assert.equal(f.calls.some(x=>x[0]==='auth'||x[0]==='storage'),false);
  const response=await routes.updatePublicIntakeV2({data:{...f.request.data,action:'w4',payload:{completed:true,ssn:'000-00-0000'}}});
  assert.equal(response.intake.w4Completed,true);assert.equal(JSON.stringify(response).includes('000-00-0000'),false);
  assert.equal(f.rows.get('sensitiveIntakeVaults/intake-1').w4Form.ssn,'000-00-0000');
  assert.equal(f.calls.some(x=>x[0]==='read'&&x[1]==='sensitiveIntakeVaults/intake-1'),false);
});
test('registered vault read uses real source MFA policy and audited store; mismatched native Auth object denies',async()=>{
  const f=fixture(),routes=factory()(f.options);f.enable();const request={auth:f.identity.auth,data:{intakeId:'intake-1',purpose:'Synthetic payroll verification'}};
  assert.equal((await routes.getSensitiveIntakeVaultV1(request)).vault.syntheticPrivateMarker,true);
  assert.equal([...f.rows.keys()].filter(x=>x.startsWith('sensitiveVaultAuditEvents/')).length,1);
  const g=fixture(),other=factory()(g.options);g.enable();g.authApi.app={};
  await assert.rejects(other.getSensitiveIntakeVaultV1({auth:g.identity.auth,data:request.data}),{code:'permission-denied'});
  assert.equal(g.calls.some(x=>x[0]==='read'&&x[1]==='sensitiveIntakeVaults/intake-1'),false);
});
test('wrong native store and activation loss during actual transaction read deny without mutation or success',async()=>{
  const f=fixture(),routes=factory()(f.options);f.enable();f.db.projectId='production';await assert.rejects(routes.getPublicIntakeV2(f.request),{code:'failed-precondition'});assert.equal(f.calls.some(x=>x[0]==='read'),false);
  const g=fixture(),writer=factory()(g.options);g.enable();g.afterRead(()=>g.disable());
  await assert.rejects(writer.updatePublicIntakeV2({data:{...g.request.data,action:'basic',payload:{name:'Changed'}}}),{code:'failed-precondition'});
  assert.equal(g.mutations.length,0);assert.equal(g.rows.get('newHireIntakes/intake-1').name,'Synthetic');
});

test('successor initiation closure preserves accepted predecessor and binds eleventh disabled route before body/providers',async()=>{
  const next=buildDocumentInitiationSource(),f=fixture(),routes=factory(next)(f.options);
  assert.equal(next.manifest.files.length,44);assert.equal(next.manifest.routes.length,11);assert.equal(next.manifest.executionReady,false);
  assert.equal(crypto.createHash('sha256').update(JSON.stringify(buildDocumentServerSource())).digest('hex'),next.manifest.priorNativeBundleSha256);
  assert.equal(Object.hasOwn(next.files,bundle.manifest.entry),false);assert.equal(f.calls.length,0);
  const registration=f.registered.find(r=>r.config.timeoutSeconds===60);assert.equal(registration.config.memory,'256MiB');assert.equal(registration.config.maxInstances,20);
  let inspected=0;await assert.rejects(routes.createPublicIntakeUploadV2({get data(){inspected++;throw Error('PRIVATE');}}),{code:'failed-precondition'});
  assert.equal(inspected,0);assert.equal(f.calls.length,0);
});

test('same-app initiation reads protected quota then signs only quarantine and returns minimized existing grant contract',async()=>{
  const f=fixture(),signs=[];f.storage.bucket=name=>({name,file:path=>({async createResumableUpload(spec){signs.push({path,spec});return ['https://upload.example.invalid/synthetic'];}})});
  const routes=factory(buildDocumentInitiationSource())(f.options);f.enable();
  const request={data:{...f.request.data,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:16}};
  const result=await routes.createPublicIntakeUploadV2(request);assert.equal(result.authorizationId,'grant-source-01');assert.equal(signs.length,1);
  assert.match(signs[0].path,/^quarantine\//);assert.equal(signs[0].spec.metadata.metadata.palSecurityStatus,'quarantine');
  assert.equal(Object.hasOwn(result,'vault'),false);assert.equal(Object.hasOwn(result,'payrollIdFiles'),false);assert.equal(Object.hasOwn(f.rows.get('newHireIntakes/intake-1'),'payrollIdFiles'),false);
  assert.ok(f.calls.some(c=>c[0]==='read'&&c[1]==='sensitiveIntakeVaults/intake-1'));
  assert.equal(f.rows.get('publicIntakeUploadAuthorizations/grant-source-01').state,'issued');
});

test('same-app initiation denies private quota, wrong native Storage app and post-sign authority loss without success',async()=>{
  for(const kind of ['quota','storage','revoke']){
    const f=fixture();let signs=0;f.storage.bucket=name=>({name,file:()=>({async createResumableUpload(){signs++;if(kind==='revoke')f.rows.get('newHireIntakes/intake-1').publicAccess.revokedAt=true;return ['https://upload.example.invalid/synthetic'];}})});
    if(kind==='quota')f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles=Array.from({length:12},()=>({size:1}));
    if(kind==='storage')f.storage.app={};const routes=factory(buildDocumentInitiationSource())(f.options);f.enable();
    await assert.rejects(routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:16}}));
    assert.equal(signs,kind==='revoke'?1:0);if(kind==='quota')assert.equal(f.mutations.length,0);
  }
});
