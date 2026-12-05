// Identity-specific regression preparation only. Existing actual source builders
// and fake providers are reused. No native SDK, Cloud Run/IAM or data execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {buildDocumentInitiationSource} from '../tools/package6-document-initiation-source.mjs';
import {qualifyDocumentInitiationNativeProviders} from '../tools/package6-document-initiation-provider-qualifier.mjs';
import {documentNativeFixture} from './helpers/package6-document-native-fixture.mjs';
import {createDocumentServerFixture,loadDocumentHost} from './helpers/package6-document-server-fixture.mjs';

const ACCOUNT='pal-staging-vault-download@pal-safety-hub-staging.iam.gserviceaccount.com';
const DEFAULT_COMPUTE='353920863212-compute@developer.gserviceaccount.com';
const bundle=buildDocumentInitiationSource();
assert.equal(createHash('sha256').update(JSON.stringify(bundle)).digest('hex'),'0f693bde6dd61798b7601f6fc99396de0a94695793ade0282f43c94c294930d7');

function changeIssuerEndpoint(change) {
  const f=documentNativeFixture(bundle),original=f.options.https.onCall;
  let changed=0;
  f.options.https.onCall=(settings,handler)=>{
    const route=original(settings,handler);
    if(settings.timeoutSeconds===60){
      assert.equal(settings.serviceAccount,ACCOUNT);
      change(route.__endpoint);changed++;
    }
    return route;
  };
  return {f,changes:()=>changed};
}

test('issuer-only omitted blank and default Compute metadata cannot pass the exact named-identity qualifier',async()=>{
  for(const change of [e=>delete e.serviceAccountEmail,e=>e.serviceAccountEmail='',e=>e.serviceAccountEmail=undefined,e=>e.serviceAccountEmail=DEFAULT_COMPUTE]){
    const {f,changes}=changeIssuerEndpoint(change);
    await assert.rejects(qualifyDocumentInitiationNativeProviders(f.options),/^Error: P6_DOCUMENT_PROVIDER_PRIMARY_REGISTRATION\|CLOSURE_PASS$/);
    assert.equal(changes(),1);
    assert.deepEqual(f.counts(),{terminated:1,deleted:1,registrations:11,apps:0});
  }
});

test('a different named account in the correct project is not equivalent to the intended issuer identity',async()=>{
  const {f,changes}=changeIssuerEndpoint(e=>e.serviceAccountEmail='another-runtime@pal-safety-hub-staging.iam.gserviceaccount.com');
  await assert.rejects(qualifyDocumentInitiationNativeProviders(f.options),/^Error: P6_DOCUMENT_PROVIDER_PRIMARY_REGISTRATION\|CLOSURE_PASS$/);
  assert.equal(changes(),1);assert.equal(f.counts().apps,0);
});

test('actual issuer factory rejects absent default Compute and foreign identity before registration or provider access',()=>{
  for(const identity of [undefined,DEFAULT_COMPUTE,'pal-staging-vault-download@production.iam.gserviceaccount.com']){
    const f=createDocumentServerFixture();f.options.serviceAccount=identity;
    assert.throws(()=>loadDocumentHost(bundle)(f.options),/P6_DOCUMENT_HOST_PORTS_DENIED/);
    assert.equal(f.registered.length,0);assert.equal(f.calls.length,0);
  }
});

test('named registration preserves certification upload initiation and performs no download scanner or Auth action',async()=>{
  const f=createDocumentServerFixture(),sessions=[];f.options.serviceAccount=ACCOUNT;
  f.storage.bucket=name=>({name,file:path=>({async createResumableUpload(spec){
    sessions.push({name,path,spec});return ['https://upload.example.invalid/synthetic-cert-session'];
  }})});
  const routes=loadDocumentHost(bundle)(f.options);
  const issuer=f.registered.filter(row=>row.config.timeoutSeconds===60);
  assert.equal(issuer.length,1);
  assert.deepEqual(issuer[0].config,{region:'us-central1',cors:true,timeoutSeconds:60,memory:'256MiB',maxInstances:20,serviceAccount:ACCOUNT});
  assert.equal(f.registered.length,11);assert.equal(f.calls.length,0);
  f.enable();
  const result=await routes.createPublicIntakeUploadV2({data:{...f.request.data,folder:'certUploads',name:'synthetic-certificate.pdf',type:'OSHA 30 / OSHA 10',contentType:'application/pdf',size:16}});
  assert.equal(result.authorizationId,'grant-source-01');assert.equal(sessions.length,1);
  assert.equal(sessions[0].name,f.options.expectedBucket);
  assert.match(sessions[0].path,/^quarantine\/newHireIntakes\/intake-1\/certUploads\/grant-source-01\.pdf$/);
  assert.deepEqual(sessions[0].spec.preconditionOpts,{ifGenerationMatch:0});
  assert.equal(sessions[0].spec.metadata.metadata.palSecurityStatus,'quarantine');
  assert.equal(f.calls.some(row=>row[0]==='auth'||row[0]==='sdk'||row[0]==='https'),false);
  assert.equal(f.rows.get('publicIntakeUploadAuthorizations/grant-source-01').folder,'certUploads');
  assert.deepEqual(f.mutations.map(({kind,path})=>({kind,path})),[
    {kind:'create',path:'publicIntakeUploadAuthorizations/grant-source-01'},
    {kind:'update',path:'newHireIntakes/intake-1'}
  ]);
  assert.equal(f.rows.get('sensitiveIntakeVaults/intake-1').payrollIdFiles.length,0);
  assert.equal(bundle.manifest.executionReady,false);
});
