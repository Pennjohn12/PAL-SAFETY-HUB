import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {inspectUploadMutationSeams,checkUploadFlowObjectMutation} from '../tools/package6-upload-flow-runtime-mutation-contract.mjs';
import {uploadMutationFixture as fixture} from './helpers/package6-upload-mutation-fixture.mjs';
import {createUploadFlowRewriteWitness} from '../tools/package6-upload-flow-runtime-rewrite-witness.mjs';
import {checkUploadFlowCopyReadback} from '../tools/package6-upload-flow-runtime-object-readback.mjs';
const require=createRequire(import.meta.url),{initialScanMetadata}=require('../functions-public-intake/initial-scan-policy.js');
test('retained exact source supports distinct creation metadata and patch seams but no receipt from save',()=>{
  const contract=inspectUploadMutationSeams();assert.equal(Object.keys(contract.pins).length,3);
  assert.equal(contract.saveResolutionHasCreationReceipt,false);assert.equal(contract.metadataBypassesInstanceFileRequestOverride,true);
  assert.equal(contract.simpleUploadUsesMultipartAndAuthenticationCallback,true);assert.equal(contract.executionReady,false);
  assert.throws(()=>{contract.pins['file.js'].sha256='b'.repeat(64);});
  const root='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+storage@8.4.0/node_modules/@google-cloud/storage/build/cjs/src/';
  assert.throws(()=>inspectUploadMutationSeams(name=>Buffer.concat([fs.readFileSync(root+name),Buffer.from('\n')])));
});
test('projected conditional creation then same-generation metadata patch remains non-authoritative',()=>{
  const f=fixture(),created=checkUploadFlowObjectMutation(f.plan,f.create),patched=checkUploadFlowObjectMutation(f.plan,f.patch);
  assert.equal(created.conditionalCreateObserved,true);assert.equal(patched.previousMetageneration,created.metageneration);
  for(const result of [created,patched]){assert.equal(result.ownershipCredit,false);assert.equal(result.cleanupReady,false);assert.equal(result.executionReady,false);}
  assert.equal(patched.conditionalMetadataObserved,false);
});
test('create requires exact object no-overwrite metadata size type and numeric version strings',()=>{
  for(const mutate of [r=>delete r.request.qs.ifGenerationMatch,r=>r.request.qs.ifGenerationMatch=1,r=>r.before={},
    r=>r.request.uri=r.request.uri.replace('https:','http:'),r=>r.response.name+='other',r=>r.response.bucket='other',
    r=>r.response.size='10',r=>r.response.generation='0123',r=>r.response.generation='9007199254740993',
    r=>r.response.metageneration='0',r=>r.response.metadata.palSecurityStatus='clean',r=>r.request.metadata.metadata.palUploadAuthorization='other']){
    const f=fixture();mutate(f.create);assert.throws(()=>checkUploadFlowObjectMutation(f.plan,f.create));
  }
});
test('metadata update binds previous version exact request body and final same-generation resource',()=>{
  for(const mutate of [r=>r.request.method='DELETE',r=>r.request.uri+='other',r=>r.request.qs.generation=124,
    r=>r.request.qs.ifMetagenerationMatch=1,r=>r.response.generation='124',r=>r.response.metageneration='1',
    r=>r.before.metageneration='3',r=>r.response.metadata.palSha256='a'.repeat(64),r=>r.request.json.cacheControl='public',
    r=>r.response.cacheControl='public',r=>r.response.metadata.extra='unknown']){
    const f=fixture();mutate(f.patch);assert.throws(()=>checkUploadFlowObjectMutation(f.plan,f.patch));
  }
});
test('missing result wrong operation getters prototypes and fake ownership fields cannot fabricate success',()=>{
  for(const mutate of [r=>r.response=undefined,r=>r.kind='save-resolved',r=>r.response.ownershipCredit=true,
    r=>r.response=Object.assign(Object.create({generation:'123'}),r.response),r=>r.response.generation+='\n']){
    const f=fixture();mutate(f.create);assert.throws(()=>checkUploadFlowObjectMutation(f.plan,f.create));
  }
  const f=fixture();let touched=0;Object.defineProperty(f.patch.response,'generation',{enumerable:true,get(){touched++;return '123';}});
  assert.throws(()=>checkUploadFlowObjectMutation(f.plan,f.patch));assert.equal(touched,0);
});

test('creation patch rewrite and independent readback compose with actual policies without granting ownership',()=>{
  const f=fixture(),created=checkUploadFlowObjectMutation(f.plan,f.create),patched=checkUploadFlowObjectMutation(f.plan,f.patch);
  assert.equal(created.sourceGeneration,patched.sourceGeneration);
  const original=f.plan.objects[0],destination=f.plan.objects[1],identity={...original,generation:patched.sourceGeneration,
    metageneration:patched.metageneration,size:9,contentType:'application/pdf',sha256:f.plan.expectedBytes.sha256};
  const metadata=initialScanMetadata({authorizationId:f.plan.request.authorizationId,intakeId:f.plan.request.intakeId,
    folder:'payrollIdUploads',name:'synthetic.pdf',originalIdentity:{path:identity.path,generation:identity.generation,
      size:identity.size,contentType:identity.contentType,sha256:identity.sha256}});
  const options={method:'POST',uri:`/o/${encodeURIComponent(identity.path)}/rewriteTo/b/${destination.bucket}/o/${encodeURIComponent(destination.path)}`,
    qs:{sourceGeneration:Number(identity.generation),ifGenerationMatch:0},json:{contentType:'application/pdf',cacheControl:f.patch.response.cacheControl,metadata:{...metadata}},headers:{}};
  const raw={kind:'storage#rewriteResponse',done:true,objectSize:'9',totalBytesRewritten:'9',resource:{bucket:destination.bucket,
    name:destination.path,generation:'456',metageneration:'1',size:'9',contentType:'application/pdf'}};
  const events=[];let calls=0;
  const witness=createUploadFlowRewriteWitness({plan:f.plan,source:identity,journal:line=>{events.push(JSON.parse(line).kind);return true;},
    request:(_request,callback)=>{calls++;assert.deepEqual(events,['PLANNED_REWRITE']);callback(null,raw);}});
  witness.begin();witness.invoke(options,(error,response)=>{assert.equal(error,null);assert.equal(response,raw);});
  const receipt=witness.take(),bytes=Buffer.from(f.plan.expectedBytes.utf8);
  const observation={receipt,source:{...original,generation:identity.generation,metageneration:identity.metageneration,size:9,
    contentType:'application/pdf',cacheControl:f.patch.response.cacheControl,metadata:{...f.patch.response.metadata}},
    destination:{...destination,generation:'456',metageneration:'1',size:9,contentType:'application/pdf',cacheControl:f.patch.response.cacheControl,
      metadata:{...metadata}},sourceBytes:bytes,destinationBytes:Buffer.from(bytes)};
  const result=checkUploadFlowCopyReadback(f.plan,observation);assert.equal(result.contentAndVersionsMatch,true);
  assert.equal(result.ownershipCredit,false);assert.equal(result.cleanupReady,false);assert.equal(calls,1);
  assert.deepEqual(events,['PLANNED_REWRITE','OBSERVED_REWRITE_RESPONSE']);
  observation.source.metageneration='1';assert.throws(()=>checkUploadFlowCopyReadback(f.plan,observation));
});
