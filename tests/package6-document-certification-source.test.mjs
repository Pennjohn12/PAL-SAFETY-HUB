// Actual generated successor and policies, fake external ports only. No SDK,
// filesystem fixture writes, URL access, native account or browser acceptance.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {buildDocumentCertificationSource} from '../tools/package6-document-certification-source.mjs';
import {buildDocumentDownloadLockSource} from '../tools/package6-document-download-lock-source.mjs';
import {createDocumentServerFixture,loadDocumentHost} from './helpers/package6-document-server-fixture.mjs';
const bundle=buildDocumentCertificationSource(),route='requestIntakeCertificationDownloadV1';
const sha=value=>createHash('sha256').update(value).digest('hex');
function fixture(){
  let afterMetadata=()=>{},afterSign=()=>{},afterAudit=()=>{},beforeAuditRead=()=>{},signResponse,txResult=value=>value,offset=0;
  const f=createDocumentServerFixture({writeObserver:{before:()=>{},after(_receipt,changes){afterAudit(changes);}}});
  const path='quarantine/newHireIntakes/'+f.intakeId+'/certUploads/model-certificate.pdf';
  const identity={path,generation:'101',size:9,contentType:'application/pdf',sha256:sha('%PDF-test')};
  const record={path,name:'model-certificate.pdf',malwareScanStatus:'clean',objectIdentity:{...identity}};
  const intakePath='newHireIntakes/'+f.intakeId,profilePath='users/'+f.identity.uid;
  f.rows.set(intakePath,{...f.rows.get(intakePath),certFiles:[record]});
  f.rows.set(profilePath,{...f.identity.profile,role:'office',accessLevel:'office',sensitiveVaultAccess:false});
  let user={...f.identity.user},metadata={generation:identity.generation,size:String(identity.size),contentType:identity.contentType,metadata:{palSha256:identity.sha256}};
  const reads=[],signs=[],transactions=[];
  f.authApi.getUser=async uid=>{assert.equal(uid,f.identity.uid);return user;};
  f.storage.bucket=name=>({name,file:objectPath=>({
    async getMetadata(){reads.push(objectPath);await afterMetadata();return [metadata];},
    async getSignedUrl(spec){signs.push({name,path:objectPath,spec});await afterSign();return signResponse??['https://signed.example.invalid/certification'];}
  })});
  const transact=f.db.runTransaction;
  f.db.runTransaction=async(callback,options)=>{
    transactions.push(options);return txResult(await transact(async tx=>callback({...tx,get:async ref=>{
      if(ref.path===intakePath)await beforeAuditRead();return tx.get(ref);
    }})));
  };
  f.options.now=()=>Date.now()+offset;
  f.routes=loadDocumentHost(bundle)(f.options);f.enable();
  const auth=structuredClone(f.identity.auth);delete auth.token.firebase; // Ordinary certificates do not add a payroll MFA gate.
  const request={auth,data:{intakeId:f.intakeId,path,purpose:'Review the synthetic training certificate'}};
  return {...f,path,objectIdentity:identity,record,intakePath,profilePath,reads,signs,transactions,request,advanceTime:value=>offset=value,
    run:()=>f.routes[route](request),afterMetadata:fn=>afterMetadata=fn,afterSign:fn=>afterSign=fn,
    afterAudit:fn=>afterAudit=fn,beforeAuditRead:fn=>beforeAuditRead=fn,txResult:fn=>txResult=fn,
    setSignResponse:value=>signResponse=value,setUser:value=>user=value,getUser:()=>user,
    setMetadata:patch=>metadata={...metadata,...patch},
    setProfile:patch=>f.rows.set(profilePath,{...f.rows.get(profilePath),...patch}),
    setRecords:value=>f.rows.set(intakePath,{...f.rows.get(intakePath),certFiles:value})};
}
const denied=promise=>assert.rejects(promise,error=>['permission-denied','unavailable','failed-precondition'].includes(error.code)&&
  !/PRIVATE|https:\/\/|signed.example|synthetic-capability/.test(error.message));

test('source adds only the certification route and closure, preserving all current security sources and frozen entries',async()=>{
  const prior=buildDocumentDownloadLockSource();assert.equal(sha(JSON.stringify(prior)),bundle.manifest.priorBundleSha256);
  for(const [name,source]of Object.entries(prior.files))if(name!==prior.manifest.entry)assert.equal(bundle.files[name],source,name);
  assert.deepEqual(bundle.manifest.routes,[...prior.manifest.routes,route]);assert.equal(bundle.manifest.routes.length,14);
  assert.equal(bundle.manifest.files.length,47);assert.equal(bundle.manifest.executionReady,false);assert.equal(bundle.manifest.nativeQualified,false);
  assert.equal(bundle.manifest.certification.requiresSensitiveVaultGrant,false);assert.equal(bundle.manifest.certification.requiresNewMfaPolicy,false);
  assert.equal(sha(fs.readFileSync(new URL('../functions-public-intake/index.js',import.meta.url))),bundle.manifest.certification.sourceSha256);
  for(const row of bundle.manifest.files){assert.equal(sha(bundle.files[row.path]),row.sha256);assert.equal(Buffer.byteLength(bundle.files[row.path]),row.bytes);}
  assert.throws(()=>buildDocumentCertificationSource(()=>({...prior,extra:true})),/SOURCE_DENIED/);
  assert.throws(()=>buildDocumentCertificationSource(undefined,()=>Buffer.from('wrong source')),/SOURCE_DENIED/);
  const f=createDocumentServerFixture(),routes=loadDocumentHost(bundle)(f.options);let inspected=0;
  await denied(routes[route]({get auth(){inspected++;throw Error('PRIVATE');}}));assert.equal(inspected,0);assert.equal(f.calls.length,0);
});

test('ordinary current Office account opens only its clean certification generation with two acknowledged audit writes',async()=>{
  const f=fixture(),reply=await f.run();assert.deepEqual(Object.keys(reply).sort(),['expiresAt','status','url']);
  assert.equal(reply.status,'authorized');assert.equal(reply.url,'https://signed.example.invalid/certification');assert.ok(Date.parse(reply.expiresAt)>Date.now());
  assert.equal(f.reads.length,1);assert.equal(f.signs.length,1);assert.deepEqual(f.signs[0].spec.queryParams,{generation:'101'});
  assert.equal(f.signs[0].path,f.path);assert.equal(f.signs[0].name,f.options.expectedBucket);
  assert.deepEqual(f.transactions,[{maxAttempts:1}]);assert.equal(f.mutations.length,2);
  assert.ok(f.mutations[0].path.startsWith('sensitiveVaultAuditEvents/'));assert.equal(f.mutations[0].value.reason,'verified-clean-certification');
  assert.equal(f.mutations[1].path,'sensitiveVaultAuditState/head');assert.equal(f.rows.has('sensitiveDownloadApprovals/grant-source-01'),false);
  assert.deepEqual(f.rows.get('sensitiveIntakeVaults/'+f.intakeId),{payrollIdFiles:[],syntheticPrivateMarker:true});
  await denied(f.routes.getSensitiveIntakeVaultV1({auth:f.identity.auth,data:{intakeId:f.intakeId,purpose:f.request.data.purpose}}));
  assert.equal(f.mutations.length,2);
});

test('certification route cannot open a payroll path, another intake or an ambiguous duplicate certificate',async()=>{
  for(const kind of ['payroll','other-intake','duplicate']){
    const f=fixture();if(kind==='duplicate')f.setRecords([f.record,{...f.record}]);
    else{const next=kind==='payroll'?f.path.replace('/certUploads/','/payrollIdUploads/'):f.path.replace('/intake-1/','/intake-2/');
      f.request.data.path=next;f.setRecords([{...f.record,path:next,objectIdentity:{...f.objectIdentity,path:next}}]);}
    await denied(f.run());assert.equal(f.reads.length,0);assert.equal(f.signs.length,0);assert.equal(f.mutations.length,0);
  }
});

test('current scan or exact identity change denies a certificate before signing',async()=>{
  for(const kind of ['pending','false-positive','generation','content']){
    const f=fixture();if(kind==='pending')f.setRecords([{...f.record,malwareScanStatus:'pending'}]);
    if(kind==='false-positive')f.setRecords([{...f.record,falsePositiveReviewRequired:true,falsePositiveApproved:false}]);
    if(kind==='generation')f.setMetadata({generation:'102'});if(kind==='content')f.setMetadata({metadata:{palSha256:'a'.repeat(64)}});
    await denied(f.run());assert.equal(f.signs.length,0);assert.equal(f.mutations.length,0);
  }
});

test('current Auth revocation, Office role withdrawal and operation lock deny before signing after metadata await',async()=>{
  for(const kind of ['revoked','role','lock','expired']){
    const f=fixture();f.afterMetadata(()=>{
      if(kind==='revoked')f.setUser({...f.getUser(),tokensValidAfterTime:new Date(Date.now()+3000).toISOString()});
      if(kind==='role')f.setProfile({role:'employee',accessLevel:'employee'});
      if(kind==='lock')f.setProfile({factorOperationLock:'pending-operation'});
      if(kind==='expired')f.advanceTime(1200000);
    });
    await denied(f.run());assert.equal(f.signs.length,0);assert.equal(f.mutations.length,0);
  }
});

test('withdrawal or changed certification during signing withholds URL and creates no allowed audit',async()=>{
  for(const kind of ['disabled','scan','removed']){
    const f=fixture();f.afterSign(()=>{
      if(kind==='disabled')f.setUser({...f.getUser(),disabled:true});
      if(kind==='scan')f.setRecords([{...f.record,malwareScanStatus:'infected'}]);
      if(kind==='removed')f.setRecords([]);
    });
    await denied(f.run());assert.equal(f.signs.length,1);assert.equal(f.mutations.length,0);
  }
});

test('audit transaction checks the certification before writing and denies changed state without retry',async()=>{
  const f=fixture();f.beforeAuditRead(()=>f.setRecords([{...f.record,malwareScanStatus:'manual-review'}]));
  await denied(f.run());assert.equal(f.signs.length,1);assert.equal(f.transactions.length,1);assert.equal(f.mutations.length,0);
});

test('committed audit with lost acknowledgement, wrong return or late lock never fabricates delivery or retries',async()=>{
  for(const kind of ['lost-ack','wrong-return','late-lock','late-account','expired-url']){
    const f=fixture();if(kind==='wrong-return')f.txResult(()=>undefined);
    f.afterAudit(()=>{
      if(kind==='lost-ack')throw Error('PRIVATE signed URL or audit provider contents');
      if(kind==='late-lock')f.setRecords([{...f.record,malwareScanStatus:'manual-review'}]);
      if(kind==='late-account')f.setProfile({disabled:true});
      if(kind==='expired-url')f.advanceTime(300001);
    });
    await denied(f.run());assert.equal(f.signs.length,1);assert.equal(f.transactions.length,1);assert.equal(f.mutations.length,2);
  }
});

test('mutable incoming identity/path cannot redirect a suspended certificate operation',async()=>{
  const f=fixture();f.afterMetadata(()=>{f.request.auth.uid='other-user';f.request.auth.token.email='other@example.invalid';
    f.request.data.path=f.path.replace('/certUploads/','/payrollIdUploads/');f.request.data.intakeId='intake-2';});
  const result=await f.run();assert.equal(result.status,'authorized');assert.equal(f.signs[0].path,f.path);
  assert.equal(f.mutations[0].value.intakeId,f.intakeId);assert.equal(f.mutations[0].value.actorUid,f.identity.uid);
});

test('invalid signing response and provider exception are sanitized and never count as certification access',async()=>{
  for(const kind of ['missing','provider']){
    const f=fixture();if(kind==='missing')f.setSignResponse([]);else f.afterMetadata(()=>{throw Error('PRIVATE provider credentials');});
    await denied(f.run());assert.equal(f.mutations.length,0);assert.equal(f.transactions.length,0);
  }
});
