import test from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import {buildUploadInitiationSource} from '../tools/package6-upload-initiation-source.mjs';
const built=buildUploadInitiationSource(),module={exports:{}};
new Function('require','module','exports',built.source)(name=>{assert.equal(name,'node:crypto');return crypto;},module,module.exports);
function fixture(){
  let now=1800000000000,mode='enabled',hook,sign;
  const rows=new Map(),reads=[],writes=[],signs=[];
  class Timestamp{constructor(ms){this.ms=ms;}toMillis(){return this.ms;}toDate(){return new Date(this.ms);}static fromMillis(ms){return new Timestamp(ms);}}
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const token='synthetic-capability',intake={name:'Synthetic',publicAccess:{tokenHash:crypto.createHash('sha256').update(token).digest('hex'),expiresAt:new Timestamp(now+3600000)}};
  const privateRow={payrollIdFiles:[]};Object.defineProperty(privateRow,'w4Form',{get(){throw Error('PRIVATE_FIELD_READ');}});
  rows.set('newHireIntakes/intake-a',intake);rows.set('sensitiveIntakeVaults/intake-a',privateRow);
  const ref=path=>({path,id:path.split('/').at(-1)});
  const options={db:{collection:name=>({doc:id=>ref(name+'/'+(id??'grant-0001'))}),runTransaction:async callback=>{
    const pending=[];let writing=false;
    const result=await callback({get:async r=>{assert.equal(writing,false);reads.push(r.path);hook?.(r.path);return {exists:rows.has(r.path),data:()=>rows.get(r.path)};},
      create:(r,value)=>{writing=true;assert.equal(rows.has(r.path),false);pending.push({path:r.path,value});},
      update:(r,value)=>{writing=true;pending.push({path:r.path,value,merge:true});}});
    for(const item of pending){if(item.merge)Object.assign(rows.get(item.path),item.value);else rows.set(item.path,item.value);writes.push(item);}return result;
  }},bucket:{name:'synthetic-source-bucket',file:path=>({createResumableUpload:async spec=>{signs.push({path,spec});return sign?sign():['https://upload.example.invalid/synthetic-session'];}})},
    FieldValue:{serverTimestamp:()=>new Timestamp(now)},Timestamp,HttpsError,readProjectId:()=> 'pal-safety-hub-staging',readActivationMode:()=>mode,now:()=>now,expectedBucket:'synthetic-source-bucket'};
  const api=module.exports.createUploadInitiationCandidate(options),request={data:{intakeId:'intake-a',token,folder:'payrollIdUploads',name:'synthetic.pdf',type:'Social Security Card',contentType:'application/pdf',size:16}};
  return {options,api,request,rows,reads,writes,signs,intake,privateRow,token,disable:()=>mode='disabled',advance:ms=>now+=ms,hook:fn=>hook=fn,sign:fn=>sign=fn};
}
test('issuer preserves existing limits and creates only a quarantined authorization with protected quota reads',async()=>{
  const f=fixture(),result=await f.api.createPublicIntakeUploadV2(f.request);
  assert.equal(result.authorizationId,'grant-0001');assert.equal(f.signs.length,1);assert.match(f.signs[0].path,/^quarantine\/newHireIntakes\/intake-a\/payrollIdUploads\//);
  assert.equal(f.signs[0].spec.metadata.cacheControl,'private, no-store, max-age=0');
  assert.deepEqual(f.signs[0].spec.preconditionOpts,{ifGenerationMatch:0});
  const grant=f.rows.get('publicIntakeUploadAuthorizations/grant-0001');assert.equal(grant.securityStatus,'quarantine');assert.equal(grant.state,'issued');assert.equal(grant.usedAt,null);
  assert.notEqual(grant.grantTokenHash,result.grantToken);assert.equal(grant.grantTokenHash,crypto.createHash('sha256').update(result.grantToken).digest('hex'));
  assert.equal(Object.hasOwn(result,'payrollIdFiles'),false);assert.equal(Object.hasOwn(f.intake,'payrollIdFiles'),false);assert.ok(f.reads.includes('sensitiveIntakeVaults/intake-a'));
  assert.equal(f.intake.publicUploadRate.count,1);assert.equal(grant.expiresAt.toMillis()-grant.issuedAt.toMillis(),900000);
  assert.equal(built.manifest.executionReady,false);assert.equal(built.manifest.resourcePolicy.timeoutSeconds,60);
});
test('grant allocation collision preserves the existing row and cannot start a resumable session',async()=>{
  const f=fixture(),path='publicIntakeUploadAuthorizations/grant-0001',existing=Object.freeze({unrelatedSyntheticOwner:true,state:'issued'});
  f.rows.set(path,existing);
  await assert.rejects(f.api.createPublicIntakeUploadV2(f.request),e=>e.code==='unavailable'&&e.message.includes('unconfirmed'));
  assert.equal(f.rows.get(path),existing);assert.equal(f.writes.length,0);assert.equal(f.signs.length,0);
  assert.equal(f.intake.publicUploadRate,undefined);
});
test('private payroll count and bytes enforce packet quota even when ordinary payroll rows are absent',async()=>{
  for(const data of [Array.from({length:12},()=>({size:1})),Array.from({length:4},()=>({size:25*1024*1024}))]){
    const f=fixture();f.privateRow.payrollIdFiles=data;await assert.rejects(f.api.createPublicIntakeUploadV2(f.request),{code:'resource-exhausted'});assert.equal(f.writes.length,0);assert.equal(f.signs.length,0);
  }
  const f=fixture();f.privateRow.payrollIdFiles=[{size:'not-a-size'}];await assert.rejects(f.api.createPublicIntakeUploadV2(f.request),{code:'failed-precondition'});assert.equal(f.writes.length,0);
});
test('legacy rows are conservatively counted without migration and hourly grant limit stays effective',async()=>{
  const f=fixture();f.intake.payrollIdFiles=Array.from({length:11},()=>({size:1}));f.privateRow.payrollIdFiles=[{size:1}];
  await assert.rejects(f.api.createPublicIntakeUploadV2(f.request),{code:'resource-exhausted'});assert.equal(f.writes.length,0);
  const g=fixture();g.intake.publicUploadRate={windowStart:g.intake.publicAccess.expiresAt.constructor.fromMillis(1800000000000),count:12};
  await assert.rejects(g.api.createPublicIntakeUploadV2(g.request),{code:'resource-exhausted'});assert.equal(g.signs.length,0);
});
test('disabled or wrong project bucket binding deny before reading request body',async()=>{
  for(const mutate of [f=>f.disable(),f=>f.options.readProjectId=()=> 'production',f=>f.options.bucket.name='other-bucket']){
    const f=fixture();mutate(f);const api=module.exports.createUploadInitiationCandidate(f.options);let reads=0;await assert.rejects(api.createPublicIntakeUploadV2({get data(){reads++;throw Error('PRIVATE');}}),{code:'failed-precondition'});
    assert.equal(reads,0);assert.equal(f.reads.length,0);assert.equal(f.writes.length,0);assert.equal(f.signs.length,0);
  }
});
test('invalid capability denies before private quota reads and revocation after an await commits no grant',async()=>{
  const f=fixture();f.request.data.token='wrong';await assert.rejects(f.api.createPublicIntakeUploadV2(f.request),{code:'permission-denied'});
  assert.deepEqual(f.reads,['newHireIntakes/intake-a']);assert.equal(f.writes.length,0);
  const g=fixture();g.hook(path=>{if(path.startsWith('sensitiveIntakeVaults/'))g.intake.publicAccess.revokedAt=true;});
  await assert.rejects(g.api.createPublicIntakeUploadV2(g.request),{code:'permission-denied'});assert.equal(g.writes.length,0);assert.equal(g.signs.length,0);
});
test('post-sign revocation expiry bypass or activation loss never returns an upload success or automatically retries',async()=>{
  for(const mutate of [f=>f.intake.publicAccess.revokedAt=true,f=>f.advance(900001),f=>f.intake.existingEmployeePayrollDocsOnFile=true,f=>f.disable(),
    f=>f.rows.get('publicIntakeUploadAuthorizations/grant-0001').size++,f=>f.rows.get('publicIntakeUploadAuthorizations/grant-0001').version=3]){
    const f=fixture();f.sign(()=>{mutate(f);return ['https://upload.example.invalid/already-created'];});
    await assert.rejects(f.api.createPublicIntakeUploadV2(f.request));assert.equal(f.signs.length,1);assert.equal(f.rows.get('publicIntakeUploadAuthorizations/grant-0001').state,'issued');
    assert.equal(f.writes.filter(w=>w.path.startsWith('publicIntakeUploadAuthorizations/')).length,1);
  }
});
test('signing interruption marks only matching owned grant failed and never exposes raw provider errors',async()=>{
  const f=fixture();f.sign(()=>{throw Error('PRIVATE provider detail');});
  await assert.rejects(f.api.createPublicIntakeUploadV2(f.request),e=>e.code==='unavailable'&&!e.message.includes('PRIVATE')&&e.message.includes('unconfirmed'));
  assert.equal(f.rows.get('publicIntakeUploadAuthorizations/grant-0001').state,'failed');assert.equal(f.signs.length,1);
  const g=fixture();g.sign(()=>{g.rows.get('publicIntakeUploadAuthorizations/grant-0001').grantTokenHash='0'.repeat(64);throw Error('PRIVATE');});
  await assert.rejects(g.api.createPublicIntakeUploadV2(g.request),{code:'unavailable'});assert.equal(g.rows.get('publicIntakeUploadAuthorizations/grant-0001').state,'issued');
  assert.equal(g.writes.filter(w=>w.path.startsWith('publicIntakeUploadAuthorizations/')).length,1);
});
