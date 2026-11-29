import test from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import {buildMinimizedPublicIntakeSource} from '../tools/package6-public-intake-view-source.mjs';
const bundle=buildMinimizedPublicIntakeSource();
function fixture(){
  let reads=0,privateReads=0,mode='enabled',project='pal-safety-hub-staging',hook;
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const token='synthetic-public-capability',row={name:'Synthetic',payrollIdUploadCount:2,payrollIdUploadsCompleted:true,w4Completed:true,
    publicAccess:{tokenHash:crypto.createHash('sha256').update(token).digest('hex'),expiresAt:{toMillis:()=>Date.now()+60000,toDate:()=>new Date(Date.now()+60000)}}};
  for(const key of ['w4Form','payrollIdFiles'])Object.defineProperty(row,key,{get(){privateReads++;throw Error('MUST_NOT_READ_PRIVATE');},enumerable:true});
  const module={exports:{}};new Function('require','module','exports',bundle.source)(name=>{assert.equal(name,'node:crypto');return crypto;},module,module.exports);
  const service=module.exports.createMinimizedPublicIntakeCandidate({readIntake:async id=>{reads++;assert.equal(id,'intake-1');hook?.();return {exists:true,data:()=>row};},HttpsError,
    readProjectId:()=>project,readActivationMode:()=>mode});
  return {row,service,request:{data:{intakeId:'intake-1',token}},reads:()=>reads,privateReads:()=>privateReads,mode:v=>mode=v,project:v=>project=v,hook:fn=>hook=fn};
}
test('real pinned public reader supplies safe count/completion without reading private rows, forms or vault',async()=>{
  const f=fixture(),result=await f.service.getPublicIntakeV2(f.request);
  assert.equal(result.intake.payrollIdUploadCount,2);assert.equal(result.intake.w4Completed,true);assert.equal(result.intake.payrollIdUploadsCompleted,true);
  assert.equal(Object.hasOwn(result.intake,'w4Form'),false);assert.equal(Object.hasOwn(result.intake,'payrollIdFiles'),false);assert.equal(Object.hasOwn(result.intake,'publicAccess'),false);
  assert.equal(f.reads(),1);assert.equal(f.privateReads(),0);assert.equal(bundle.manifest.executionReady,false);
});
test('invalid minimized count is omitted, not coerced from strings or reconstructed from private arrays',async()=>{
  for(const count of [-1,NaN,Infinity,'2',{},Number.MAX_SAFE_INTEGER+1]){const f=fixture();f.row.payrollIdUploadCount=count;
    assert.equal(Object.hasOwn((await f.service.getPublicIntakeV2(f.request)).intake,'payrollIdUploadCount'),false);assert.equal(f.privateReads(),0);}
});
test('wrong/revoked/expired/closed capability and activation change deny; disabled refuses body/provider access',async()=>{
  for(const change of [f=>f.request.data.token='wrong',f=>f.row.publicAccess.revokedAt=true,f=>f.row.publicAccess.expiresAt.toMillis=()=>1,f=>f.row.packetSubmitted=true,f=>f.hook(()=>f.mode('disabled'))]){
    const f=fixture();change(f);await assert.rejects(f.service.getPublicIntakeV2(f.request));assert.equal(f.privateReads(),0);
  }
  const f=fixture();f.mode('disabled');await assert.rejects(f.service.getPublicIntakeV2({get data(){throw Error('PRIVATE');}}),{code:'failed-precondition'});assert.equal(f.reads(),0);
});
