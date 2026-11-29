import test from 'node:test';
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import {buildMinimizedPublicIntakeUpdateSource} from '../tools/package6-public-intake-update-source.mjs';
const bundle=buildMinimizedPublicIntakeUpdateSource();
function fixture(){
  let mode='enabled',reads=0,writes=0,hook;const mutations=[];
  const token='synthetic-capability',row={name:'Synthetic',payrollIdUploadCount:2,publicAccess:{tokenHash:crypto.createHash('sha256').update(token).digest('hex'),expiresAt:{toMillis:()=>Date.now()+60000}}};
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const db={collection:name=>({doc:id=>({path:name+'/'+id})}),runTransaction:async callback=>{
    const pending=[];const result=await callback({get:async ref=>{reads++;assert.equal(ref.path,'newHireIntakes/intake-1','private vault must not be read');hook?.();return {exists:true,data:()=>row};},
      set:(ref,value,options)=>pending.push({kind:'set',path:ref.path,value,options}),update:(ref,value)=>pending.push({kind:'update',path:ref.path,value})});
    mutations.push(...pending);writes+=pending.length;return result;
  }};
  const module={exports:{}};new Function('require','module','exports',bundle.source)(name=>{assert.equal(name,'node:crypto');return crypto;},module,module.exports);
  const service=module.exports.createMinimizedPublicIntakeUpdateCandidate({db,FieldValue:{serverTimestamp:()=> 'synthetic-time',delete:()=> 'synthetic-delete-field'},HttpsError,readProjectId:()=> 'pal-safety-hub-staging',readActivationMode:()=>mode});
  return {service,row,mutations,request:{data:{intakeId:'intake-1',token,action:'basic',payload:{name:'Updated synthetic'}}},mode:v=>mode=v,reads:()=>reads,writes:()=>writes,hook:fn=>hook=fn};
}
test('ordinary update reads no private vault and returns minimized receipt/count, never legacy private fields',async()=>{
  const f=fixture();f.row.w4Form={ssn:'SYNTHETIC_PRIVATE'};f.row.payrollIdFiles=[{name:'SYNTHETIC_PRIVATE'}];
  const result=await f.service.updatePublicIntakeV2(f.request);assert.equal(result.intake.name,'Updated synthetic');assert.equal(result.intake.payrollIdUploadCount,2);
  assert.equal(Object.hasOwn(result.intake,'w4Form'),false);assert.equal(Object.hasOwn(result.intake,'payrollIdFiles'),false);assert.equal(f.reads(),1);assert.equal(f.writes(),1);
});
test('W4 stays only in protected write; ordinary row and response contain completion, not SSN/form contents',async()=>{
  const f=fixture();f.request.data.action='w4';f.request.data.payload={completed:true,firstName:'Synthetic',ssn:'000-00-0000'};
  const result=await f.service.updatePublicIntakeV2(f.request),privateWrite=f.mutations.find(x=>x.kind==='set'),ordinary=f.mutations.find(x=>x.kind==='update');
  assert.equal(privateWrite.path,'sensitiveIntakeVaults/intake-1');assert.equal(privateWrite.value.w4Form.ssn,'000-00-0000');assert.deepEqual(privateWrite.options,{merge:true});
  assert.equal(ordinary.value.w4Completed,true);assert.equal(ordinary.value.w4Form,'synthetic-delete-field');assert.equal(JSON.stringify(result).includes('000-00-0000'),false);
  assert.equal(result.intake.w4Completed,true);assert.equal(Object.hasOwn(result.intake,'w4Form'),false);assert.equal(f.reads(),1);
});
test('revocation, expired capability, disabled mode and mid-read activation loss deny without committing writes',async()=>{
  for(const change of [f=>f.row.publicAccess.revokedAt=true,f=>f.row.publicAccess.expiresAt.toMillis=()=>1,f=>f.mode('disabled'),f=>f.hook(()=>f.mode('disabled'))]){
    const f=fixture();change(f);await assert.rejects(f.service.updatePublicIntakeV2(f.request));assert.equal(f.writes(),0);
  }
  assert.equal(bundle.manifest.executionReady,false);
});
