// Inactive, injected observer for the pinned Firestore9.3.1 request seam.
// No SDK import, extra RPC, retry, request alteration or independent authority.
import assert from 'node:assert/strict';
const DATABASE='projects/demo-pal-package6-payroll-flow/databases/(default)';
export const PAYROLL_OBSERVER_PHASES=Object.freeze(['IDLE','CONTEXT','DATABASE','WRITES','WRITE','PATH','TRANSFORMS','TRANSFORM_PATH','TRANSFORM_KIND','RPC','RESPONSE','RESPONSE_OBJECT','RESPONSE_ACTIVE','RESPONSE_UNIQUE','RESPONSE_COMMIT_TIME','RESPONSE_RESULTS_ARRAY','RESPONSE_RESULTS_COUNT','EMPTY_RESPONSE_FIELDS','COMMIT_TIME','WRITE_RESULT','WRITE_VERSION','TRANSFORM_VALUE','TIMESTAMP','INCREMENT','CAPTURE','RETURNED']);
export function safePayrollErrorCode(error){
  try{
    const code=Object.getOwnPropertyDescriptor(error,'code')?.value;
    if(Number.isInteger(code)&&code>=0&&code<=16)return 'GRPC_'+code;
    if(code==='permission-denied')return 'POLICY_DENIED';if(code==='ERR_ASSERTION')return 'ASSERTION';
    if(Object.getOwnPropertyDescriptor(error,'message')?.value==='P6_SYNTHETIC_INTERRUPTION')return 'INTERRUPTED';
    if(error instanceof TypeError)return 'TYPE_ERROR';if(error instanceof RangeError)return 'RANGE_ERROR';
  }catch{}return 'UNKNOWN';
}
export function safePayrollErrorFrame(error){
  // Never emit raw stack/header/paths. Report only the first frame in exact,
  // reviewed source locations; a frame is a location hint, not root-cause proof.
  const repo='C:/Users/JVPAN/OneDrive/Documents/GitHub/PAL-SAFETY-HUB/tests/security-emulator/';
  const sdk='C:/Users/JVPAN/AppData/Local/Temp/pal-p8-sdk-audit-patch-probe-r01/source/node_modules/.pnpm/@google-cloud+firestore@9.3.1/node_modules/@google-cloud/firestore/build/src/';
  const known=new Map([[repo+'package6-payroll-commit-witness.mjs','P6_OBSERVER'],[repo+'package6-payroll-runtime-fixture.mjs','P6_LEDGER'],[sdk+'index.js','SDK_FIRESTORE'],[sdk+'write-batch.js','SDK_WRITE_BATCH'],[sdk+'transaction.js','SDK_TRANSACTION']]);
  try{
    const stack=Object.getOwnPropertyDescriptor(error,'stack')?.value;if(typeof stack!=='string'||stack.length>65536)return null;
    for(const line of stack.split(/\r?\n/).slice(1)){
      const row=/^\s+at (?:[^()]+ \()?((?:file:\/\/\/)?C:[^\r\n]*?):(\d+):(\d+)\)?$/.exec(line);
      if(!row)continue;const tag=known.get(row[1].replace(/^file:\/\/\//,'').replaceAll('\\','/')),ln=Number(row[2]),col=Number(row[3]);
      if(tag&&ln>0&&ln<=50000&&col>0&&col<=5000)return Object.freeze({tag,line:ln,column:col});
    }
  }catch{}return null;
}
// Do not let take/cancel instrumentation silently replace the application
// result or overwrite an earlier rejection. A cancel failure still blocks a
// successful result. No receipt/baseline is fabricated when any step fails.
export async function withPayrollWitness(witness,action,onFailure){
  const note=(phase,error)=>{try{onFailure(Object.freeze({phase,code:safePayrollErrorCode(error),frame:safePayrollErrorFrame(error)}));}catch{}};
  try{witness.begin();}catch(error){note('BEGIN',error);throw error;}
  let failed=false,phase='ACTION';
  try{const result=await action();phase='TAKE';const receipt=witness.take();return {result,receipt};}
  catch(error){failed=true;note(phase,error);throw error;}
  finally{try{witness.cancel();}catch(error){note('CANCEL',error);if(!failed)throw error;}}
}
// Pure initial-response validator shared by the real observer and offline
// negative-state tests. This cannot open/mutate an observer scope or bind data.
export function checkPayrollCommitResponse(response,active,captured,expectedWrites,point){
  point('RESPONSE_OBJECT');assert.ok(response!==null&&typeof response==='object'&&!Array.isArray(response));
  point('RESPONSE_ACTIVE');assert.ok(active);
  point('RESPONSE_UNIQUE');assert.equal(captured,0);
  // Zero writes create no ownership/version evidence. Native transaction.js
  // ignores this response; only this exact empty envelope may omit its time.
  point('RESPONSE_COMMIT_TIME');if(expectedWrites>0)assert.ok(response.commitTime);
  else {point('EMPTY_RESPONSE_FIELDS');assert.ok(Object.keys(response).every(k=>['writeResults','commitTime'].includes(k)));
    if(response.commitTime!=null){point('RESPONSE_COMMIT_TIME');assert.ok(typeof response.commitTime==='object'&&!Array.isArray(response.commitTime));}}
  point('RESPONSE_RESULTS_ARRAY');const results=response.writeResults??[];assert.ok(Array.isArray(results));
  point('RESPONSE_RESULTS_COUNT');assert.equal(results.length,expectedWrites);
  return results;
}
export function installPayrollCommitWitness(db,{allowed,fromProto}){
  assert.equal(typeof db.request,'function');assert.equal(Object.hasOwn(db,'request'),false);
  const original=db.request;let active=false,pending=0,responses=[],scope=0,requestId=0;
  let diagnostic=Object.freeze({phase:'IDLE',code:'NONE',sent:false,resolved:false,write:-1,transform:-1});
  function describe(request,point){
    point('DATABASE');
    assert.equal(request.database,DATABASE);assert.ok(Array.isArray(request.writes)&&request.writes.length<=8);
    const paths=new Set();
    point('WRITES');return request.writes.map((write,i)=>{
      point('WRITE',i);
      assert.ok(Object.keys(write).every(k=>['update','updateMask','updateTransforms','currentDocument'].includes(k)));
      point('PATH',i);
      const name=write.update?.name,prefix=DATABASE+'/documents/';assert.ok(typeof name==='string'&&name.startsWith(prefix));
      const path=name.slice(prefix.length);assert.ok(allowed(path));assert.ok(!paths.has(path));paths.add(path);
      point('TRANSFORMS',i);const fields=write.updateTransforms??[];assert.ok(Array.isArray(fields));const seen=new Set();
      const transforms=fields.map((field,j)=>{
        point('TRANSFORM_PATH',i,j);
        assert.match(field.fieldPath,/^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/);
        assert.ok(!seen.has(field.fieldPath));seen.add(field.fieldPath);
        point('TRANSFORM_KIND',i,j);if(field.setToServerValue==='REQUEST_TIME'){
          assert.deepEqual(Object.keys(field).sort(),['fieldPath','setToServerValue']);return {field:field.fieldPath,kind:'serverTime'};
        }
        assert.deepEqual(Object.keys(field).sort(),['fieldPath','increment']);assert.equal(Number(field.increment?.integerValue??field.increment?.doubleValue),1);
        return {field:field.fieldPath,kind:'increment'};
      });return {path,transforms};
    });
  }
  Object.defineProperty(db,'request',{configurable:false,writable:false,value:async function(...args){
    if(!active||args[0]!=='commit'){assert.equal(this,db);return Reflect.apply(original,this,args);}
    let phase='CONTEXT',sent=false,resolved=false,owned=false,write=-1,transform=-1,association=null;
    const point=(p,w=-1,t=-1)=>{phase=p;write=w;transform=t;};
    try{
      assert.equal(this,db);assert.equal(pending,0);const writes=describe(args[1],point);
      assert.ok(requestId<1000000);association=Object.freeze({scope,request:++requestId,requestWrites:writes.length,transaction:args[1].transaction!==undefined});pending++;owned=true;
      point('RPC');sent=true;const response=await Reflect.apply(original,this,args);resolved=true;
      // Firestore9.3.1 request() unwraps the GAX tuple; do NOT unwrap again,
      // accept snake_case aliases, or infer missing write results from readback.
      const results=checkPayrollCommitResponse(response,active,responses.length,writes.length,point);
      point('COMMIT_TIME');const commitTime=response.commitTime==null&&writes.length===0?null:fromProto(response.commitTime);
      if(writes.length===0){point('CAPTURE');responses.push(null);point('RETURNED');diagnostic=Object.freeze({phase,code:'NONE',sent,resolved,write,transform,association});return response;}
      const receipt={commitTime,writes:writes.map((write,i)=>{
        point('WRITE_RESULT',i);const result=results[i],values=result.transformResults??[];assert.ok(result.updateTime);assert.ok(Array.isArray(values));assert.equal(values.length,write.transforms.length);
        point('WRITE_VERSION',i);const updateTime=fromProto(result.updateTime);
        return {path:write.path,updateTime,transforms:write.transforms.map((field,j)=>{
          point('TRANSFORM_VALUE',i,j);const value=values[j];
          point(field.kind==='serverTime'?'TIMESTAMP':'INCREMENT',i,j);
          if(field.kind==='serverTime'){assert.ok(value.timestampValue);return {...field,value:fromProto(value.timestampValue)};}
          const number=Number(value.integerValue??value.doubleValue);assert.ok(Number.isSafeInteger(number));return {...field,value:number};
        })};
      })};point('CAPTURE');responses.push(receipt);point('RETURNED');diagnostic=Object.freeze({phase,code:'NONE',sent,resolved,write,transform,association});return response; // SAME native response.
    }catch(error){diagnostic=Object.freeze({phase,code:safePayrollErrorCode(error),sent,resolved,write,transform,association,frame:safePayrollErrorFrame(error)});throw error;}
    finally{if(owned)pending--;}
  }});
  return Object.freeze({
    begin(){assert.equal(active,false);assert.equal(pending,0);assert.ok(scope<1000000);scope++;responses=[];active=true;diagnostic=Object.freeze({phase:'IDLE',code:'NONE',sent:false,resolved:false,write:-1,transform:-1});},
    take(){assert.ok(active);assert.equal(pending,0);assert.ok(responses.length<=1);active=false;return responses[0]??null;},
    cancel(){assert.equal(pending,0);active=false;responses=[];},diagnostic:()=>diagnostic
  });
}
