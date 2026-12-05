import test from 'node:test';
import assert from 'node:assert/strict';
import adapter from '../functions/employee-certification-staging-http.js';
const create=adapter.createEmployeeCertificationStagingHttp;
const proof={uid:'fixture-one',token:{email_verified:true}};
function fixture(role, options={}) {
  const calls=[];
  const bridge=Object.fromEntries(['createPending','reserve','prepareUpload','finalize','ownProjection','approve','recordScan','runQueuedScan']
    .map(method=>[method,async value=>{calls.push([method,value]);return {ok:true};}]));
  const run=create({role,bridge,requireAdmission:()=>true,verifyUserContext:async()=>proof,
    verifyWorkerInvoker:async()=>true,...options});
  return {calls,async request(path,data={},override={}) {
    const req={method:'POST',path,originalUrl:path,rawHeaders:['Authorization','Bearer fixture'],rawBody:Buffer.from(JSON.stringify(data)),
      headers:{'content-type':'application/json'},...override};
    const headers={};
    const res={setHeader:(k,v)=>{headers[k]=v;},end:value=>{res.result=JSON.parse(value);}};
    await run(req,res);
    return {...res,headers};
  }};
}
test('host routes employee requests only through verified framework identity and never cache',async()=>{
  const f=fixture('host');
  const res=await f.request('/employee-cert/own');
  assert.equal(res.statusCode,200);
  assert.equal(res.headers['Cache-Control'],'private, no-store, max-age=0');
  assert.deepEqual(f.calls,[['ownProjection',{auth:proof,data:{}}]]);
});
test('host cannot dispatch the private worker and denies missing user proof',async()=>{
  const f=fixture('host',{verifyUserContext:async()=>null});
  assert.equal((await f.request('/private/employee-cert/scan',{submissionId:'synthetic'})).statusCode,403);
  assert.equal((await f.request('/employee-cert/own',{auth:proof})).statusCode,403);
  assert.deepEqual(f.calls,[]);
});
test('callback has no user shortcut and forwards raw scanner envelope to cryptographic bridge',async()=>{
  const f=fixture('host',{verifyUserContext:async()=>{assert.fail('no callback user shortcut');}});
  const payload={kind:'employee-certification-source-scan-v1'};
  assert.equal((await f.request('/private/employee-cert/report',payload)).statusCode,200);
  assert.deepEqual(f.calls,[['recordScan',{method:'POST',rawHeaders:['Authorization','Bearer fixture'],
    rawBody:Buffer.from(JSON.stringify(payload))}]]);
});
test('worker accepts only exact private worker route and independently verified invoker',async()=>{
  let allow=false;
  const f=fixture('worker',{verifyWorkerInvoker:async()=>allow});
  const scan='/private/employee-cert/scan';
  assert.equal((await f.request(scan,{submissionId:'synthetic'})).statusCode,403);
  allow=true;
  assert.equal((await f.request('/employee-cert/own')).statusCode,403);
  assert.equal((await f.request(scan,{submissionId:'synthetic',generation:'7'})).statusCode,403);
  assert.equal((await f.request(scan,{submissionId:'synthetic'})).statusCode,200);
  assert.deepEqual(f.calls,[['runQueuedScan','synthetic']]);
});
test('disabled, malformed, oversized and ambiguous route requests fail before dispatch',async()=>{
  const off=fixture('host',{requireAdmission:undefined});
  assert.equal((await off.request('/employee-cert/own')).statusCode,403);
  const f=fixture('host');
  for(const override of [{method:'GET'},{originalUrl:'/employee-cert/own?a=b'},{rawBody:Buffer.alloc(8193)},
    {rawBody:Buffer.from('invalid')},{headers:{'content-type':'text/plain'}}]){
    const response=await f.request('/employee-cert/own',{},override);
    assert.equal(response.statusCode,403);
    assert.deepEqual(response.result,{error:'Employee staging operation unavailable.'});
  }
  assert.deepEqual(off.calls,[]);
  assert.deepEqual(f.calls,[]);
});
