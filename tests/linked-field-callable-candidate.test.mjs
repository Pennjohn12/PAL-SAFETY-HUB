import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createLinkedFieldCallableCandidate:create}=require('../functions/linked-field-callable-candidate');
const names=['getLinkedEmployeeFieldRecordV1','changeIncidentReviewerV1'];
class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
function fixture(){
  const registered=[],touches=[];
  const backend=new Proxy({}, {get(){touches.push('backend');throw Error('private backend');}});
  const options={onCall:(config,callback)=>{registered.push(config);return callback;},HttpsError,db:backend,authApi:backend,
    Timestamp:class{},FieldValue:class{},now:()=>1000,readActivationMode:()=> 'disabled',
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com'};
  return {options,registered,touches};
}
test('candidate declares exactly two bounded isolated routes with explicit identity and no extra authority providers',()=>{
  const f=fixture(),routes=create(f.options);assert.deepEqual(Object.keys(routes),names);assert.ok(Object.isFrozen(routes));
  assert.equal(f.registered.length,2);
  for(const o of f.registered)assert.deepEqual(o,{region:'us-central1',timeoutSeconds:30,memory:'256MiB',minInstances:0,maxInstances:1,
    concurrency:1,cpu:1,serviceAccount:f.options.serviceAccount});
  assert.ok(f.registered.every(Object.isFrozen));assert.equal(f.touches.length,0);
  for(const patch of [{serviceAccount:undefined},{serviceAccount:'default'}, {authorize:()=>true},{requireMfa:()=>true},
    {readActivationMode:undefined},{onCall:()=>({})}])assert.throws(()=>create({...f.options,...patch}),/^Error: LINKED_FIELD_CALLABLE_CONFIGURATION_DENIED$/);
  const getter={...f.options};Object.defineProperty(getter,'readActivationMode',{enumerable:true,get(){throw Error('sensitive');}});
  assert.throws(()=>create(getter),/^Error: LINKED_FIELD_CALLABLE_CONFIGURATION_DENIED$/);
});
test('anonymous or disabled requests deny before body backend and authority dependencies; options are captured',async()=>{
  for(const mode of [undefined,null,'disabled','ENABLE','']){
    const f=fixture();f.options.readActivationMode=()=>mode;const routes=create(f.options);let body=0;
    const request={auth:{uid:'server-uid'}};Object.defineProperty(request,'data',{enumerable:true,get(){body++;throw Error('sensitive');}});
    for(const name of names){
      await assert.rejects(routes[name]({data:{auth:{uid:'forged'}}}),e=>e.code==='unauthenticated'&&e.message==='Authentication required.');
      await assert.rejects(routes[name](request),e=>e.code==='failed-precondition'&&e.message==='Employee-link state is not eligible.');
    }
    assert.equal(body,0);assert.equal(f.touches.length,0);
    f.options.readActivationMode=()=> 'enabled';
    await assert.rejects(routes[names[0]](request),e=>e.code==='failed-precondition');assert.equal(f.touches.length,0);
  }
});
test('provider failures including allowed codes getters proxies and coercion map to fixed error messages only',async()=>{
  for(const thrown of [Object.assign(Error('private email/token/path'),{code:'permission-denied'}),
    Object.assign(Error('private'),{code:'failed-precondition'}),
    Object.defineProperty({},'code',{get(){throw Error('secret');}}),
    new Proxy({}, {getOwnPropertyDescriptor(){throw Error('secret');}}),
    {code:{toString(){throw Error('secret');}}}]){
    const f=fixture();f.options.readActivationMode=()=>{throw thrown;};
    for(const method of Object.values(create(f.options)))await assert.rejects(method({auth:{uid:'server'}}),e=>
      ['permission-denied','failed-precondition','internal'].includes(e.code)&&!/(private|secret|token|path)/.test(e.message));
    assert.equal(f.touches.length,0);
  }
});
test('source uses actual session service, has no SDK init or active export wiring and preserves frozen seven-function source',()=>{
  const s=fs.readFileSync(new URL('../functions/linked-field-callable-candidate.js',import.meta.url),'utf8');
  const transport=fs.readFileSync(new URL('../functions/linked-field-callable-transport.js',import.meta.url),'utf8');
  assert.match(s,/require\('\.\/linked-field-session-service'\)/);assert.match(s,/linked-field-callable-transport/);assert.match(transport,/service\[method\]\(request\)/);
  assert.doesNotMatch(s+transport,/initializeApp|firebase-functions|firebase-admin|\.collection\(|\.doc\(|getUser\(|console\.|process\.env|listUsers|fetch\(/);
  for(const file of ['../functions/index.js','../functions-employee-link/index.js','../index.html','../projects.html'])
    assert.doesNotMatch(fs.readFileSync(new URL(file,import.meta.url),'utf8'),/linked-field-callable-candidate|getLinkedEmployeeFieldRecordV1|changeIncidentReviewerV1/);
});
