import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const {createInitialScanPrivateHttpCandidate:create}=require('../functions-public-intake/initial-scan-private-http-candidate');
function fixture(){
  let mode='disabled',verifications=0,providers=0,bodyReads=0,registered,handler;
  class Timestamp{static fromDate(date){return {synthetic:date.getTime()};}}
  const principal='scanner@example.invalid';
  const options={onRequest:(settings,fn)=>{registered=settings;handler=fn;return fn;},
    serviceAccount:'synthetic-scanner@pal-safety-hub-staging.iam.gserviceaccount.com',runtimeOptions:{
      createProcessor:ports=>{providers++;return {record:async(ticket,body)=>{assert.equal(ports.requireScannerContext(ticket),principal);assert.deepEqual(body,{synthetic:true});return {status:'clean'};}};},
      verifyRequest:async()=>{verifications++;return {principal,expiresAtMillis:2000};},readScannerPrincipal:()=>principal,
      readActivationMode:()=>mode,readProjectId:()=> 'pal-safety-hub-staging',now:()=>1000,Timestamp}};
  const request={method:'POST',get body(){bodyReads++;return {synthetic:true};}},responses=[];
  const response={status(code){return {json(body){responses.push({code,body});return body;}};}};
  return {options,request,response,responses,enabled:()=>mode='enabled',registered:()=>registered,handler:()=>handler,
    counts:()=>({verifications,providers,bodyReads})};
}
test('inactive factory registers only exact private route/resource settings without provider/data work',()=>{
  const f=fixture(),routes=create(f.options);assert.deepEqual(Object.keys(routes),['recordInitialScanResultV1']);
  assert.deepEqual(f.registered(),{region:'us-central1',timeoutSeconds:30,memory:'256MiB',maxInstances:5,
    serviceAccount:f.options.serviceAccount,invoker:'private'});
  assert.deepEqual(f.counts(),{verifications:0,providers:0,bodyReads:0});
});
test('disabled private handler denies before verifier/provider/body and only sends fixed response',async()=>{
  const f=fixture();create(f.options);await f.handler()(f.request,f.response);
  assert.deepEqual(f.responses,[{code:403,body:{error:'initial-scan-evidence-rejected'}}]);
  assert.deepEqual(f.counts(),{verifications:0,providers:0,bodyReads:0});
});
test('enabled handler composes trusted server verifier and processor; wrong method has no side effects',async()=>{
  const f=fixture();create(f.options);f.enabled();await f.handler()({method:'GET'},f.response);
  assert.deepEqual(f.counts(),{verifications:0,providers:0,bodyReads:0});
  await f.handler()(f.request,f.response);assert.deepEqual(f.responses,[{code:405,body:{error:'method-not-allowed'}},{code:200,body:{status:'clean'}}]);
  assert.deepEqual(f.counts(),{verifications:1,providers:1,bodyReads:1});
});
test('wrong project account, missing verifier, extra/accessor options and registration failures reject',()=>{
  const f=fixture();
  for(const serviceAccount of ['synthetic@production.iam.gserviceaccount.com',f.options.serviceAccount+'\n'])assert.throws(()=>create({...f.options,serviceAccount}),/P6_SCAN_HTTP_REGISTRATION_DENIED/);
  assert.throws(()=>create({...f.options,extra:true}),/P6_SCAN_HTTP_REGISTRATION_DENIED/);
  assert.throws(()=>create({...f.options,runtimeOptions:{...f.options.runtimeOptions,verifyRequest:undefined}}),/P6_SCAN_HTTP_PORTS_DENIED/);
  assert.throws(()=>create({...f.options,onRequest:()=>null}),/P6_SCAN_HTTP_REGISTRATION_DENIED/);
  const accessor={...f.options};Object.defineProperty(accessor,'onRequest',{get(){throw Error('PRIVATE');}});
  assert.throws(()=>create(accessor),/P6_SCAN_HTTP_REGISTRATION_DENIED/);
});
