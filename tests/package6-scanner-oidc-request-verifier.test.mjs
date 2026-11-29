import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url),{createScannerOidcRequestVerifier:create}=require('../functions-public-intake/scanner-oidc-request-verifier-candidate.js');
const {createInitialScanHttpRuntimeCandidate:createHttp}=require('../functions-public-intake/initial-scan-http-runtime-candidate.js');
const denied=promise=>assert.rejects(promise,/^Error: P6_SCANNER_IDENTITY_UNAVAILABLE$/);
function fixture(){
  let mode='enabled',project='pal-safety-hub-staging',principal='scanner@example.invalid',audience='https://scanner.example.invalid/result',time=1000,hook;
  const calls=[],payload={iss:'https://accounts.google.com',aud:audience,email:principal,email_verified:true,sub:'synthetic-subject',exp:2};
  const ports={readActivationMode:()=>mode,readProjectId:()=>project,readAudience:()=>audience,readScannerPrincipal:()=>principal,now:()=>time,
    verifyIdToken:async options=>{calls.push(options);await hook?.();return {getPayload:()=>payload};}};
  const request={rawHeaders:['Authorization','Bearer aaa.bbb.ccc']};
  return {ports,request,payload,calls,create:()=>create(ports),mode:v=>mode=v,project:v=>project=v,principal:v=>principal=v,audience:v=>audience=v,time:v=>time=v,hook:fn=>hook=fn};
}
test('inert factory binds exact configured audience to trusted verification, never caller body identity',async()=>{
  const f=fixture(),api=f.create();assert.equal(f.calls.length,0);f.request.body={scannerPrincipal:'attacker'};
  const out=await api.verifyRequest(f.request);assert.deepEqual(out,{principal:'scanner@example.invalid',expiresAtMillis:2000});assert.ok(Object.isFrozen(out));
  assert.deepEqual(f.calls,[{idToken:'aaa.bbb.ccc',audience:'https://scanner.example.invalid/result'}]);
});
test('disabled or wrong project and malformed or duplicate bearer headers deny before verifier',async()=>{
  for(const change of [f=>f.mode('disabled'),f=>f.project('production'),f=>f.audience('http://scanner.example.invalid/result'),f=>f.audience('https://scanner.example.invalid/result?x=1'),
    f=>f.request.rawHeaders=[],f=>f.request.rawHeaders=['Authorization','Bearer aaa.bbb.ccc','authorization','Bearer aaa.bbb.ccc'],
    f=>f.request.rawHeaders=['Authorization','Basic PRIVATE'],f=>f.request.rawHeaders=['Authorization','Bearer '+ 'a'.repeat(8193)],f=>f.request.rawHeaders=['Authorization']]){
    const f=fixture();change(f);await denied(f.create().verifyRequest(f.request));assert.equal(f.calls.length,0);
  }
});
test('verified response still requires exact issuer audience verified scanner subject and unexpired integer expiry',async()=>{
  for(const delta of [{iss:'https://evil.invalid'},{aud:'other'},{email:'other@example.invalid'},{email_verified:false},{sub:''},{exp:1},{exp:2.1},{exp:253402300800}]){
    const f=fixture();Object.assign(f.payload,delta);await denied(f.create().verifyRequest(f.request));assert.equal(f.calls.length,1);
  }
  const f=fixture();Object.defineProperty(f.payload,'email',{get(){throw Error('PRIVATE');}});await denied(f.create().verifyRequest(f.request));
});
test('provider failure stays fixed and post-await current configuration and expiry drift deny without retry',async()=>{
  for(const change of [f=>f.mode('disabled'),f=>f.project('production'),f=>f.principal('other@example.invalid'),f=>f.audience('https://other.example.invalid/result'),f=>f.time(2000)]){
    const f=fixture();f.hook(()=>change(f));await denied(f.create().verifyRequest(f.request));assert.equal(f.calls.length,1);
  }
  const f=fixture();let reads=0;f.ports.verifyIdToken=async()=>{throw {get message(){reads++;throw Error('PRIVATE TOKEN');}};};await denied(f.create().verifyRequest(f.request));assert.equal(reads,0);
});
test('real server context adapter consumes verified envelope before body and refuses rejected verification',async()=>{
  const f=fixture(),verifier=f.create();let bodies=0,records=0;
  class Timestamp{static fromDate(value){return value;}}
  const http=createHttp({createProcessor:ports=>({record:async(ticket)=>{records++;assert.equal(ports.requireScannerContext(ticket),'scanner@example.invalid');return {status:'clean'};}}),
    verifyRequest:request=>verifier.verifyRequest(request),readScannerPrincipal:f.ports.readScannerPrincipal,readActivationMode:f.ports.readActivationMode,readProjectId:f.ports.readProjectId,now:f.ports.now,Timestamp});
  const request={method:'POST',rawHeaders:f.request.rawHeaders,get body(){bodies++;return {synthetic:true};}};
  assert.equal((await http.handle(request)).statusCode,200);assert.equal(bodies,1);assert.equal(records,1);
  f.payload.email_verified=false;assert.equal((await http.handle(request)).statusCode,403);assert.equal(bodies,1);assert.equal(records,1);
});
test('malformed provider tickets, accessors and synchronous request reentry cannot bypass verification gates',async()=>{
  for(const ticket of [null,{}, {get getPayload(){throw Error('PRIVATE');}}, {getPayload:()=>({})}]){
    const f=fixture();f.ports.verifyIdToken=async()=>ticket;await denied(f.create().verifyRequest(f.request));
  }
  const f=fixture();Object.defineProperty(f.request,'rawHeaders',{get(){f.mode('disabled');return ['Authorization','Bearer aaa.bbb.ccc'];}});
  await denied(f.create().verifyRequest(f.request));assert.equal(f.calls.length,0);
  const g=fixture();let reads=0;Object.defineProperty(g.ports,'verifyIdToken',{get(){reads++;throw Error('PRIVATE');}});
  assert.throws(()=>g.create(),/^Error: P6_SCANNER_IDENTITY_UNAVAILABLE$/);assert.equal(reads,0);
});
test('configured origin-only audience is passed and compared literally without adding a slash',async()=>{
  const f=fixture(),audience='https://scanner.example.invalid';f.audience(audience);f.payload.aud=audience;
  assert.equal((await f.create().verifyRequest(f.request)).principal,'scanner@example.invalid');assert.equal(f.calls[0].audience,audience);
  f.payload.aud=audience+'/';await denied(f.create().verifyRequest(f.request));
  for(const invalid of [' https://scanner.example.invalid','https://scanner.example.invalid\t','https://scanner.example.invalid/#fragment','https://name:password@scanner.example.invalid/']){
    const g=fixture();g.audience(invalid);await denied(g.create().verifyRequest(g.request));assert.equal(g.calls.length,0);
  }
});
