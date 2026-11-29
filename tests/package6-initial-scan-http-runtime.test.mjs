import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {createUploadAssemblyFixture,Stamp,SERVER,DELETE} from './helpers/package6-upload-runtime-fixture.mjs';
import {uploadProviderFixture} from './helpers/package6-upload-provider-fixture.mjs';
import {createUploadFlowFixtureDriver} from '../tools/package6-upload-flow-runtime-driver.mjs';
import {loadUploadFlowFixtureSource} from './helpers/package6-upload-flow-fixture.mjs';
const require=createRequire(import.meta.url);
const {createInitialScanHttpRuntimeCandidate:create}=require('../functions-public-intake/initial-scan-http-runtime-candidate.js');
const {createScannerOidcRequestVerifier:createVerifier}=require('../functions-public-intake/scanner-oidc-request-verifier-candidate.js');
class Timestamp{static fromDate(date){return {synthetic:date.getTime()};}}
function fixture(){
  const events=[],principal='synthetic-scanner@example.invalid';let time=1000,configured=principal,mode='enabled',project='pal-safety-hub-staging',verifyHook,recordHook,saved;
  const body={synthetic:true},request={method:'POST',get body(){events.push('body');return body;}};
  const ports={createProcessor:options=>{events.push('provider');saved=options;return {record:async(ticket,payload)=>{events.push('record');assert.equal(payload,body);assert.equal(options.requireScannerContext(ticket),principal);await recordHook?.(ticket,options);return {status:'clean'};}};},
    verifyRequest:async supplied=>{events.push('verify');assert.equal(supplied,request);await verifyHook?.();return {principal,expiresAtMillis:2000};},
    readScannerPrincipal:()=>configured,readActivationMode:()=>mode,readProjectId:()=>project,now:()=>time,Timestamp};
  return {events,body,request,ports,handler:()=>create(ports),time:value=>time=value,principal:value=>configured=value,mode:value=>mode=value,project:value=>project=value,
    duringVerify:fn=>verifyHook=fn,duringRecord:fn=>recordHook=fn,saved:()=>saved};
}
test('server verifier precedes provider/body and opaque context expires after the one handler finishes',async()=>{
  const f=fixture(),handler=f.handler();assert.deepEqual(f.events,[]);let ticket;
  f.duringRecord(value=>{ticket=value;assert.deepEqual(Object.keys(value),[]);});
  const result=await handler.handle(f.request);assert.deepEqual(result,{statusCode:200,body:{status:'clean'}});assert.deepEqual(f.events,['verify','provider','body','record']);
  assert.throws(()=>f.saved().requireScannerContext(ticket),/^Error: P6_SCAN_HTTP_CONTEXT_DENIED$/);
});
test('disabled/wrong project/wrong principal/expired verified context never reads body or constructs processor',async()=>{
  for(const change of [f=>f.mode('disabled'),f=>f.project('production'),f=>f.principal('other-scanner@example.invalid'),f=>f.time(2000)]){
    const f=fixture();change(f);const result=await f.handler().handle(f.request);assert.equal(result.statusCode,403);assert.ok(!f.events.includes('body'));assert.ok(!f.events.includes('provider'));
  }
  const f=fixture();assert.equal((await f.handler().handle({method:'GET'})).statusCode,405);assert.deepEqual(f.events,[]);
});
test('forged body/header fields and verifier rejection or malformed receipt cannot supply trusted authority',async()=>{
  for(const reply of [null,{principal:'synthetic-scanner@example.invalid'},{principal:'synthetic-scanner@example.invalid',expiresAtMillis:2000,extra:true},
    {get principal(){throw Error('PRIVATE');},expiresAtMillis:2000}]){
    const f=fixture();f.ports.verifyRequest=async()=>reply;const response=await f.handler().handle(f.request);assert.equal(response.statusCode,403);assert.ok(!f.events.includes('provider'));assert.ok(!f.events.includes('body'));
  }
  const f=fixture();let reads=0;f.ports.verifyRequest=async()=>{throw {get message(){reads++;throw 0;}};};
  assert.deepEqual(await f.handler().handle(f.request),{statusCode:403,body:{error:'initial-scan-evidence-rejected'}});assert.equal(reads,0);assert.ok(!f.events.includes('body'));
  const forged=fixture();forged.body.scannerPrincipal='attacker@example.invalid';forged.request.headers={'x-scanner-principal':'synthetic-scanner@example.invalid'};
  forged.ports.verifyRequest=async()=>({principal:'attacker@example.invalid',expiresAtMillis:2000});assert.equal((await forged.handler().handle(forged.request)).statusCode,403);assert.ok(!forged.events.includes('provider'));assert.ok(!forged.events.includes('body'));
});
test('Timestamp registration accessors cannot run during inert construction',()=>{
  const f=fixture();let reads=0;function BadTimestamp(){}Object.defineProperty(BadTimestamp,'fromDate',{get(){reads++;throw Error('PRIVATE');}});
  assert.throws(()=>create({...f.ports,Timestamp:BadTimestamp}),/^Error: P6_SCAN_HTTP_PORTS_DENIED$/);assert.equal(reads,0);assert.deepEqual(f.events,[]);
});
test('activation/configuration/expiry changes during verification deny before body; post-await changes deny publication',async()=>{
  for(const when of ['verify','record'])for(const change of [f=>f.mode('disabled'),f=>f.principal('other@example.invalid'),f=>f.time(2000)]){
    const f=fixture();(when==='verify'?f.duringVerify:f.duringRecord)(()=>change(f));const result=await f.handler().handle(f.request);
    assert.equal(result.statusCode,403);if(when==='verify')assert.ok(!f.events.includes('body'));else assert.ok(f.events.includes('record'));
  }
});
test('processor failures and unexpected success payloads stay fixed without retries or false rollback claims',async()=>{
  const f=fixture();let calls=0;f.ports.createProcessor=()=>({record:async()=>{calls++;throw Error('PRIVATE');}});
  assert.deepEqual(await f.handler().handle(f.request),{statusCode:403,body:{error:'initial-scan-evidence-rejected'}});assert.equal(calls,1);
  for(const result of [{status:'infected'},{status:'clean',url:'PRIVATE'},{get status(){throw Error('PRIVATE');}}]){
    const g=fixture();g.ports.createProcessor=()=>({record:async()=>result});assert.equal((await g.handler().handle(g.request)).statusCode,403);
  }
});
test('actual upload/queue/scanner policies consume only the verified server envelope in one synthetic store',async()=>{
  const f=createUploadAssemblyFixture(),assembly=f.create(),provider=uploadProviderFixture({assembly});
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const FieldValue={serverTimestamp:()=>SERVER,delete:()=>DELETE};
  const driver=createUploadFlowFixtureDriver({assembly,FirestoreType:Object.getPrototypeOf(f.db).constructor,Timestamp:Stamp,FieldValue,HttpsError,
    app:provider.app,provider:provider.provider,FileType:provider.options.FileType,StorageType:provider.options.StorageType,methods:provider.methods});
  await driver.seedAndCreate();assert.equal((await driver.finalize()).status,'quarantined');
  const plan=assembly.plan,grant=(await assembly.capture.doc(plan.fixedPaths[1]).get()).data();
  const body={result:'clean',authorizationId:plan.request.authorizationId,intakeId:plan.request.intakeId,folder:'payrollIdUploads',
    scanObjectPath:grant.scanObjectPath,scanObjectGeneration:grant.scanObjectGeneration,sha256:plan.expectedBytes.sha256,
    clamVersion:'synthetic only',scannedAt:new Date().toISOString(),originalIdentity:grant.objectIdentity};
  const api=loadUploadFlowFixtureSource().createUploadScanQueueCandidate({app:provider.app,getFirestore:()=>assembly.capture,
    getStorage:()=>{throw Error('UNEXPECTED_STORAGE_FOR_SCAN_RECORD');},FieldValue,HttpsError,readActivationMode:()=> 'enabled',
    expectedBucket:plan.objects[0].bucket,expectedScanBucket:plan.objects[1].bucket});
  let verifications=0;const audience='https://scanner.example.invalid/result';
  const verifier=createVerifier({verifyIdToken:async options=>{verifications++;assert.deepEqual(options,{idToken:'aaa.bbb.ccc',audience});
    return {getPayload:()=>({iss:'https://accounts.google.com',aud:audience,email:'synthetic-scanner@example.invalid',email_verified:true,sub:'synthetic-subject',exp:Math.floor(Date.now()/1000)+60})};},
    readAudience:()=>audience,readScannerPrincipal:()=> 'synthetic-scanner@example.invalid',readActivationMode:()=> 'enabled',readProjectId:()=> 'pal-safety-hub-staging',now:()=>Date.now()});
  const handler=create({createProcessor:ports=>api.createScannerProcessor(ports),verifyRequest:request=>verifier.verifyRequest(request),
    readScannerPrincipal:()=> 'synthetic-scanner@example.invalid',readActivationMode:()=> 'enabled',readProjectId:()=> 'pal-safety-hub-staging',now:()=>Date.now(),Timestamp:Stamp});
  const request={method:'POST',rawHeaders:['Authorization','Bearer aaa.bbb.ccc'],body};
  const response=await handler.handle(request);assert.deepEqual(response,{statusCode:200,body:{status:'clean'}});
  const vault=(await assembly.capture.doc('sensitiveIntakeVaults/'+plan.request.intakeId).get()).data();
  assert.equal(vault.payrollIdFiles[0].malwareScanStatus,'clean');assert.equal(vault.payrollIdFiles[0].downloadable,false);
  assert.equal((await handler.handle(request)).body.status,'duplicate');assert.equal(verifications,2);
  assert.equal(provider.removed.size,0);driver.close();
});
