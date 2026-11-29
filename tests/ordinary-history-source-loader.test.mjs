// Exact runtime loader + retained source bytes, built-ins only; NO actual SDK.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {loadOrdinaryRuntimeTransport} from './security-emulator/ordinary-history-source-loader.mjs';
const manifestBytes=fs.readFileSync('PAL_CONTROL/PACKAGE_8_10_ORDINARY_HISTORY_SOURCE_MANIFEST.json');
assert.equal(createHash('sha256').update(manifestBytes).digest('hex'),'b856d799b94c1ef04df2c081786c583077d03dcc02c72e50f85cdf0acd2b3c73');
const manifest=JSON.parse(manifestBytes),bytes=fs.readFileSync('C:/Users/JVPAN/AppData/Local/Temp/pal-p8-ordinary-history-sdk-r01/offline.stdout');
assert.equal(createHash('sha256').update(bytes).digest('hex'),'5dd117b6e81ce4329e17afc6f2802e007dcd5c89bf258629f39ff14605e7ec1b');
const bundle=JSON.parse(bytes),denied=fn=>assert.throws(fn,/^Error: P8_ORDINARY_RUNTIME_SOURCE_DENIED$/);

test('exact runtime loader loads full transitive ordinary callable closure including JSON catalogs without SDK resolution',()=>{
  const {createCallable,loadedPaths}=loadOrdinaryRuntimeTransport(bundle,manifest);
  assert.equal(typeof createCallable,'function');assert.ok(Object.isFrozen(loadedPaths));
  assert.ok(loadedPaths.includes('linked-field/ordinary-field-history-callable-candidate.js'));
  assert.ok(loadedPaths.some(name=>name.endsWith('.json')));
  for(const name of loadedPaths)assert.ok(manifest.files.some(row=>row.path===name));
  const matrix=fs.readFileSync('tests/security-emulator/package8-ordinary-history.emulator.test.mjs','utf8');
  assert.match(matrix,/loadOrdinaryRuntimeTransport\(bundle,manifest\)/);assert.doesNotMatch(matrix,/new Function/);
  const loader=fs.readFileSync('tests/security-emulator/ordinary-history-source-loader.mjs','utf8');
  assert.doesNotMatch(loader,/createRequire|import\(|firebase-admin|node:module|node:fs|fetch\(/);
});

test('runtime closed loader denies altered source, unexpected/missing files, manifest drift and malformed JSON with fixed output',()=>{
  for(const mutate of [b=>{b.files['linked-field/ordinary-field-history.js']+='PRIVATE';},
    b=>{b.files.extra='PRIVATE';},b=>{delete b.files['package.json'];},b=>{b.manifest.canonicalFiles++;}]){
    const changed=structuredClone(bundle);mutate(changed);denied(()=>loadOrdinaryRuntimeTransport(changed,manifest));
  }
  const changed=structuredClone(bundle),json=manifest.files.find(row=>row.path.endsWith('.json')&&row.path!=='package.json').path;
  // Even a caller-supplied matching synthetic manifest cannot make invalid JSON execute.
  changed.files[json]='PRIVATE invalid JSON';const row=changed.manifest.files.find(row=>row.path===json);
  row.bytes=Buffer.byteLength(changed.files[json]);row.sha256=createHash('sha256').update(changed.files[json]).digest('hex');
  denied(()=>loadOrdinaryRuntimeTransport(changed,changed.manifest));
});

test('exact loaded transport denies all anonymous/disabled methods before body, Auth, database or cursor-key access',async()=>{
  const {createCallable}=loadOrdinaryRuntimeTransport(bundle,manifest);let touches=0;
  class HttpsError extends Error{constructor(code,message){super(message);this.code=code;}}
  const trap=new Proxy({},{get(){touches++;throw Error('PRIVATE');}});
  const routes=createCallable({onCall:(_caps,handler)=>handler,HttpsError,db:trap,authApi:trap,now:()=>1800000000,
    readActivationMode:()=> 'disabled',readProjectId:()=> 'pal-safety-hub-staging',readCursorKey:()=>{touches++;throw Error('PRIVATE');},
    serviceAccount:'pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com',cursorSecret:{name:'SYNTHETIC_KEY'}});
  assert.deepEqual(Object.keys(routes),['listOrdinaryFieldHistoryV1','getOrdinaryFieldRecordV1']);
  for(const route of Object.values(routes)){
    const request={auth:{uid:'synthetic'}};Object.defineProperty(request,'data',{enumerable:true,get(){touches++;throw Error('PRIVATE');}});
    await assert.rejects(route({auth:null}),e=>e instanceof HttpsError&&e.code==='unauthenticated');
    await assert.rejects(route(request),e=>e instanceof HttpsError&&e.code==='failed-precondition');
  }assert.equal(touches,0);
});
