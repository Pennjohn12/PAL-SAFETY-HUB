import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import runtime from '../functions/employee-certification-deployment/runtime.cjs';
const ts='2026-11-20T12:30:00.000Z';
const stage='pal-safety-hub-staging';
const host='pal-employee-cert-validation', worker='pal-employee-cert-scan-validation';
const mode='synthetic-fixture-only';
const resource={schema:1,projectId:stage,mode,databaseId:'employee-cert-validation-demo',
  bucketName:'pal-safety-hub-staging-demo-employee-cert', startsAt:ts, expiresAt:'2026-11-20T12:55:00.000Z',
  hostAudience:'https://'+host+'-test.us-east1.run.app', workerAudience:'https://'+worker+'-test.a.run.app',
  hostPrincipal:'fixture-host@pal-safety-hub-staging.iam.gserviceaccount.com',
  scannerPrincipal:'fixture-scan@pal-safety-hub-staging.iam.gserviceaccount.com',
  runnerPrincipal:'fixture-runner@pal-safety-hub-staging.iam.gserviceaccount.com',
  officeUid:'office',fixtures:[
    {ownerUid:'owner',employeeId:'employee',submissionId:'sub',authorizationId:'grant'},
    {ownerUid:'other',employeeId:'another',submissionId:'sub2',authorizationId:'grant2'}
  ]};
const env={PAL_ROLE:'host',K_SERVICE:host,K_REVISION:host+'-001',GOOGLE_CLOUD_PROJECT:stage,PAL_MODE:mode};
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
function verify(m=resource,r=env,time=ts,sum) {
  const text=JSON.stringify(m);
  return runtime.pinManifest(text,sum??sha(text),r,()=>time);
}
test('manifest pins both private service roles and freezes exact synthetic fixture admission',()=>{
  assert.ok(Object.isFrozen(verify().fixtures[0]));
  assert.equal(verify(resource,{...env,PAL_ROLE:'worker',K_SERVICE:worker,K_REVISION:worker+'-001'}).mode,mode);
});
test('manifest rejects missing and substituted mode, role, target, database, or signer identity',()=>{
  for(const [m,r] of [
    [{...resource,projectId:'pal-safety-hub'},env],[resource,{...env,K_SERVICE:worker}],
    [resource,{...env,GOOGLE_APPLICATION_CREDENTIALS:'untrusted.json'}],
    [resource,{...env,FIRESTORE_EMULATOR_HOST:'127.0.0.1'}],
    [{...resource,databaseId:'(default)'},env],
    [{...resource,bucketName:'pal-safety-hub-staging.firebasestorage.app'},env],
    [{...resource,scannerPrincipal:resource.hostPrincipal},env],
    [{...resource,mode:'enabled'},env]
  ]) assert.throws(()=>verify(m,r));
});
test('manifest rejects wrong hash, overlong or spent window, and reused fixtures',()=>{
  assert.throws(()=>verify(resource,env,ts,'a'.repeat(64)));
  assert.throws(()=>verify({...resource,expiresAt:'2026-11-20T12:56:00.000Z'}));
  assert.throws(()=>verify(resource,env,resource.expiresAt));
  assert.throws(()=>verify({...resource,fixtures:[resource.fixtures[0],resource.fixtures[0]]}));
});
