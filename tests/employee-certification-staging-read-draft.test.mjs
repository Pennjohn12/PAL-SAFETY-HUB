import test from 'node:test';
import assert from 'node:assert/strict';
import draft from '../functions/employee-certification-staging-read-draft.js';

const {createEmployeeCertificationStagingReadDraft:create} = draft;
const ready = () => ({projectId:'pal-safety-hub-staging',
  serviceId:'pal-employee-cert-read-validation',mode:'synthetic-fixture-only'});
function setup(options={}) {
  const calls=[];
  const host={async ownProjection(context) {
    calls.push(context);
    return {currentCertifications:[],pendingCertifications:[],certificationHistory:[]};
  }, async prepareUpload(){ assert.fail('read-only draft must never call signer'); }};
  return {handler:create({host,fixtureUids:['synthetic-one','synthetic-two'],...options}),calls};
}

test('default mode refuses without dispatch', async () => {
  const {handler,calls}=setup();
  await assert.rejects(handler.ownProjection({auth:{uid:'synthetic-one'}}), {code:'permission-denied'});
  assert.deepEqual(calls,[]);
});

test('wrong project, service, or missing fixture pins cannot dispatch', async () => {
  for (const options of [
    {readAdmission:()=>({...ready(),projectId:'pal-safety-hub'})},
    {readAdmission:()=>({...ready(),serviceId:'stagingEnvironmentHealth'})},
    {readAdmission:ready,fixtureUids:[]}
  ]) {
    const {handler,calls}=setup(options);
    await assert.rejects(handler.ownProjection({auth:{uid:'synthetic-one'}}), {code:'permission-denied'});
    assert.deepEqual(calls,[]);
  }
});

test('only approved synthetic context can dispatch own read, with no caller-chosen target', async () => {
  const {handler,calls}=setup({readAdmission:ready});
  assert.deepEqual(Object.keys(handler),['ownProjection']);
  for (const request of [{data:{uid:'synthetic-one'}},
    {auth:{uid:'other'}},{auth:{uid:'synthetic-one'},data:{employeeId:'another'}}]) {
    await assert.rejects(handler.ownProjection(request), {code:'permission-denied'});
  }
  for (const uid of ['synthetic-one','synthetic-two']) {
    const auth={uid,token:{opaque:'fixture'}};
    const result=await handler.ownProjection({auth,data:{}});
    assert.deepEqual(result,{currentCertifications:[],pendingCertifications:[],certificationHistory:[]});
    assert.equal(calls.at(-1),auth);
  }
  assert.equal(calls.length,2);
});

test('retired staging admission withholds completion and provider errors stay generic', async () => {
  let active=true;
  const handler=create({fixtureUids:['synthetic-one','synthetic-two'],
    readAdmission:()=>active ? ready() : null,host:{async ownProjection(){active=false;return {history:['fixture']};}}});
  await assert.rejects(handler.ownProjection({auth:{uid:'synthetic-one'}}), {code:'permission-denied'});
  const broken=create({fixtureUids:['synthetic-one','synthetic-two'], readAdmission:ready,
    host:{async ownProjection(){throw Error('do not expose provider details');}}});
  await assert.rejects(broken.ownProjection({auth:{uid:'synthetic-one'}}),
    {message:'Employee certification validation is unavailable.'});
});


test('read candidate passes no provider ports and rejects a mismatched bound fixture before data access',async()=>{
  let calls=0;
  const read=draft.createEmployeeCertificationStagingReadCandidate({fixtureUids:['synthetic-one','synthetic-two'],
    readAdmission:ready,now:()=> '2026-11-20T00:00:00.000Z',
    bindEmployeeSession:()=>({auth:{uid:'synthetic-two'},authApi:{async getUser(){calls++;}}}),
    db:{async runTransaction(){calls++;}}});
  await assert.rejects(read.ownProjection({auth:{uid:'synthetic-one'}}),{code:'permission-denied'});
  assert.equal(calls,0);
});
