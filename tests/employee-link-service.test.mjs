import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import { createHash } from 'node:crypto';

const require = createRequire(import.meta.url);
const { createEmployeeLinkService } = require('../functions/employee-link-service.js');
const input = () => ({ targetAuthUid: 'target-1', employeeId: 'employee-1', intakeId: 'intake-1',
  reason: 'Office reviewed exact employee identity', correlationId: 'P8_CORRELATION_123', idempotencyKey: 'P8_OPERATION_123' });
const context = { auth: { uid: 'office-1', token: { email: 'must-not-be-used@example.invalid', role: 'admin' } } };

function storedOperation(action='approve') { return { actorUid:'office-1', targetUid:'target-1', employeeId:'employee-1',
  action, reason:'Office reviewed exact employee identity', correlationId:'P8_CORRELATION_123',
  normalizedRequest:{ actor:{uid:'office-1'}, target:{authUid:'target-1',employeeId:'employee-1',intakeId:'intake-1'},
    action, idempotencyKey:'P8_OPERATION_123', expectedCurrentVersion:1, nextVersion:2 } }; }
function fixture({ error, finishError, current = null, completed = false, operation = null } = {}) {
  const requests = []; let finishCalls=0;
  const adapter = { prepare: async request => {
    requests.push(structuredClone(request)); if (error) throw new Error(error);
    return completed ? { status: 'completed', result: { code: 'COMPLETED', state: 'active', version: 2 } }
      : { status: 'pending', operationId: 'a'.repeat(64) };
  }, finish: async () => { finishCalls++; if(finishError) throw new Error(finishError);
    return { code: 'COMPLETED', state: 'active', version: 2 }; } };
  return { requests, get finishCalls(){return finishCalls;}, service: createEmployeeLinkService({ adapter,
    stateReader: { readLink: async () => current, readOperation: async () => operation } }) };
}

test('service derives actor only from server context and constructs all four bounded actions', async () => {
  for (const [method, action] of [['createPending','create-pending'],['approve','approve'],['revoke','revoke'],['relink','relink']]) {
    const f=fixture({ current: action === 'create-pending' ? null : { version: 1 } });
    const result=await f.service[method](context,input()); assert.equal(result.status,'completed');
    const request=f.requests[0]; assert.equal(request.actor.uid,'office-1'); assert.equal(request.action,action);
    assert.equal(request.target.authEmailCanonical,''); assert.equal(request.target.authSnapshotHash,'');
    assert.equal('role' in request.actor,false); assert.equal(JSON.stringify(request).includes('must-not-be-used'),false);
  }
});

test('service rejects unauthenticated, self-action, malformed, unknown, and browser authority fields', async () => {
  const f=fixture();
  await assert.rejects(f.service.createPending({},input()), error => error.code==='unauthenticated');
  await assert.rejects(f.service.createPending({auth:{uid:'target-1'}},input()), error => error.code==='permission-denied');
  for (const patch of [{role:'admin'},{email:'x@example.invalid'},{state:'active'},{version:1},{snapshot:'x'},
    {uniquenessKnown:true},{lock:{}},{audit:{}},{reason:'x'},{targetAuthUid:'bad uid'}]) {
    await assert.rejects(f.service.createPending(context,{...input(),...patch}), error => error.code==='invalid-argument');
  }
  assert.equal(f.requests.length,0);
});

test('resume exact-reads original operation and completed replay always validates through finish', async () => {
  const f=fixture({current:{version:1},completed:true,operation:storedOperation()});
  assert.deepEqual(await f.service.resumeStatus(context,{...input(),action:'approve'}),
    {status:'completed',code:'COMPLETED',state:'active',version:2});
  assert.equal(f.requests[0].action,'approve');
  assert.equal(f.requests[0].expectedCurrentVersion,1); assert.equal(f.requests[0].nextVersion,2);
  assert.equal(f.finishCalls,1);
  await assert.rejects(f.service.resumeStatus(context,{...input(),action:'unlock'}), error => error.code==='invalid-argument');
});

test('completed prepare never bypasses corrupt or missing audit failure from finish', async () => {
  const f=fixture({completed:true,finishError:'COMPLETED_REPLAY_EVIDENCE_MISMATCH',operation:storedOperation()});
  await assert.rejects(f.service.resumeStatus(context,{...input(),action:'approve'}), error => error.code==='failed-precondition');
  assert.equal(f.finishCalls,1);
});

test('resume denies every changed request dimension and other actor', async () => {
  for (const mutate of [x=>{x.action='revoke'},x=>{x.targetAuthUid='target-2'},x=>{x.employeeId='employee-2'},
    x=>{x.intakeId='intake-2'},x=>{x.reason='Different reviewed reason'},x=>{x.correlationId='P8_CORRELATION_999'},
    x=>{x.idempotencyKey='P8_OPERATION_999'}]) {
    const f=fixture({operation:storedOperation()}); const raw={...input(),action:'approve'}; mutate(raw);
    await assert.rejects(f.service.resumeStatus(context,raw)); assert.equal(f.requests.length,0);
  }
  const f=fixture({operation:storedOperation()});
  await assert.rejects(f.service.resumeStatus({auth:{uid:'office-2'}},{...input(),action:'approve'}));
});

test('service maps policy/conflict/stale/dependency failures to bounded codes with generic text', async () => {
  for (const [message,code] of [['ACTOR_NOT_AUTHORIZED','permission-denied'],['OPERATION_LOCK_CONFLICT','already-exists'],
    ['STALE_VERSION','failed-precondition'],['database exploded target-1 employee@example.invalid','internal']]) {
    const f=fixture({error:message});
    await assert.rejects(f.service.createPending(context,input()), error => {
      assert.equal(error.code,code); assert.doesNotMatch(error.message,/target-1|employee@example|database exploded/); return true;
    });
  }
});

test('production binding and service remain unwired, exact, bounded, and free of copied policy', () => {
  const binding=fs.readFileSync(new URL('../functions/employee-link-production-binding.js',import.meta.url),'utf8');
  const service=fs.readFileSync(new URL('../functions/employee-link-service.js',import.meta.url),'utf8');
  const index=fs.readFileSync(new URL('../functions/index.js',import.meta.url),'utf8');
  const digest = file => createHash('sha256').update(fs.readFileSync(new URL(file,import.meta.url))).digest('hex');
  assert.equal(digest('../functions/employee-link-policy.js'),'13765bbf1f1030125309bbf114e689dfccdd10fe18a710b2afb2ac1cf86b417f');
  assert.equal(digest('../functions/employee-link-transaction-adapter.js'),'f5ffce29d1ba5e72bed1db7e472bd7f7a264f95830093f2c6360e5922066f33d');
  assert.match(binding,/createEmployeeLinkTransactionAdapter/); assert.match(binding,/\.limit\(2\)/);
  for(const name of ['employeeIdentityLinks']) assert.ok(binding.includes(name));
  assert.doesNotMatch(binding+service,/memberEmails|foremanEmails|newest|\.list\(|limit\((?!2)/);
  assert.equal(index.includes('employee-link-production-binding'),false); assert.equal(index.includes('employee-link-service'),false);
  assert.doesNotMatch(binding+service,/onCall|onRequest|firebase-functions|public-intake|scanner|retention/);
  assert.deepEqual(Object.keys(require('../functions/employee-link-service.js').ACTION_METHODS),['createPending','approve','revoke','relink']);
});
