import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const observed = require('../functions-account-admin/account-admin-observability.js');

test('expected target Auth policy denials remain failed preconditions', () => {
  assert.equal(observed.isExpectedPreconditionMessage('Target Auth account must be verified and active.'), true);
  assert.equal(observed.isExpectedPreconditionMessage('Target Auth account is not verified and active.'), true);
  assert.equal(observed.isExpectedPreconditionMessage('downstream transport unavailable'), false);
});

test('every real account workflow stage returns only fixed bounded metadata', () => {
  const correlationId = '123e4567-e89b-42d3-a456-426614174000';
  for (const stage of ['authorize', 'prepare', 'auth-update', 'token-revoke', 'finish']) {
    const context = { action: 'assign-role', stage, correlationId };
    const details = observed.safeDetails({ code: 'auth/internal-error', uid: 'secret', email: 'secret@example.invalid',
      reason: 'secret', token: 'secret', payload: { secret: true } }, context);
    assert.deepEqual(details, { callable: 'assignUserRoleV1', action: 'assign-role', stage,
      substage: 'unreported', correlationId, code: 'authinternal-error' });
    assert.deepEqual(Object.keys(details).sort(), ['action', 'callable', 'code', 'correlationId', 'stage', 'substage']);
  }
  assert.equal(observed.safeDetails({ code: 'x' }, { action: 'recovery', stage: 'recovery', correlationId }).stage, 'recovery');
});

test('authorization is the initial stage and malformed UUIDs fail closed', () => {
  const context = observed.createContext('assign-role');
  assert.equal(context.stage, 'authorize');
  observed.setStage(context, 'prepare');
  assert.equal(context.stage, 'prepare');
  observed.setPrepareSubstage(context, 'prepare-target-auth');
  assert.equal(observed.safeDetails({ code: 'x' }, context).substage, 'prepare-target-auth');
  observed.setStage(context, 'finish');
  assert.equal(observed.safeDetails({ code: 'x' }, context).substage, 'unreported');
  for (const bad of ['123e4567-e89b-12d3-a456-426614174000', '123e4567-e89b-42d3-c456-426614174000',
    '123e4567e89b42d3a456426614174000', 'zzze4567-e89b-42d3-a456-426614174000']) {
    assert.equal(observed.safeDetails({ code: 'x' }, { action: 'assign-role', stage: 'finish', correlationId: bad }).correlationId, 'unknown');
  }
});

test('transaction adapter reports the exact failing prepare substage', async () => {
  const { createAccountAdminTransactionAdapter } = require('../functions-account-admin/account-admin-transaction-adapter.js');
  const request = { targetUid: 'target-1', nextRole: 'foreman', reason: 'PAL synthetic substage test',
    idempotencyKey: 'PAL_P7_SUBSTAGE_123456' };
  const auth = { uid: 'admin-1', token: { email: 'admin@example.invalid', email_verified: true } };
  const actor = { uid: 'admin-1', email: 'admin@example.invalid' };
  const actorProfile = { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', accessLevel: 'admin',
    admin: true, isAdmin: true, disabled: false, accountState: 'active' };
  const targetProfile = { uid: 'target-1', email: 'target@example.invalid', role: 'employee', accessLevel: 'employee',
    admin: false, isAdmin: false, disabled: false, accountState: 'active' };
  const targetAuth = { uid: 'target-1', email: 'target@example.invalid', emailVerified: true, disabled: false };
  const actorAuth = { uid: 'admin-1', email: 'admin@example.invalid', emailVerified: true, disabled: false,
    tokensValidAfterTime: new Date(0).toISOString(), multiFactor: { enrolledFactors: [{ uid: 'factor-1', factorId: 'totp' }] } };
  const privilegedEvidence = { uid: 'admin-1', email: 'admin@example.invalid', role: 'admin', factorType: 'totp',
    factorUid: 'factor-1', authTime: 100, ageSeconds: 60 };
  const snap = (exists, data) => ({ exists, data: () => data });

  async function failAt(expected) {
    let current = 'unreported';
    const refs = new Map();
    const ref = (collection, id = '') => {
      const key = `${collection}/${id}`;
      if (!refs.has(key)) refs.set(key, { collection, id, get: async () => {
        if (expected === 'prepare-existing-operation') throw new Error('injected');
        return snap(false, {});
      } });
      return refs.get(key);
    };
    const db = {
      collection: name => ({ doc: id => ref(name, id), limit: () => ref(name, '__query__') }),
      runTransaction: async callback => callback({
        get: async item => {
          if (expected === 'prepare-transaction-read') throw new Error('injected');
          if (item.collection === 'users' && item.id === 'target-1') {
            return expected === 'prepare-policy' ? snap(false, {}) : snap(true, targetProfile);
          }
          if (item.collection === 'users' && item.id === 'admin-1') return snap(true, actorProfile);
          if (item.collection === 'users' && item.id === '__query__') {
            return { size: 2, docs: [{ data: () => actorProfile }, { data: () => targetProfile }] };
          }
          return snap(false, {});
        },
        update: () => { if (expected === 'prepare-commit') throw new Error('injected'); },
        create: () => {}
      })
    };
    const authApi = { getUser: async uid => {
      if (expected === 'prepare-target-auth') throw new Error('injected');
      return uid === 'admin-1' ? actorAuth : targetAuth;
    } };
    const adapter = createAccountAdminTransactionAdapter({ db, authApi,
      fieldValue: { serverTimestamp: () => 'timestamp', delete: () => 'delete' }, bootstrapEmails: new Set(),
      cleanEmail: value => String(value || '').trim().toLowerCase() });
    await assert.rejects(adapter.begin(auth, request, 'assign-role', actor, privilegedEvidence,
      substage => { current = substage; }), /injected|not found/);
    assert.equal(current, expected);
  }

  for (const substage of observed.PREPARE_SUBSTAGES) await failAt(substage);
});

test('role-change coordinator sequence intentionally skips auth-update', async () => {
  const workflow = require('../functions-account-admin/account-admin-workflow.js');
  const calls = [];
  const coordinate = workflow.createAccountAdminCoordinator({
    prepare: async () => { calls.push('prepare'); return { request: { action: 'assign-role', targetUid: 'target' },
      prepared: { status: 'pending', revokeRequired: true,
        executionPlan: ['revoke-tokens', 'finish-active'] } }; },
    updateAuth: async () => calls.push('auth-update'), revokeTokens: async () => calls.push('token-revoke'),
    finish: async () => { calls.push('finish'); return { ok: true }; }
  });
  await coordinate({ auth: {}, data: {}, action: 'assign-role' });
  assert.deepEqual(calls, ['prepare', 'token-revoke', 'finish']);
});
